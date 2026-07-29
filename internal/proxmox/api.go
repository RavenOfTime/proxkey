package proxmox

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Resource is an entry from /cluster/resources?type=vm.
type Resource struct {
	ID       string `json:"id"`     // e.g. "qemu/100"
	Type     string `json:"type"`   // "qemu" | "lxc"
	VMID     int    `json:"vmid"`   //
	Name     string `json:"name"`   //
	Node     string `json:"node"`   //
	Status   string `json:"status"` // "running" | "stopped" | ...
	Template int    `json:"template"`
}

// IsTemplate reports whether the resource is a template.
func (r Resource) IsTemplate() bool { return r.Template != 0 }

// ClusterResources returns all VM/CT resources across the cluster.
func (c *Client) ClusterResources() ([]Resource, error) {
	var res []Resource
	form := url.Values{"type": {"vm"}}
	if err := c.Get("/cluster/resources", form, &res); err != nil {
		return nil, err
	}
	return res, nil
}

// Task is an entry from /cluster/tasks.
type Task struct {
	UPID      string `json:"upid"`
	Node      string `json:"node"`
	Type      string `json:"type"` // e.g. "qmcreate", "vzcreate"
	ID        string `json:"id"`   // usually the vmid as a string
	Status    string `json:"status"`
	EndTime   int64  `json:"endtime"`
	StartTime int64  `json:"starttime"`
}

// Finished reports whether the task has an end time recorded.
func (t Task) Finished() bool { return t.EndTime != 0 }

// ClusterNode is an entry from /cluster/config/nodes. Ring0Addr is the corosync
// link address, which is the authoritative way to reach a node — node names are
// frequently not resolvable via DNS from a workstation.
type ClusterNode struct {
	Node      string `json:"node"`
	Name      string `json:"name"`
	NodeID    string `json:"nodeid"`
	Ring0Addr string `json:"ring0_addr"`
}

// ClusterConfigNodes returns the cluster membership with link addresses. A
// standalone (non-clustered) host has no cluster config and returns an empty
// slice rather than an error.
func (c *Client) ClusterConfigNodes() ([]ClusterNode, error) {
	var nodes []ClusterNode
	if err := c.Get("/cluster/config/nodes", nil, &nodes); err != nil {
		// Standalone hosts 500 on this path; treat as "no cluster".
		return nil, nil
	}
	return nodes, nil
}

// ClusterTasks returns the recent cluster task log.
func (c *Client) ClusterTasks() ([]Task, error) {
	var tasks []Task
	if err := c.Get("/cluster/tasks", nil, &tasks); err != nil {
		return nil, err
	}
	return tasks, nil
}

// EncodeSSHKeys produces the value that must be placed into the "sshkeys" form
// field for a QEMU cloud-init config update.
//
// Proxmox stores sshkeys as a URL-encoded string (spaces as %20, per RFC 3986).
// Because the value is submitted inside an x-www-form-urlencoded body, it is
// decoded once by the API layer before storage. Therefore the value we hand to
// url.Values must itself already be URL-encoded — i.e. the key is effectively
// double-encoded on the wire.
//
// Go's url.QueryEscape encodes spaces as '+', which the Proxmox validator
// rejects, so we convert them to %20. Literal '+' characters that appear inside
// the base64 key body are already escaped to %2B by QueryEscape, so this
// replacement only ever affects real spaces.
func EncodeSSHKeys(pubkey string) string {
	s := url.QueryEscape(strings.TrimSpace(pubkey))
	return strings.ReplaceAll(s, "+", "%20")
}

// SetQemuSSHKeys sets the cloud-init sshkeys option on a (stopped/template)
// QEMU VM.
func (c *Client) SetQemuSSHKeys(node string, vmid int, pubkey string) error {
	path := fmt.Sprintf("/nodes/%s/qemu/%d/config", node, vmid)
	form := url.Values{}
	form.Set("sshkeys", EncodeSSHKeys(pubkey))
	return c.Put(path, form)
}

// QemuConfig returns the current QEMU guest config with every value flattened to
// a string. Proxmox returns a mixture of strings and numbers in the same object,
// so callers get one type to reason about.
func (c *Client) QemuConfig(node string, vmid int) (map[string]string, error) {
	path := fmt.Sprintf("/nodes/%s/qemu/%d/config", node, vmid)
	var raw map[string]any
	if err := c.Get(path, nil, &raw); err != nil {
		return nil, err
	}
	out := make(map[string]string, len(raw))
	for k, v := range raw {
		switch t := v.(type) {
		case nil:
			out[k] = ""
		case string:
			out[k] = t
		case float64:
			out[k] = strconv.FormatFloat(t, 'f', -1, 64)
		default:
			out[k] = fmt.Sprint(v)
		}
	}
	return out, nil
}

var (
	driveKeyRE = regexp.MustCompile(`^(ide|sata|scsi|virtio)\d+$`)
	netKeyRE   = regexp.MustCompile(`^net(\d+)$`)
	ipCfgKeyRE = regexp.MustCompile(`^ipconfig(\d+)$`)
	macRE      = regexp.MustCompile(`(?i)\b([0-9a-f]{2}:){5}[0-9a-f]{2}\b`)
)

// HasCloudInitDrive reports whether the guest can actually consume the
// cloud-init options stored in its config.
//
// Setting "sshkeys" on a VM without a cloud-init drive is accepted by the API
// and then does nothing at all — cloud-init reads the key from the generated
// ISO, and with no drive there is no ISO. Proxmox names that volume
// <storage>:vm-<vmid>-cloudinit and attaches it to an ordinary drive slot, so
// its presence is the honest test of whether writing sshkeys means anything.
// A cicustom entry counts too: it points at a user-supplied cloud-init snippet.
func HasCloudInitDrive(cfg map[string]string) bool {
	if strings.TrimSpace(cfg["cicustom"]) != "" {
		return true
	}
	for k, v := range cfg {
		if driveKeyRE.MatchString(k) && strings.Contains(v, "cloudinit") {
			return true
		}
	}
	return false
}

// QemuMACs returns the MAC addresses of the guest's virtual NICs ordered by
// interface index, so net0 is tried before net1.
func QemuMACs(cfg map[string]string) []string {
	type nic struct {
		idx int
		mac string
	}
	var nics []nic
	for k, v := range cfg {
		m := netKeyRE.FindStringSubmatch(k)
		if m == nil {
			continue
		}
		mac := macRE.FindString(v)
		if mac == "" {
			continue
		}
		idx, err := strconv.Atoi(m[1])
		if err != nil {
			continue
		}
		nics = append(nics, nic{idx: idx, mac: strings.ToLower(mac)})
	}
	sort.Slice(nics, func(i, j int) bool { return nics[i].idx < nics[j].idx })
	out := make([]string, 0, len(nics))
	for _, n := range nics {
		out = append(out, n.mac)
	}
	return out
}

// StaticIPv4 returns the first static IPv4 address configured through cloud-init
// ipconfigN, or "" when every interface is DHCP or unset. The value looks like
// "ip=10.0.0.5/24,gw=10.0.0.1"; "ip=dhcp" carries no address.
func StaticIPv4(cfg map[string]string) string {
	type entry struct {
		idx int
		val string
	}
	var entries []entry
	for k, v := range cfg {
		m := ipCfgKeyRE.FindStringSubmatch(k)
		if m == nil {
			continue
		}
		idx, err := strconv.Atoi(m[1])
		if err != nil {
			continue
		}
		entries = append(entries, entry{idx: idx, val: v})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].idx < entries[j].idx })

	for _, e := range entries {
		for _, part := range strings.Split(e.val, ",") {
			part = strings.TrimSpace(part)
			raw, ok := strings.CutPrefix(part, "ip=")
			if !ok {
				continue
			}
			if i := strings.IndexByte(raw, '/'); i >= 0 {
				raw = raw[:i]
			}
			if ip := net.ParseIP(raw); ip != nil && ip.To4() != nil {
				return raw
			}
		}
	}
	return ""
}

// SetLXCSSHKeys sets ssh-public-keys on a (stopped) LXC container config.
func (c *Client) SetLXCSSHKeys(node string, vmid int, pubkey string) error {
	path := fmt.Sprintf("/nodes/%s/lxc/%d/config", node, vmid)
	form := url.Values{}
	// LXC ssh-public-keys is an ordinary parameter (not the cloud-init double
	// encoding), so a single form-encoding is correct.
	form.Set("ssh-public-keys", strings.TrimSpace(pubkey)+"\n")
	return c.Put(path, form)
}

// --- Guest agent (QEMU) -----------------------------------------------------

// AgentFileRead reads a file from a running QEMU guest via the guest agent.
// Proxmox returns the content (possibly base64-encoded). A 500 typically means
// the file does not exist; callers may treat that as empty.
func (c *Client) AgentFileRead(node string, vmid int, file string) (string, error) {
	path := fmt.Sprintf("/nodes/%s/qemu/%d/agent/file-read", node, vmid)
	form := url.Values{"file": {file}}
	var out struct {
		Content   string `json:"content"`
		Truncated any    `json:"truncated"`
	}
	if err := c.Get(path, form, &out); err != nil {
		return "", err
	}
	// Newer PVE base64-encodes file-read content. Decode if it round-trips and
	// the raw form is not already plain text containing spaces/newlines.
	if decoded, ok := maybeBase64(out.Content); ok {
		return decoded, nil
	}
	return out.Content, nil
}

// AgentFileWrite writes content to a file in a running QEMU guest. The Proxmox
// API base64-encodes the content parameter for transport automatically, so we
// pass it verbatim.
func (c *Client) AgentFileWrite(node string, vmid int, file, content string) error {
	path := fmt.Sprintf("/nodes/%s/qemu/%d/agent/file-write", node, vmid)
	form := url.Values{"file": {file}, "content": {content}}
	return c.Post(path, form, nil)
}

// AgentExec runs a command in a running QEMU guest via the guest agent.
func (c *Client) AgentExec(node string, vmid int, args ...string) error {
	path := fmt.Sprintf("/nodes/%s/qemu/%d/agent/exec", node, vmid)
	form := url.Values{}
	// Proxmox accepts repeated "command" values as an argv array.
	for _, a := range args {
		form.Add("command", a)
	}
	return c.Post(path, form, nil)
}

// AgentInterface is a single guest network interface from network-get-interfaces.
type AgentInterface struct {
	Name        string `json:"name"`
	IPAddresses []struct {
		Type    string `json:"ip-address-type"`
		Address string `json:"ip-address"`
	} `json:"ip-addresses"`
}

// AgentIPv4 returns the first non-loopback IPv4 address reported by the guest
// agent, or an error if none is found.
func (c *Client) AgentIPv4(node string, vmid int) (string, error) {
	path := fmt.Sprintf("/nodes/%s/qemu/%d/agent/network-get-interfaces", node, vmid)
	var out struct {
		Result []AgentInterface `json:"result"`
	}
	if err := c.Get(path, nil, &out); err != nil {
		return "", err
	}
	for _, iface := range out.Result {
		if iface.Name == "lo" {
			continue
		}
		for _, a := range iface.IPAddresses {
			if a.Type == "ipv4" && !strings.HasPrefix(a.Address, "127.") {
				return a.Address, nil
			}
		}
	}
	return "", fmt.Errorf("no IPv4 address reported by guest agent")
}

// --- LXC interfaces ---------------------------------------------------------

// LXCInterface is an entry from /nodes/{node}/lxc/{vmid}/interfaces.
type LXCInterface struct {
	Name   string `json:"name"`
	HWAddr string `json:"hwaddr"`
	Inet   string `json:"inet"`  // e.g. "10.0.0.5/24"
	Inet6  string `json:"inet6"` // e.g. "fe80::1/64"
}

// LXCIPv4 returns the first non-loopback IPv4 address of a running container.
func (c *Client) LXCIPv4(node string, vmid int) (string, error) {
	path := fmt.Sprintf("/nodes/%s/lxc/%d/interfaces", node, vmid)
	var ifaces []LXCInterface
	if err := c.Get(path, nil, &ifaces); err != nil {
		return "", err
	}
	for _, iface := range ifaces {
		if iface.Name == "lo" || iface.Inet == "" {
			continue
		}
		ip := iface.Inet
		if i := strings.IndexByte(ip, '/'); i >= 0 {
			ip = ip[:i]
		}
		if ip == "" || strings.HasPrefix(ip, "127.") {
			continue
		}
		return ip, nil
	}
	return "", fmt.Errorf("no IPv4 address reported for container")
}

// maybeBase64 attempts to decode s as standard base64. It returns the decoded
// string only when decoding succeeds AND the input looks like base64 (no
// whitespace, valid charset), which avoids mangling already-plain content.
func maybeBase64(s string) (string, bool) {
	t := strings.TrimSpace(s)
	if t == "" || len(t)%4 != 0 || strings.ContainsAny(t, " \n\r\t") {
		return "", false
	}
	dec, err := base64.StdEncoding.DecodeString(t)
	if err != nil {
		return "", false
	}
	return string(dec), true
}

// ParseVMID parses a string vmid (e.g. from a task ID) into an int.
func ParseVMID(s string) (int, bool) {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return 0, false
	}
	return n, true
}

// --- VM provisioning (spawn) ------------------------------------------------

// Node is an entry from GET /nodes.
type Node struct {
	Node   string `json:"node"`
	Status string `json:"status"` // "online" | "offline" | "unknown"
}

// Nodes returns the cluster's nodes as reported by GET /nodes. This is the
// authoritative membership list for interactive node selection: unlike
// /cluster/config/nodes it exists on standalone hosts too.
func (c *Client) Nodes() ([]Node, error) {
	var nodes []Node
	if err := c.Get("/nodes", nil, &nodes); err != nil {
		return nil, err
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].Node < nodes[j].Node })
	return nodes, nil
}

// StorageInfo is an entry from GET /nodes/{node}/storage.
type StorageInfo struct {
	Storage string `json:"storage"`
	Type    string `json:"type"`    // "dir" | "lvmthin" | "zfspool" | ...
	Content string `json:"content"` // comma-separated, e.g. "images,rootdir"
	Active  int    `json:"active"`
	Enabled int    `json:"enabled"`
}

// Supports reports whether the storage advertises a given content type (e.g.
// "images" for VM disks, "snippets" for cloud-init snippets).
func (s StorageInfo) Supports(content string) bool {
	for _, c := range strings.Split(s.Content, ",") {
		if strings.TrimSpace(c) == content {
			return true
		}
	}
	return false
}

// NodeStorages returns the storages visible on a node.
func (c *Client) NodeStorages(node string) ([]StorageInfo, error) {
	var out []StorageInfo
	path := fmt.Sprintf("/nodes/%s/storage", node)
	if err := c.Get(path, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// ClusterNextID returns a free VMID via GET /cluster/nextid. The API returns it
// as a JSON string.
func (c *Client) ClusterNextID() (int, error) {
	var s string
	if err := c.Get("/cluster/nextid", nil, &s); err != nil {
		return 0, err
	}
	id, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return 0, fmt.Errorf("cluster/nextid returned %q: %w", s, err)
	}
	return id, nil
}

// CloneQemu full-clones srcVMID into newID on the same node and returns the
// task UPID to poll. A full clone (rather than linked) is deliberate: the spawn
// guest must outlive its template, and a linked clone would pin the template
// disk forever.
func (c *Client) CloneQemu(node string, srcVMID, newID int, name, storage string) (string, error) {
	path := fmt.Sprintf("/nodes/%s/qemu/%d/clone", node, srcVMID)
	form := url.Values{
		"newid": {strconv.Itoa(newID)},
		"full":  {"1"},
	}
	if name != "" {
		form.Set("name", name)
	}
	if storage != "" {
		form.Set("storage", storage)
	}
	var upid string
	if err := c.Post(path, form, &upid); err != nil {
		return "", err
	}
	return upid, nil
}

// TaskStatusResult is the payload of GET /nodes/{node}/tasks/{upid}/status.
type TaskStatusResult struct {
	Status     string `json:"status"`     // "running" | "stopped"
	ExitStatus string `json:"exitstatus"` // "OK" or an error string when stopped
}

// Done reports whether the task has stopped running.
func (r TaskStatusResult) Done() bool { return r.Status == "stopped" }

// OK reports whether the task finished successfully.
func (r TaskStatusResult) OK() bool { return r.Status == "stopped" && r.ExitStatus == "OK" }

// TaskStatus reads a task's current status. The UPID contains colons and must be
// path-escaped.
func (c *Client) TaskStatus(node, upid string) (TaskStatusResult, error) {
	path := fmt.Sprintf("/nodes/%s/tasks/%s/status", node, url.PathEscape(upid))
	var out TaskStatusResult
	if err := c.Get(path, nil, &out); err != nil {
		return TaskStatusResult{}, err
	}
	return out, nil
}

// WaitTask polls a task until it stops or timeout elapses, returning an error if
// the task failed or never finished. A non-OK exit status is surfaced verbatim
// so the caller can show what Proxmox reported.
func (c *Client) WaitTask(node, upid string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		st, err := c.TaskStatus(node, upid)
		if err != nil {
			return err
		}
		if st.Done() {
			if st.OK() {
				return nil
			}
			return fmt.Errorf("task %s failed: %s", upid, st.ExitStatus)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("task %s did not finish within %s", upid, timeout)
		}
		time.Sleep(2 * time.Second)
	}
}

// SetQemuConfig applies configuration keys to a QEMU VM via PUT
// /nodes/{node}/qemu/{vmid}/config. Callers build the form; sshkeys, if present,
// must already be encoded with EncodeSSHKeys.
func (c *Client) SetQemuConfig(node string, vmid int, form url.Values) error {
	path := fmt.Sprintf("/nodes/%s/qemu/%d/config", node, vmid)
	return c.Put(path, form)
}

// ResizeQemuDisk grows a VM disk. disk is a config key such as "scsi0"; size is
// an absolute value like "10G" or a relative one like "+8G". Proxmox only ever
// grows a disk, so an absolute size below the current one is rejected by the API.
func (c *Client) ResizeQemuDisk(node string, vmid int, disk, size string) error {
	path := fmt.Sprintf("/nodes/%s/qemu/%d/resize", node, vmid)
	form := url.Values{"disk": {disk}, "size": {size}}
	return c.Put(path, form)
}

// StartQemu starts a VM and returns the task UPID.
func (c *Client) StartQemu(node string, vmid int) (string, error) {
	path := fmt.Sprintf("/nodes/%s/qemu/%d/status/start", node, vmid)
	var upid string
	if err := c.Post(path, url.Values{}, &upid); err != nil {
		return "", err
	}
	return upid, nil
}

// StopQemu hard-stops a VM (equivalent to pulling the power) and returns the
// task UPID. A graceful shutdown would wait on the guest OS; teardown wants the
// VM gone, so stop is used. Stopping an already-stopped VM is an API error, so
// callers should check status first.
func (c *Client) StopQemu(node string, vmid int) (string, error) {
	path := fmt.Sprintf("/nodes/%s/qemu/%d/status/stop", node, vmid)
	var upid string
	if err := c.Post(path, url.Values{}, &upid); err != nil {
		return "", err
	}
	return upid, nil
}

// DeleteQemu destroys a VM and returns the task UPID. purge=1 also removes it
// from any backup and replication jobs, and destroy-unreferenced-disks=1 sweeps
// disks the config no longer points at, so no orphaned volumes are left behind.
// The VM must be stopped first.
func (c *Client) DeleteQemu(node string, vmid int) (string, error) {
	path := fmt.Sprintf("/nodes/%s/qemu/%d?purge=1&destroy-unreferenced-disks=1", node, vmid)
	var upid string
	if err := c.Delete(path, &upid); err != nil {
		return "", err
	}
	return upid, nil
}

// ShutdownQemu gracefully shuts a VM down (asks the guest OS to halt, unlike the
// hard StopQemu) and returns the task UPID. Shutting down an already-stopped VM
// is an API error, so callers should check status first.
func (c *Client) ShutdownQemu(node string, vmid int) (string, error) {
	path := fmt.Sprintf("/nodes/%s/qemu/%d/status/shutdown", node, vmid)
	var upid string
	if err := c.Post(path, url.Values{}, &upid); err != nil {
		return "", err
	}
	return upid, nil
}

// RebootQemu reboots a running VM through the guest OS (a clean shutdown then
// start) and returns the task UPID. The VM must be running.
func (c *Client) RebootQemu(node string, vmid int) (string, error) {
	path := fmt.Sprintf("/nodes/%s/qemu/%d/status/reboot", node, vmid)
	var upid string
	if err := c.Post(path, url.Values{}, &upid); err != nil {
		return "", err
	}
	return upid, nil
}

// --- LXC lifecycle ----------------------------------------------------------
//
// The LXC status endpoints mirror the QEMU ones (start / stop / shutdown /
// reboot), and delete follows DeleteQemu's purge convention. Each returns a task
// UPID to poll with WaitTask.

// StartLxc starts a container and returns the task UPID. Starting an
// already-running container is an API error, so callers should check status.
func (c *Client) StartLxc(node string, vmid int) (string, error) {
	path := fmt.Sprintf("/nodes/%s/lxc/%d/status/start", node, vmid)
	var upid string
	if err := c.Post(path, url.Values{}, &upid); err != nil {
		return "", err
	}
	return upid, nil
}

// StopLxc hard-stops a container (equivalent to pulling the power) and returns
// the task UPID. Stopping an already-stopped container is an API error.
func (c *Client) StopLxc(node string, vmid int) (string, error) {
	path := fmt.Sprintf("/nodes/%s/lxc/%d/status/stop", node, vmid)
	var upid string
	if err := c.Post(path, url.Values{}, &upid); err != nil {
		return "", err
	}
	return upid, nil
}

// ShutdownLxc gracefully shuts a container down (asks its init to halt, unlike
// the hard StopLxc) and returns the task UPID. The container must be running.
func (c *Client) ShutdownLxc(node string, vmid int) (string, error) {
	path := fmt.Sprintf("/nodes/%s/lxc/%d/status/shutdown", node, vmid)
	var upid string
	if err := c.Post(path, url.Values{}, &upid); err != nil {
		return "", err
	}
	return upid, nil
}

// RebootLxc reboots a running container and returns the task UPID. The container
// must be running.
func (c *Client) RebootLxc(node string, vmid int) (string, error) {
	path := fmt.Sprintf("/nodes/%s/lxc/%d/status/reboot", node, vmid)
	var upid string
	if err := c.Post(path, url.Values{}, &upid); err != nil {
		return "", err
	}
	return upid, nil
}

// DeleteLxc destroys a container and returns the task UPID. purge=1 also removes
// it from backup and replication jobs, and destroy-unreferenced-disks=1 sweeps
// disks the config no longer points at, mirroring DeleteQemu. The container must
// be stopped first.
func (c *Client) DeleteLxc(node string, vmid int) (string, error) {
	path := fmt.Sprintf("/nodes/%s/lxc/%d?purge=1&destroy-unreferenced-disks=1", node, vmid)
	var upid string
	if err := c.Delete(path, &upid); err != nil {
		return "", err
	}
	return upid, nil
}

// DownloadURLToStorage triggers a server-side download of downloadURL into a
// storage via POST /nodes/{node}/storage/{storage}/download-url and returns the
// task UPID.
//
// This endpoint only accepts "iso" and "vztmpl" content — it cannot fetch a
// qcow2/img as a VM disk, so template bootstrap does not use it. It is provided
// for callers that need to stage an ISO or container template on the node
// without an intermediate download to the workstation.
func (c *Client) DownloadURLToStorage(node, storage, content, downloadURL, filename string) (string, error) {
	path := fmt.Sprintf("/nodes/%s/storage/%s/download-url", node, storage)
	form := url.Values{
		"content":  {content},
		"url":      {downloadURL},
		"filename": {filename},
	}
	var upid string
	if err := c.Post(path, form, &upid); err != nil {
		return "", err
	}
	return upid, nil
}
