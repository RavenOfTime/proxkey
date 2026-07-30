package native

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"strings"
	"sync"

	"github.com/RavenOfTime/proxkey/internal/app"
	"github.com/RavenOfTime/proxkey/internal/config"
	"github.com/RavenOfTime/proxkey/internal/logging"
)

// Host runs the native-messaging loop. All protocol output goes to out; all
// diagnostics go to the standard logger (which the caller must point at stderr).
type Host struct {
	in  io.Reader
	out io.Writer

	writeMu sync.Mutex

	watchMu  sync.Mutex
	watchers map[string]chan struct{} // endpoint name -> stop channel
	wg       sync.WaitGroup

	// opMu guards opRunning, the single long-running-operation slot. A VM spawn
	// and a k8s create/destroy each bootstrap templates and clone VMs; letting
	// two run at once risks two template bootstraps racing on the same node. So
	// the host serializes them: at most one such operation is in flight, and a
	// second request is rejected with a clear error rather than started.
	opMu      sync.Mutex
	opRunning string // "" = idle; otherwise a human-readable description
}

// tryStartOp reserves the single long-running-operation slot, returning false if
// one is already in flight. finishOp must be called (deferred in the worker
// goroutine) once the operation completes.
func (h *Host) tryStartOp(desc string) bool {
	h.opMu.Lock()
	defer h.opMu.Unlock()
	if h.opRunning != "" {
		return false
	}
	h.opRunning = desc
	return true
}

// finishOp releases the long-running-operation slot.
func (h *Host) finishOp() {
	h.opMu.Lock()
	h.opRunning = ""
	h.opMu.Unlock()
}

// opInFlight reports the description of the long-running operation currently
// holding the slot, if any. It is a read-only peek: a quick-action does not take
// the slot but a destructive delete consults it, refusing to mutate VMs while a
// spawn or k8s create/destroy is bootstrapping or cloning on the same cluster.
func (h *Host) opInFlight() (string, bool) {
	h.opMu.Lock()
	defer h.opMu.Unlock()
	return h.opRunning, h.opRunning != ""
}

// errOpBusy is the rejection returned when a spawn or k8s operation is asked for
// while another is already running.
var errOpBusy = errors.New("another VM or cluster operation is already running; wait for it to finish")

// NewHost builds a Host reading framed requests from in and writing framed
// responses to out.
func NewHost(in io.Reader, out io.Writer) *Host {
	return &Host{in: in, out: out, watchers: map[string]chan struct{}{}}
}

// send writes one frame, serialized against concurrent watch events.
func (h *Host) send(v any) {
	h.writeMu.Lock()
	defer h.writeMu.Unlock()
	if err := WriteJSON(h.out, v); err != nil {
		log.Printf("proxkey: write frame: %v", err)
	}
}

// event pushes an unsolicited event frame.
func (h *Host) event(v map[string]any) { h.send(v) }

// Run reads and dispatches requests until stdin closes.
func (h *Host) Run() error {
	logging.Info("native host session start")
	defer logging.Info("native host session end")
	defer h.stopAllWatchers()
	for {
		payload, err := ReadMessage(h.in)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return nil // Chrome closed the port
			}
			logging.Error("native host read error", "err", err.Error())
			return err
		}
		var req Request
		if err := json.Unmarshal(payload, &req); err != nil {
			logging.Warn("native host malformed request", "err", err.Error())
			h.send(Response{ID: "0", OK: false, Error: "malformed request JSON: " + err.Error()})
			continue
		}
		// Log the command and its routing fields only — never the full payload,
		// which can carry a host/user for a bootstrap ssh.
		logging.Info("native host request", "cmd", req.Cmd, "endpoint", req.Endpoint, "vmid", req.VMID)
		h.dispatch(&req)
	}
}

// respondOK sends a success response.
func (h *Host) respondOK(req *Request, data any) {
	id := req.ID
	if id == "" {
		id = "0"
	}
	if data == nil {
		data = map[string]any{}
	}
	h.send(Response{ID: id, OK: true, Data: data})
}

// respondErr sends an error response.
func (h *Host) respondErr(req *Request, err error) {
	id := req.ID
	if id == "" {
		id = "0"
	}
	logging.Info("native host command error", "cmd", req.Cmd, "endpoint", req.Endpoint, "vmid", req.VMID, "err", err.Error())
	h.send(Response{ID: id, OK: false, Error: err.Error()})
}

// resolveEndpoint picks the endpoint named in the request, defaulting to the
// only configured endpoint when the name is omitted.
func resolveEndpoint(cfg *config.Config, name string) (config.Endpoint, error) {
	if name != "" {
		ep, ok := cfg.Find(name)
		if !ok {
			return config.Endpoint{}, fmt.Errorf("unknown endpoint %q", name)
		}
		return ep, nil
	}
	switch len(cfg.Endpoints) {
	case 0:
		return config.Endpoint{}, errors.New("no endpoints configured; run 'proxkey setup'")
	case 1:
		return cfg.Endpoints[0], nil
	default:
		return config.Endpoint{}, errors.New("multiple endpoints configured; specify \"endpoint\"")
	}
}

func (h *Host) dispatch(req *Request) {
	cfg, err := config.Load()
	if err != nil {
		h.respondErr(req, err)
		return
	}

	switch req.Cmd {
	case "endpoints":
		list := make([]map[string]string, 0, len(cfg.Endpoints))
		for _, e := range cfg.Endpoints {
			list = append(list, map[string]string{"name": e.Name, "api_url": e.APIURL})
		}
		h.respondOK(req, map[string]any{"endpoints": list})

	case "list":
		boxes, err := app.ListBoxes(cfg, req.Endpoint)
		if err != nil {
			h.respondErr(req, err)
			return
		}
		if boxes == nil {
			boxes = []app.Box{}
		}
		h.respondOK(req, map[string]any{"boxes": boxes})

	case "keyify":
		ep, err := resolveEndpoint(cfg, req.Endpoint)
		if err != nil {
			h.respondErr(req, err)
			return
		}
		if req.VMID == 0 {
			h.respondErr(req, errors.New("vmid is required"))
			return
		}
		res, err := app.Keyify(cfg, ep, fmt.Sprintf("%d", req.VMID), req.User, req.Host)
		if err != nil {
			h.respondErr(req, err)
			return
		}
		h.respondOK(req, res)

	case "revoke":
		ep, err := resolveEndpoint(cfg, req.Endpoint)
		if err != nil {
			h.respondErr(req, err)
			return
		}
		if req.VMID == 0 {
			h.respondErr(req, errors.New("vmid is required"))
			return
		}
		if _, err := app.Revoke(cfg, ep, fmt.Sprintf("%d", req.VMID)); err != nil {
			h.respondErr(req, err)
			return
		}
		h.respondOK(req, map[string]any{})

	case "guestAction":
		ep, err := resolveEndpoint(cfg, req.Endpoint)
		if err != nil {
			h.respondErr(req, err)
			return
		}
		if req.VMID == 0 {
			h.respondErr(req, errors.New("vmid is required"))
			return
		}
		action := strings.TrimSpace(req.Action)
		if !app.ValidGuestAction(action) {
			h.respondErr(req, fmt.Errorf("unknown guest action %q; want start, shutdown, reboot, or delete", action))
			return
		}
		if action == "delete" {
			// Cheap host-side backstop behind the popup's typed confirmation: a
			// delete must carry a non-empty confirm. app.GuestAction then enforces
			// the authoritative check that confirm equals the guest's real name.
			if strings.TrimSpace(req.Confirm) == "" {
				h.respondErr(req, errors.New("delete not confirmed: the request must echo the guest name in \"confirm\""))
				return
			}
			// A delete mutates VMs, so refuse it while a spawn or k8s operation is
			// bootstrapping/cloning — the two could otherwise race on the same node.
			// Quick actions never take the slot themselves; this only reads it.
			if desc, busy := h.opInFlight(); busy {
				h.respondErr(req, fmt.Errorf("cannot delete while %q is running; wait for it to finish", desc))
				return
			}
		}
		// Lifecycle quick-actions run synchronously: each underlying task finishes
		// inside the request window for a single guest, so the popup gets one result
		// frame rather than the streamed events spawn / k8s use.
		res, err := app.GuestAction(cfg, ep, fmt.Sprintf("%d", req.VMID), action, req.Confirm)
		if err != nil {
			h.respondErr(req, err)
			return
		}
		h.respondOK(req, res)

	case "status":
		ep, err := resolveEndpoint(cfg, req.Endpoint)
		if err != nil {
			h.respondErr(req, err)
			return
		}
		keyified, alias := app.Status(cfg, ep, req.VMID)
		data := map[string]any{"keyified": keyified}
		if keyified && alias != "" {
			data["alias"] = alias
		}
		h.respondOK(req, data)

	case "nodes":
		ep, err := resolveEndpoint(cfg, req.Endpoint)
		if err != nil {
			h.respondErr(req, err)
			return
		}
		names, err := app.NodeNames(ep)
		if err != nil {
			h.respondErr(req, err)
			return
		}
		if names == nil {
			names = []string{}
		}
		h.respondOK(req, map[string]any{"nodes": names})

	case "spawn":
		ep, err := resolveEndpoint(cfg, req.Endpoint)
		if err != nil {
			h.respondErr(req, err)
			return
		}
		name := strings.TrimSpace(req.Name)
		if name == "" {
			h.respondErr(req, errors.New("name is required"))
			return
		}
		if !app.ValidGuestName(name) {
			h.respondErr(req, fmt.Errorf("invalid VM name %q: use 1-63 letters, digits or internal hyphens (a DNS label)", name))
			return
		}
		if strings.TrimSpace(req.Node) == "" {
			h.respondErr(req, errors.New("node is required"))
			return
		}
		netMode, err := resolveNetMode(cfg, req.Net)
		if err != nil {
			h.respondErr(req, err)
			return
		}
		if !h.tryStartOp("spawn " + name) {
			h.respondErr(req, errOpBusy)
			return
		}
		// Spawn runs for minutes (template download, clone, boot, IP wait), far
		// longer than a native-messaging request should block. So we ack now and
		// stream the work as spawn-progress / spawn-done / spawn-error events,
		// the same unsolicited-frame pattern the watch system uses. The extension
		// keeps the port open for the duration (mirroring an armed watch) so the
		// host process — and this goroutine — survives until the VM is up.
		h.startSpawn(cfg, ep, app.SpawnOptions{
			Name:      name,
			Node:      req.Node,
			OSVersion: req.OS,
			Cores:     req.Cores,
			MemoryMB:  req.Mem,
			DiskGB:    req.Disk,
			Storage:   req.Storage,
			Template:  "auto",
		}, netMode)
		h.respondOK(req, map[string]any{"spawning": true, "endpoint": ep.Name, "name": name, "node": req.Node, "net": string(netMode)})

	case "k8sCreate":
		ep, err := resolveEndpoint(cfg, req.Endpoint)
		if err != nil {
			h.respondErr(req, err)
			return
		}
		cluster := strings.TrimSpace(req.Cluster)
		if cluster == "" {
			h.respondErr(req, errors.New("cluster name is required"))
			return
		}
		if err := app.ValidateClusterName(cluster); err != nil {
			h.respondErr(req, err)
			return
		}
		if strings.TrimSpace(req.Node) == "" {
			h.respondErr(req, errors.New("node is required"))
			return
		}
		netMode, err := resolveNetMode(cfg, req.Net)
		if err != nil {
			h.respondErr(req, err)
			return
		}
		if !h.tryStartOp("k8s create " + cluster) {
			h.respondErr(req, errOpBusy)
			return
		}
		// A cluster create runs ~8-10 minutes for three nodes (N spawns, snap
		// installs, joins, addons, kubeconfig merge). Like spawn it acks now and
		// streams k8s-progress / k8s-done / k8s-error events for the duration.
		h.startK8sCreate(cfg, ep, app.K8sCreateOptions{
			Cluster:   cluster,
			Nodes:     req.Nodes,
			Node:      req.Node,
			OSVersion: req.OS,
			Cores:     req.Cores,
			MemoryMB:  req.Mem,
			DiskGB:    req.Disk,
			Storage:   req.Storage,
			Addons:    splitAddons(req.Addons),
			Net:       netMode,
		})
		h.respondOK(req, map[string]any{"creating": true, "endpoint": ep.Name, "cluster": cluster, "node": req.Node, "net": string(netMode)})

	case "netInfo":
		// Everything the popup needs to render a network-mode selector, and to
		// label guests with their overlay address. All of it is local: the config
		// says which modes are configured, and the Nebula CA directory already
		// records name -> overlay address, so no guest is contacted and no API
		// call is made. That is what makes this safe to call while painting a list.
		data := map[string]any{"modes": app.NetStatus(cfg)}
		if cfg.Nebula != nil {
			if ips, err := app.NebulaAssignedIPs(*cfg.Nebula); err == nil {
				data["overlayIPs"] = ips
			} else {
				// A missing nebula-cert or an unreadable CA directory must not fail
				// the whole query — the mode list is still useful.
				logging.Info("netInfo: could not read the nebula certificate inventory", "err", err.Error())
				data["overlayIPs"] = map[string]string{}
			}
		} else {
			data["overlayIPs"] = map[string]string{}
		}
		h.respondOK(req, data)

	case "k8sList":
		clusters, err := app.K8sList(cfg, req.Endpoint)
		if err != nil {
			h.respondErr(req, err)
			return
		}
		if clusters == nil {
			clusters = []app.K8sCluster{}
		}
		h.respondOK(req, map[string]any{"clusters": clusters})

	case "k8sDestroy":
		ep, err := resolveEndpoint(cfg, req.Endpoint)
		if err != nil {
			h.respondErr(req, err)
			return
		}
		cluster := strings.TrimSpace(req.Cluster)
		if cluster == "" {
			h.respondErr(req, errors.New("cluster name is required"))
			return
		}
		if err := app.ValidateClusterName(cluster); err != nil {
			h.respondErr(req, err)
			return
		}
		// Destroy is irreversible, so the host refuses unless the request echoes
		// the exact cluster name — a backstop behind the popup's typed
		// confirmation, so a stray or replayed frame cannot delete a cluster.
		if strings.TrimSpace(req.Confirm) != cluster {
			h.respondErr(req, errors.New("destroy not confirmed: the request must echo the cluster name in \"confirm\""))
			return
		}
		if !h.tryStartOp("k8s destroy " + cluster) {
			h.respondErr(req, errOpBusy)
			return
		}
		h.startK8sDestroy(cfg, ep, cluster)
		h.respondOK(req, map[string]any{"destroying": true, "endpoint": ep.Name, "cluster": cluster})

	case "watch-start":
		ep, err := resolveEndpoint(cfg, req.Endpoint)
		if err != nil {
			h.respondErr(req, err)
			return
		}
		// req.VMID is a hint from the create wizard. When present the watcher
		// touches only that guest; when absent it falls back to a bounded
		// "next new guest" watch rather than an open-ended one.
		scope := app.WatchScope{VMID: req.VMID}
		if err := h.startWatch(cfg, ep, scope); err != nil {
			h.respondErr(req, err)
			return
		}
		h.respondOK(req, map[string]any{"scope": scope.Describe()})

	case "watch-stop":
		ep, err := resolveEndpoint(cfg, req.Endpoint)
		if err != nil {
			h.respondErr(req, err)
			return
		}
		h.stopWatch(ep.Name)
		h.respondOK(req, map[string]any{})

	default:
		h.respondErr(req, fmt.Errorf("unknown command %q", req.Cmd))
	}
}

// startSpawn runs a VM spawn in the background, streaming its milestones as
// spawn-progress events and its outcome as a single spawn-done or spawn-error
// event. It reuses h.wg so an in-flight spawn keeps the host process alive until
// the VM is created even if Chrome disconnects mid-flight — the operation runs
// to completion host-side regardless of the popup's lifetime.
func (h *Host) startSpawn(cfg *config.Config, ep config.Endpoint, opts app.SpawnOptions, netMode app.NetMode) {
	endpoint := ep.Name
	name := opts.Name
	opts.Progress = func(msg string) {
		h.event(map[string]any{
			"event": "spawn-progress", "endpoint": endpoint, "name": name, "message": msg,
		})
	}
	h.wg.Add(1)
	go func() {
		defer h.wg.Done()
		defer h.finishOp()
		// SpawnWithNet is the same entry point the CLI uses, so a guest created
		// from the popup gets exactly the addressing a guest created from the
		// terminal does. The extension never supplies an explicit address — the
		// form offers auto-allocation only — so the override is always empty.
		res, err := app.SpawnWithNet(cfg, ep, opts, netMode, "")
		if err != nil {
			logging.Error("native host spawn failed", "endpoint", endpoint, "name", name, "err", err.Error())
			h.event(map[string]any{
				"event": "spawn-error", "endpoint": endpoint, "name": name, "message": err.Error(),
			})
			return
		}
		logging.Info("native host spawn done", "endpoint", endpoint, "name", res.Name, "vmid", res.VMID, "host", res.Host)
		frame := map[string]any{
			"event": "spawn-done", "endpoint": endpoint,
			"vmid": res.VMID, "name": res.Name, "node": res.Node,
			"host": res.Host, "alias": res.Alias, "user": res.User,
		}
		if res.OverlayIP != "" {
			frame["overlay_ip"] = res.OverlayIP
		}
		if res.Warning != "" {
			frame["warning"] = res.Warning
		}
		h.event(frame)
	}()
}

// startK8sCreate runs a cluster create in the background, narrating milestones as
// k8s-progress events and its outcome as a single k8s-done or k8s-error event. It
// follows startSpawn's conventions exactly: h.wg keeps the host alive to
// completion even if Chrome disconnects, and finishOp releases the single-op slot
// when done. The K8sCreate progress hook already emits per-node, per-stage
// milestones (which VM, spawning/installing/joining/addons/merge), so wiring it
// straight to the event stream gives the popup granular progress for free.
func (h *Host) startK8sCreate(cfg *config.Config, ep config.Endpoint, opts app.K8sCreateOptions) {
	endpoint := ep.Name
	cluster := opts.Cluster
	progress := func(msg string) {
		h.event(map[string]any{
			"event": "k8s-progress", "op": "create", "endpoint": endpoint, "cluster": cluster, "message": msg,
		})
	}
	h.wg.Add(1)
	go func() {
		defer h.wg.Done()
		defer h.finishOp()
		res, err := app.K8sCreate(cfg, ep, opts, progress)
		if err != nil {
			logging.Error("native host k8s create failed", "endpoint", endpoint, "cluster", cluster, "err", err.Error())
			h.event(map[string]any{
				"event": "k8s-error", "op": "create", "endpoint": endpoint, "cluster": cluster, "message": err.Error(),
			})
			return
		}
		logging.Info("native host k8s create done", "endpoint", endpoint, "cluster", res.Cluster, "nodes", len(res.Nodes), "config_merged", res.ConfigMerged)
		h.event(k8sCreateDoneFrame(endpoint, res))
	}()
}

// startK8sDestroy tears a cluster down in the background, narrating milestones as
// k8s-progress events (op "destroy") and its outcome as k8s-done / k8s-error. The
// typed confirmation was already enforced at the command boundary, so the confirm
// callback here always proceeds.
func (h *Host) startK8sDestroy(cfg *config.Config, ep config.Endpoint, cluster string) {
	endpoint := ep.Name
	progress := func(msg string) {
		h.event(map[string]any{
			"event": "k8s-progress", "op": "destroy", "endpoint": endpoint, "cluster": cluster, "message": msg,
		})
	}
	confirm := func([]app.K8sNode) (bool, error) { return true, nil }
	h.wg.Add(1)
	go func() {
		defer h.wg.Done()
		defer h.finishOp()
		res, err := app.K8sDestroy(cfg, ep, cluster, confirm, progress)
		if err != nil {
			logging.Error("native host k8s destroy failed", "endpoint", endpoint, "cluster", cluster, "err", err.Error())
			h.event(map[string]any{
				"event": "k8s-error", "op": "destroy", "endpoint": endpoint, "cluster": cluster, "message": err.Error(),
			})
			return
		}
		logging.Info("native host k8s destroy done", "endpoint", endpoint, "cluster", res.Cluster, "deleted", len(res.Deleted))
		deleted := make([]map[string]any, 0, len(res.Deleted))
		for _, n := range res.Deleted {
			deleted = append(deleted, map[string]any{"vmid": n.VMID, "name": n.Name, "node": n.Node})
		}
		frame := map[string]any{
			"event": "k8s-done", "op": "destroy", "endpoint": endpoint,
			"cluster": res.Cluster, "deleted": deleted,
		}
		if res.Warning != "" {
			frame["warning"] = res.Warning
		}
		h.event(frame)
	}()
}

// k8sCreateDoneFrame converts a completed create into its k8s-done wire frame.
func k8sCreateDoneFrame(endpoint string, res app.K8sCreateResult) map[string]any {
	nodes := make([]map[string]any, 0, len(res.Nodes))
	for _, n := range res.Nodes {
		node := map[string]any{
			"vmid": n.VMID, "name": n.Name, "node": n.Node, "host": n.Host, "role": n.Role,
		}
		// The overlay address is the stable one, so the popup shows it beside the
		// DHCP lease rather than instead of it — both are true and they mean
		// different things.
		if n.OverlayIP != "" {
			node["overlay_ip"] = n.OverlayIP
		}
		nodes = append(nodes, node)
	}
	frame := map[string]any{
		"event": "k8s-done", "op": "create", "endpoint": endpoint,
		"cluster": res.Cluster, "context": res.Context, "node1_ip": res.Node1IP,
		"nodes": nodes, "addons": res.Addons, "config_merged": res.ConfigMerged,
	}
	if res.Net != "" {
		frame["net"] = res.Net
	}
	if res.Network != "" {
		frame["network"] = res.Network
	}
	if res.Warning != "" {
		frame["warning"] = res.Warning
	}
	return frame
}

// splitAddons parses a comma-separated addon list into a trimmed, non-empty
// slice. It mirrors the CLI's parsing so the extension and command line accept
// the same input.
func splitAddons(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

// startWatch begins (or restarts) a background watcher for an endpoint.
func (h *Host) startWatch(cfg *config.Config, ep config.Endpoint, scope app.WatchScope) error {
	h.watchMu.Lock()
	defer h.watchMu.Unlock()
	if _, running := h.watchers[ep.Name]; running {
		return nil // already watching; idempotent
	}
	w, err := app.NewWatcher(cfg, ep, scope)
	if err != nil {
		return err
	}
	if err := w.Prime(); err != nil {
		return err
	}
	stop := make(chan struct{})
	h.watchers[ep.Name] = stop

	h.wg.Add(1)
	go func() {
		defer h.wg.Done()
		w.Run(stop, app.PollInterval, func(ev app.WatchEvent) {
			h.event(eventFrame(ev))
		})
		// A scoped watcher retires on its own once it has keyified its guest or
		// outlived its TTL. Drop it from the registry so a later watch-start is
		// not silently treated as "already watching" against a dead watcher.
		h.watchMu.Lock()
		if cur, ok := h.watchers[ep.Name]; ok && cur == stop {
			delete(h.watchers, ep.Name)
		}
		h.watchMu.Unlock()
	}()
	return nil
}

// stopWatch halts a watcher if running.
func (h *Host) stopWatch(name string) {
	h.watchMu.Lock()
	stop, ok := h.watchers[name]
	if ok {
		delete(h.watchers, name)
	}
	h.watchMu.Unlock()
	if ok {
		close(stop)
	}
}

// stopAllWatchers halts every watcher and waits for them to exit.
func (h *Host) stopAllWatchers() {
	h.watchMu.Lock()
	for name, stop := range h.watchers {
		close(stop)
		delete(h.watchers, name)
	}
	h.watchMu.Unlock()
	h.wg.Wait()
}

// eventFrame converts a WatchEvent into its wire representation.
func eventFrame(ev app.WatchEvent) map[string]any {
	switch ev.Kind {
	case "created":
		return map[string]any{
			"event": "created", "endpoint": ev.Endpoint, "vmid": ev.VMID, "type": ev.Type,
		}
	case "keyified":
		return map[string]any{
			"event": "keyified", "endpoint": ev.Endpoint, "vmid": ev.VMID,
			"name": ev.Name, "alias": ev.Alias, "host": ev.Host,
			"warning": ev.Message,
		}
	case "skipped":
		return map[string]any{
			"event": "skipped", "endpoint": ev.Endpoint, "vmid": ev.VMID,
			"type": ev.Type, "message": ev.Message,
		}
	case "expired":
		return map[string]any{
			"event": "expired", "endpoint": ev.Endpoint, "message": ev.Message,
		}
	default:
		msg := ev.Message
		if msg == "" {
			msg = "unknown error"
		}
		if ev.VMID != 0 {
			msg = fmt.Sprintf("vmid %d: %s", ev.VMID, msg)
		}
		return map[string]any{"event": "error", "message": msg}
	}
}

// resolveNetMode validates a requested network mode from an untrusted caller and
// confirms it is usable.
//
// Two gates, deliberately separate. The first is an allowlist: the popup is not
// a trusted input surface, so an unknown value is rejected by name rather than
// passed through to be interpreted somewhere further in. The second is the
// configuration check, which matters more here than on the CLI: the CLI can
// offer to run setup interactively, and the host cannot — there is nobody on the
// other end of a pipe to answer a prompt — so it returns the exact command to
// run and lets the extension show it.
func resolveNetMode(cfg *config.Config, raw string) (app.NetMode, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return app.NetDHCP, nil
	}
	if !app.ValidNetMode(s) {
		return "", fmt.Errorf("unknown network mode %q; want dhcp, static, nebula, or tailscale", s)
	}
	mode, err := app.ParseNetMode(s)
	if err != nil {
		return "", err
	}
	if err := app.CheckNetConfigured(cfg, mode); err != nil {
		return "", err
	}
	return mode, nil
}
