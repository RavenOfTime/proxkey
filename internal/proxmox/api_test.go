package proxmox

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

const testKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI+Ab/Cd= test@host"

func TestEncodeSSHKeys_SpacesAsPercent20(t *testing.T) {
	got := EncodeSSHKeys(testKey)
	if strings.Contains(got, "+") {
		t.Fatalf("encoded value must not contain a raw '+' (Proxmox rejects it): %q", got)
	}
	if !strings.Contains(got, "%20") {
		t.Fatalf("spaces must be encoded as %%20, got %q", got)
	}
	// The literal '+' inside the base64 body must survive as %2B.
	if !strings.Contains(got, "%2B") {
		t.Fatalf("literal '+' in key body must encode to %%2B, got %q", got)
	}
	if !strings.Contains(got, "%2F") {
		t.Fatalf("literal '/' in key body must encode to %%2F, got %q", got)
	}
}

// TestEncodeSSHKeys_SingleDecodeRoundTrip asserts the core Proxmox quirk: the
// value we place into the form must itself be URL-encoded, so that after the
// API layer decodes the form body once, the stored value is the single-encoded
// key which URL-decodes back to the original.
func TestEncodeSSHKeys_SingleDecodeRoundTrip(t *testing.T) {
	encoded := EncodeSSHKeys(testKey)
	decoded, err := url.QueryUnescape(encoded)
	if err != nil {
		t.Fatalf("QueryUnescape: %v", err)
	}
	if decoded != testKey {
		t.Fatalf("round trip mismatch:\n got  %q\n want %q", decoded, testKey)
	}
}

// TestSetQemuSSHKeys_WireFormat drives the real client against httptest and
// verifies the double-encoding end to end from the server's point of view.
func TestSetQemuSSHKeys_WireFormat(t *testing.T) {
	var gotPath, gotAuth, gotStored string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		if err := r.ParseForm(); err != nil {
			t.Errorf("ParseForm: %v", err)
		}
		// This is what Proxmox would persist into the VM config.
		gotStored = r.PostFormValue("sshkeys")
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"data":null}`))
	}))
	defer srv.Close()

	c := New(srv.URL, "root@pam!proxkey", "s3cr3t", Options{Insecure: true})
	if err := c.SetQemuSSHKeys("pve1", 100, testKey); err != nil {
		t.Fatalf("SetQemuSSHKeys: %v", err)
	}

	if want := "/api2/json/nodes/pve1/qemu/100/config"; gotPath != want {
		t.Errorf("path = %q, want %q", gotPath, want)
	}
	if want := "PVEAPIToken=root@pam!proxkey=s3cr3t"; gotAuth != want {
		t.Errorf("auth = %q, want %q", gotAuth, want)
	}
	// The stored value must still be URL-encoded (single layer).
	if !strings.Contains(gotStored, "%20") {
		t.Errorf("stored sshkeys should remain URL-encoded with %%20, got %q", gotStored)
	}
	// And decoding it once must reproduce the original key exactly.
	final, err := url.QueryUnescape(gotStored)
	if err != nil {
		t.Fatalf("QueryUnescape stored value: %v", err)
	}
	if final != testKey {
		t.Errorf("final key = %q, want %q", final, testKey)
	}
}

func TestSetLXCSSHKeys_SingleEncoded(t *testing.T) {
	var stored, path string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		r.ParseForm()
		stored = r.PostFormValue("ssh-public-keys")
		w.Write([]byte(`{"data":null}`))
	}))
	defer srv.Close()

	c := New(srv.URL, "root@pam!t", "x", Options{Insecure: true})
	if err := c.SetLXCSSHKeys("pve1", 200, testKey); err != nil {
		t.Fatalf("SetLXCSSHKeys: %v", err)
	}
	if want := "/api2/json/nodes/pve1/lxc/200/config"; path != want {
		t.Errorf("path = %q, want %q", path, want)
	}
	// LXC takes the key verbatim (ordinary parameter, no double encoding).
	if strings.TrimSpace(stored) != testKey {
		t.Errorf("stored = %q, want %q", strings.TrimSpace(stored), testKey)
	}
}

func TestClusterResources(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("type"); got != "vm" {
			t.Errorf("type param = %q, want vm", got)
		}
		w.Write([]byte(`{"data":[
			{"id":"qemu/100","type":"qemu","vmid":100,"name":"web","node":"pve1","status":"running"},
			{"id":"lxc/200","type":"lxc","vmid":200,"name":"db","node":"pve2","status":"stopped","template":0},
			{"id":"qemu/900","type":"qemu","vmid":900,"name":"tpl","node":"pve1","status":"stopped","template":1}
		]}`))
	}))
	defer srv.Close()

	c := New(srv.URL, "t", "s", Options{Insecure: true})
	res, err := c.ClusterResources()
	if err != nil {
		t.Fatalf("ClusterResources: %v", err)
	}
	if len(res) != 3 {
		t.Fatalf("got %d resources, want 3", len(res))
	}
	if res[0].Name != "web" || res[0].VMID != 100 || res[0].Type != "qemu" {
		t.Errorf("unexpected first resource: %+v", res[0])
	}
	if res[1].IsTemplate() {
		t.Errorf("resource 200 should not be a template")
	}
	if !res[2].IsTemplate() {
		t.Errorf("resource 900 should be a template")
	}
}

func TestAgentIPv4_SkipsLoopback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"data":{"result":[
			{"name":"lo","ip-addresses":[{"ip-address-type":"ipv4","ip-address":"127.0.0.1"}]},
			{"name":"eth0","ip-addresses":[
				{"ip-address-type":"ipv6","ip-address":"fe80::1"},
				{"ip-address-type":"ipv4","ip-address":"10.0.0.42"}]}
		]}}`))
	}))
	defer srv.Close()

	c := New(srv.URL, "t", "s", Options{Insecure: true})
	ip, err := c.AgentIPv4("pve1", 100)
	if err != nil {
		t.Fatalf("AgentIPv4: %v", err)
	}
	if ip != "10.0.0.42" {
		t.Errorf("ip = %q, want 10.0.0.42", ip)
	}
}

func TestLXCIPv4_StripsCIDR(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"data":[
			{"name":"lo","inet":"127.0.0.1/8"},
			{"name":"eth0","inet":"10.0.0.55/24","hwaddr":"aa:bb:cc:dd:ee:ff"}
		]}`))
	}))
	defer srv.Close()

	c := New(srv.URL, "t", "s", Options{Insecure: true})
	ip, err := c.LXCIPv4("pve1", 200)
	if err != nil {
		t.Fatalf("LXCIPv4: %v", err)
	}
	if ip != "10.0.0.55" {
		t.Errorf("ip = %q, want 10.0.0.55", ip)
	}
}

func TestAgentFileWriteAndRead(t *testing.T) {
	const content = "ssh-ed25519 AAAA test@host\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/agent/file-write"):
			r.ParseForm()
			if r.PostFormValue("file") != "/root/.ssh/authorized_keys" {
				t.Errorf("file param = %q", r.PostFormValue("file"))
			}
			if r.PostFormValue("content") != content {
				t.Errorf("content param = %q, want %q", r.PostFormValue("content"), content)
			}
			w.Write([]byte(`{"data":null}`))
		case strings.HasSuffix(r.URL.Path, "/agent/file-read"):
			resp, _ := json.Marshal(map[string]any{
				"data": map[string]any{"content": content, "truncated": 0},
			})
			w.Write(resp)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
		}
	}))
	defer srv.Close()

	c := New(srv.URL, "t", "s", Options{Insecure: true})
	if err := c.AgentFileWrite("pve1", 100, "/root/.ssh/authorized_keys", content); err != nil {
		t.Fatalf("AgentFileWrite: %v", err)
	}
	got, err := c.AgentFileRead("pve1", 100, "/root/.ssh/authorized_keys")
	if err != nil {
		t.Fatalf("AgentFileRead: %v", err)
	}
	if got != content {
		t.Errorf("read = %q, want %q", got, content)
	}
}

func TestAPIErrorSurfacesStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "QEMU guest agent is not running", http.StatusInternalServerError)
	}))
	defer srv.Close()

	c := New(srv.URL, "t", "s", Options{Insecure: true})
	_, err := c.AgentFileRead("pve1", 100, "/root/.ssh/authorized_keys")
	if err == nil {
		t.Fatal("expected an error")
	}
	if StatusCode(err) != http.StatusInternalServerError {
		t.Errorf("StatusCode = %d, want 500", StatusCode(err))
	}
	if !strings.Contains(err.Error(), "guest agent is not running") {
		t.Errorf("error should carry the server message, got %v", err)
	}
}

func TestClusterTasks(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"data":[
			{"upid":"UPID:pve1:1:qmcreate::","node":"pve1","type":"qmcreate","id":"105","status":"OK","endtime":1700000000},
			{"upid":"UPID:pve1:2:vzcreate::","node":"pve1","type":"vzcreate","id":"106","status":"OK","endtime":0}
		]}`))
	}))
	defer srv.Close()

	c := New(srv.URL, "t", "s", Options{Insecure: true})
	tasks, err := c.ClusterTasks()
	if err != nil {
		t.Fatalf("ClusterTasks: %v", err)
	}
	if len(tasks) != 2 {
		t.Fatalf("got %d tasks, want 2", len(tasks))
	}
	if !tasks[0].Finished() {
		t.Error("task 0 should be finished")
	}
	if tasks[1].Finished() {
		t.Error("task 1 should not be finished")
	}
}

func TestParseVMID(t *testing.T) {
	if v, ok := ParseVMID(" 101 "); !ok || v != 101 {
		t.Errorf("ParseVMID(\" 101 \") = %d,%v", v, ok)
	}
	if _, ok := ParseVMID("web"); ok {
		t.Error("ParseVMID(\"web\") should fail")
	}
}
