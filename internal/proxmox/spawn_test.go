package proxmox

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestClusterNextID(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api2/json/cluster/nextid" {
			t.Errorf("path = %q", r.URL.Path)
		}
		// Proxmox returns the id as a JSON string.
		w.Write([]byte(`{"data":"142"}`))
	}))
	defer srv.Close()

	c := New(srv.URL, "t", "s", Options{Insecure: true})
	id, err := c.ClusterNextID()
	if err != nil {
		t.Fatalf("ClusterNextID: %v", err)
	}
	if id != 142 {
		t.Errorf("id = %d, want 142", id)
	}
}

func TestCloneQemuSendsFullCloneParams(t *testing.T) {
	var gotPath, gotNewID, gotFull, gotName, gotStorage string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		r.ParseForm()
		gotNewID = r.PostFormValue("newid")
		gotFull = r.PostFormValue("full")
		gotName = r.PostFormValue("name")
		gotStorage = r.PostFormValue("storage")
		w.Write([]byte(`{"data":"UPID:pve1:00001234:qmclone::root@pam:"}`))
	}))
	defer srv.Close()

	c := New(srv.URL, "t", "s", Options{Insecure: true})
	upid, err := c.CloneQemu("pve1", 9000, 142, "web", "local-lvm")
	if err != nil {
		t.Fatalf("CloneQemu: %v", err)
	}
	if want := "/api2/json/nodes/pve1/qemu/9000/clone"; gotPath != want {
		t.Errorf("path = %q, want %q", gotPath, want)
	}
	if gotNewID != "142" || gotFull != "1" || gotName != "web" || gotStorage != "local-lvm" {
		t.Errorf("clone params: newid=%q full=%q name=%q storage=%q", gotNewID, gotFull, gotName, gotStorage)
	}
	if upid == "" {
		t.Error("expected a task UPID back")
	}
}

func TestWaitTaskSucceedsAndFails(t *testing.T) {
	// A task that reports running once, then stops OK.
	calls := 0
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			w.Write([]byte(`{"data":{"status":"running"}}`))
			return
		}
		w.Write([]byte(`{"data":{"status":"stopped","exitstatus":"OK"}}`))
	}))
	defer okSrv.Close()
	c := New(okSrv.URL, "t", "s", Options{Insecure: true})
	if err := c.WaitTask("pve1", "UPID:x:y:z:", 30*time.Second); err != nil {
		t.Fatalf("WaitTask (ok): %v", err)
	}

	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"data":{"status":"stopped","exitstatus":"clone failed: no space left"}}`))
	}))
	defer failSrv.Close()
	c = New(failSrv.URL, "t", "s", Options{Insecure: true})
	err := c.WaitTask("pve1", "UPID:x:y:z:", 30*time.Second)
	if err == nil {
		t.Fatal("expected an error for a non-OK exit status")
	}
}

// A UPID is full of colons and an '@'; it must survive the round trip and route
// to the right handler rather than being split into extra path segments.
func TestTaskStatusHandlesColonHeavyUPID(t *testing.T) {
	const upid = "UPID:pve1:0001:qmclone::root@pam:"
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.Write([]byte(`{"data":{"status":"stopped","exitstatus":"OK"}}`))
	}))
	defer srv.Close()
	c := New(srv.URL, "t", "s", Options{Insecure: true})
	st, err := c.TaskStatus("pve1", upid)
	if err != nil {
		t.Fatalf("TaskStatus: %v", err)
	}
	if !st.OK() {
		t.Errorf("status = %+v, want OK", st)
	}
	if want := "/api2/json/nodes/pve1/tasks/" + upid + "/status"; gotPath != want {
		t.Errorf("routed path = %q, want %q", gotPath, want)
	}
}

func TestResizeAndStartAndConfig(t *testing.T) {
	var resizeDisk, resizeSize, configCores, startPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		switch {
		case r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/resize"):
			resizeDisk = r.PostFormValue("disk")
			resizeSize = r.PostFormValue("size")
			w.Write([]byte(`{"data":null}`))
		case r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/config"):
			configCores = r.PostFormValue("cores")
			w.Write([]byte(`{"data":null}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/status/start"):
			startPath = r.URL.Path
			w.Write([]byte(`{"data":"UPID:pve1:1:qmstart::"}`))
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			w.Write([]byte(`{"data":null}`))
		}
	}))
	defer srv.Close()

	c := New(srv.URL, "t", "s", Options{Insecure: true})
	if err := c.ResizeQemuDisk("pve1", 142, "scsi0", "10G"); err != nil {
		t.Fatalf("ResizeQemuDisk: %v", err)
	}
	if resizeDisk != "scsi0" || resizeSize != "10G" {
		t.Errorf("resize params: disk=%q size=%q", resizeDisk, resizeSize)
	}

	form := map[string][]string{"cores": {"4"}}
	if err := c.SetQemuConfig("pve1", 142, form); err != nil {
		t.Fatalf("SetQemuConfig: %v", err)
	}
	if configCores != "4" {
		t.Errorf("config cores = %q, want 4", configCores)
	}

	upid, err := c.StartQemu("pve1", 142)
	if err != nil {
		t.Fatalf("StartQemu: %v", err)
	}
	if startPath != "/api2/json/nodes/pve1/qemu/142/status/start" {
		t.Errorf("start path = %q", startPath)
	}
	if upid == "" {
		t.Error("expected a task UPID from start")
	}
}

func TestStorageInfoSupports(t *testing.T) {
	s := StorageInfo{Content: "images,rootdir"}
	if !s.Supports("images") {
		t.Error("images should be supported")
	}
	if s.Supports("snippets") {
		t.Error("snippets must not be reported when absent")
	}
	if !(StorageInfo{Content: "iso, vztmpl , snippets"}).Supports("snippets") {
		t.Error("whitespace around content items must be tolerated")
	}
}

func TestNodeStoragesFiltering(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"data":[
			{"storage":"local","type":"dir","content":"iso,vztmpl,backup","active":1,"enabled":1},
			{"storage":"local-lvm","type":"lvmthin","content":"images,rootdir","active":1,"enabled":1}
		]}`))
	}))
	defer srv.Close()
	c := New(srv.URL, "t", "s", Options{Insecure: true})
	st, err := c.NodeStorages("pve1")
	if err != nil {
		t.Fatalf("NodeStorages: %v", err)
	}
	if len(st) != 2 {
		t.Fatalf("got %d storages, want 2", len(st))
	}
	if !st[1].Supports("images") {
		t.Error("local-lvm should accept images")
	}
}
