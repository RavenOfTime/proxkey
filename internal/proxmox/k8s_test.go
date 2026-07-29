package proxmox

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestStopQemuPostsToStatusStop(t *testing.T) {
	var gotMethod, gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		w.Write([]byte(`{"data":"UPID:pve1:1:qmstop::"}`))
	}))
	defer srv.Close()

	c := New(srv.URL, "t", "s", Options{Insecure: true})
	upid, err := c.StopQemu("pve1", 142)
	if err != nil {
		t.Fatalf("StopQemu: %v", err)
	}
	if gotMethod != http.MethodPost {
		t.Errorf("method = %q, want POST", gotMethod)
	}
	if want := "/api2/json/nodes/pve1/qemu/142/status/stop"; gotPath != want {
		t.Errorf("path = %q, want %q", gotPath, want)
	}
	if upid == "" {
		t.Error("expected a task UPID back")
	}
}

func TestDeleteQemuIssuesDeleteWithPurge(t *testing.T) {
	var gotMethod, gotPath, gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotQuery = r.URL.RawQuery
		w.Write([]byte(`{"data":"UPID:pve1:1:qmdestroy::"}`))
	}))
	defer srv.Close()

	c := New(srv.URL, "t", "s", Options{Insecure: true})
	upid, err := c.DeleteQemu("pve1", 142)
	if err != nil {
		t.Fatalf("DeleteQemu: %v", err)
	}
	if gotMethod != http.MethodDelete {
		t.Errorf("method = %q, want DELETE", gotMethod)
	}
	if want := "/api2/json/nodes/pve1/qemu/142"; gotPath != want {
		t.Errorf("path = %q, want %q", gotPath, want)
	}
	if !strings.Contains(gotQuery, "purge=1") {
		t.Errorf("query = %q, want it to contain purge=1", gotQuery)
	}
	if upid == "" {
		t.Error("expected a task UPID back")
	}
}
