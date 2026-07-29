package proxmox

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestQemuLifecycleEndpoints pins the paths and methods of the QEMU power
// operations added for the extension's per-guest quick-actions, and confirms
// each returns the task UPID the API reports.
func TestQemuLifecycleEndpoints(t *testing.T) {
	cases := []struct {
		name     string
		call     func(c *Client) (string, error)
		wantPath string
		wantVerb string
	}{
		{"shutdown", func(c *Client) (string, error) { return c.ShutdownQemu("pve1", 142) },
			"/api2/json/nodes/pve1/qemu/142/status/shutdown", http.MethodPost},
		{"reboot", func(c *Client) (string, error) { return c.RebootQemu("pve1", 142) },
			"/api2/json/nodes/pve1/qemu/142/status/reboot", http.MethodPost},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var gotPath, gotVerb string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotPath, gotVerb = r.URL.Path, r.Method
				w.Write([]byte(`{"data":"UPID:pve1:0001:qmop::root@pam:"}`))
			}))
			defer srv.Close()
			c := New(srv.URL, "t", "s", Options{Insecure: true})
			upid, err := tc.call(c)
			if err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
			if gotPath != tc.wantPath {
				t.Errorf("path = %q, want %q", gotPath, tc.wantPath)
			}
			if gotVerb != tc.wantVerb {
				t.Errorf("method = %q, want %q", gotVerb, tc.wantVerb)
			}
			if upid == "" {
				t.Error("expected a task UPID back")
			}
		})
	}
}

// TestLxcLifecycleEndpoints pins the paths and methods of the LXC power
// operations. delete must be a DELETE that carries the purge query parameters.
func TestLxcLifecycleEndpoints(t *testing.T) {
	cases := []struct {
		name      string
		call      func(c *Client) (string, error)
		wantPath  string
		wantVerb  string
		wantQuery string // required substring of RawQuery ("" = none)
	}{
		{"start", func(c *Client) (string, error) { return c.StartLxc("pve1", 200) },
			"/api2/json/nodes/pve1/lxc/200/status/start", http.MethodPost, ""},
		{"stop", func(c *Client) (string, error) { return c.StopLxc("pve1", 200) },
			"/api2/json/nodes/pve1/lxc/200/status/stop", http.MethodPost, ""},
		{"shutdown", func(c *Client) (string, error) { return c.ShutdownLxc("pve1", 200) },
			"/api2/json/nodes/pve1/lxc/200/status/shutdown", http.MethodPost, ""},
		{"reboot", func(c *Client) (string, error) { return c.RebootLxc("pve1", 200) },
			"/api2/json/nodes/pve1/lxc/200/status/reboot", http.MethodPost, ""},
		{"delete", func(c *Client) (string, error) { return c.DeleteLxc("pve1", 200) },
			"/api2/json/nodes/pve1/lxc/200", http.MethodDelete, "purge=1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var gotPath, gotVerb, gotQuery string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotPath, gotVerb, gotQuery = r.URL.Path, r.Method, r.URL.RawQuery
				w.Write([]byte(`{"data":"UPID:pve1:0001:vzop::root@pam:"}`))
			}))
			defer srv.Close()
			c := New(srv.URL, "t", "s", Options{Insecure: true})
			upid, err := tc.call(c)
			if err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
			if gotPath != tc.wantPath {
				t.Errorf("path = %q, want %q", gotPath, tc.wantPath)
			}
			if gotVerb != tc.wantVerb {
				t.Errorf("method = %q, want %q", gotVerb, tc.wantVerb)
			}
			if tc.wantQuery != "" && !strings.Contains(gotQuery, tc.wantQuery) {
				t.Errorf("query = %q, want it to contain %q", gotQuery, tc.wantQuery)
			}
			if upid == "" {
				t.Error("expected a task UPID back")
			}
		})
	}
}
