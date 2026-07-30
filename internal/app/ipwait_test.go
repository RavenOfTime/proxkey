package app

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/RavenOfTime/proxkey/internal/config"
	"github.com/RavenOfTime/proxkey/internal/proxmox"
)

// TestSpawnIPWaitWindowIsGenerous guards the first-boot timing: a 26.04 cloud
// image installs qemu-guest-agent well into the first boot, so the IP wait must
// allow several minutes. A regression back to a 3-minute window would time out
// on healthy VMs.
func TestSpawnIPWaitWindowIsGenerous(t *testing.T) {
	if spawnIPWaitTimeout < 6*time.Minute {
		t.Errorf("spawnIPWaitTimeout = %v, want >= 6m so a slow 26.04 first boot is not failed prematurely", spawnIPWaitTimeout)
	}
	if spawnIPProgressInterval <= 0 || spawnIPProgressInterval > time.Minute {
		t.Errorf("spawnIPProgressInterval = %v, want a small positive interval so a long wait reports progress", spawnIPProgressInterval)
	}
}

// TestWaitForQemuIPReturnsAgentIPImmediately asserts the wait returns the agent
// address the instant the agent answers, without consuming the full window and
// without needing the ARP fallback.
func TestWaitForQemuIPReturnsAgentIPImmediately(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/agent/network-get-interfaces") {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"data":{"result":[
				{"name":"lo","hardware-address":"00:00:00:00:00:00","ip-addresses":[{"ip-address":"127.0.0.1","ip-address-type":"ipv4","prefix":8}]},
				{"name":"ens18","hardware-address":"bc:24:11:00:00:01","ip-addresses":[{"ip-address":"10.0.0.27","ip-address-type":"ipv4","prefix":24}]}
			]}}`))
			return
		}
		http.Error(w, "unexpected path "+r.URL.Path, http.StatusNotImplemented)
	}))
	defer srv.Close()

	client := proxmox.New(srv.URL, "root@pam!t", "secret", proxmox.Options{Insecure: true})
	res := proxmox.Resource{Type: "qemu", VMID: 106, Name: "web", Node: "pve2", Status: "running"}

	var progressCalls int
	start := time.Now()
	ip, err := waitForQemuIP(context.Background(), client, config.Endpoint{Name: "home"}, res, 6*time.Minute, func(string) { progressCalls++ })
	if err != nil {
		t.Fatalf("waitForQemuIP: %v", err)
	}
	if ip != "10.0.0.27" {
		t.Errorf("ip = %q, want 10.0.0.27 (the agent-reported address)", ip)
	}
	if elapsed := time.Since(start); elapsed > 30*time.Second {
		t.Errorf("wait took %v; a live agent must be picked up immediately, not after a delay", elapsed)
	}
	if progressCalls != 0 {
		t.Errorf("progress fired %d times on an immediate success; want 0", progressCalls)
	}
}

// TestResolveNodeIPTargetsVMNodeNotEndpoint proves the ARP fallback (and every
// other node-SSH path) reaches the node the VM actually runs on. When the
// endpoint is pve1 but the VM was scheduled onto pve2, resolving the VM's node
// must return pve2's link address, never the endpoint's.
func TestResolveNodeIPTargetsVMNodeNotEndpoint(t *testing.T) {
	nodes := []proxmox.ClusterNode{
		{Node: "pve1", Name: "pve1", Ring0Addr: "10.0.0.11"},
		{Node: "pve2", Name: "pve2", Ring0Addr: "10.0.0.12"},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/cluster/config/nodes") {
			w.Header().Set("Content-Type", "application/json")
			body, _ := json.Marshal(map[string]any{"data": nodes})
			w.Write(body)
			return
		}
		http.Error(w, "unexpected path "+r.URL.Path, http.StatusNotImplemented)
	}))
	defer srv.Close()

	client := proxmox.New(srv.URL, "root@pam!t", "secret", proxmox.Options{Insecure: true})
	ep := config.Endpoint{Name: "home", APIURL: "https://10.0.0.11:8006"}

	got, err := resolveNodeIP(client, ep, "pve2")
	if err != nil {
		t.Fatalf("resolveNodeIP: %v", err)
	}
	if got != "10.0.0.12" {
		t.Errorf("resolveNodeIP(pve2) = %q, want 10.0.0.12 (the VM's node), not the endpoint 10.0.0.11", got)
	}
}
