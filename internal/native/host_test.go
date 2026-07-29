package native

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/RavenOfTime/proxkey/internal/app"
	"github.com/RavenOfTime/proxkey/internal/config"
)

// --- helpers used by TestEventFrameShapes -----------------------------------

func watchEventCreated() app.WatchEvent {
	return app.WatchEvent{Kind: "created", Endpoint: "home", VMID: 105, Type: "qemu"}
}

func watchEventKeyified() app.WatchEvent {
	return app.WatchEvent{
		Kind: "keyified", Endpoint: "home", VMID: 105, Type: "qemu",
		Name: "web", Alias: "web", Host: "10.0.0.5",
	}
}

func watchEventError() app.WatchEvent {
	return app.WatchEvent{Kind: "error", Endpoint: "home", Message: "kaboom"}
}

// --- host round trip --------------------------------------------------------

// frame encodes v as a native-messaging frame.
func frame(t *testing.T, v any) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := WriteJSON(&buf, v); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// decodeFrames reads every frame from raw and unmarshals each into a map.
func decodeFrames(t *testing.T, raw []byte) []map[string]any {
	t.Helper()
	r := bytes.NewReader(raw)
	var out []map[string]any
	for {
		payload, err := ReadMessage(r)
		if err != nil {
			break
		}
		var m map[string]any
		if err := json.Unmarshal(payload, &m); err != nil {
			t.Fatalf("unmarshal frame: %v (%s)", err, payload)
		}
		out = append(out, m)
	}
	return out
}

func TestHostEndpointsCommand(t *testing.T) {
	t.Setenv("HOME", t.TempDir()) // empty config

	in := bytes.NewReader(frame(t, map[string]any{"id": 1, "cmd": "endpoints"}))
	var out bytes.Buffer
	if err := NewHost(in, &out).Run(); err != nil {
		t.Fatalf("Run: %v", err)
	}

	frames := decodeFrames(t, out.Bytes())
	if len(frames) != 1 {
		t.Fatalf("got %d frames, want 1", len(frames))
	}
	resp := frames[0]
	if resp["id"] != float64(1) {
		t.Errorf("id = %v, want 1", resp["id"])
	}
	if resp["ok"] != true {
		t.Fatalf("ok = %v, want true (error: %v)", resp["ok"], resp["error"])
	}
	data, ok := resp["data"].(map[string]any)
	if !ok {
		t.Fatalf("data is not an object: %v", resp["data"])
	}
	eps, ok := data["endpoints"].([]any)
	if !ok {
		t.Fatalf("endpoints is not an array: %v", data["endpoints"])
	}
	if len(eps) != 0 {
		t.Errorf("expected no endpoints with an empty config, got %v", eps)
	}
}

func TestHostUnknownCommand(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	in := bytes.NewReader(frame(t, map[string]any{"id": 42, "cmd": "nope"}))
	var out bytes.Buffer
	if err := NewHost(in, &out).Run(); err != nil {
		t.Fatalf("Run: %v", err)
	}

	frames := decodeFrames(t, out.Bytes())
	if len(frames) != 1 {
		t.Fatalf("got %d frames, want 1", len(frames))
	}
	resp := frames[0]
	if resp["ok"] != false {
		t.Errorf("ok = %v, want false", resp["ok"])
	}
	if resp["id"] != float64(42) {
		t.Errorf("id = %v, want 42", resp["id"])
	}
	if msg, _ := resp["error"].(string); msg == "" {
		t.Error("expected a non-empty error message")
	}
}

func TestHostMalformedFrame(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	var in bytes.Buffer
	if err := WriteMessage(&in, []byte("not json")); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := NewHost(&in, &out).Run(); err != nil {
		t.Fatalf("Run: %v", err)
	}
	frames := decodeFrames(t, out.Bytes())
	if len(frames) != 1 {
		t.Fatalf("got %d frames, want 1", len(frames))
	}
	if frames[0]["ok"] != false {
		t.Errorf("expected an error response, got %v", frames[0])
	}
}

// runHost feeds one request frame through a Host and returns the frames it
// wrote. It relies on the loop returning at EOF once the single request is
// served.
func runHost(t *testing.T, req any) []map[string]any {
	t.Helper()
	in := bytes.NewReader(frame(t, req))
	var out bytes.Buffer
	if err := NewHost(in, &out).Run(); err != nil {
		t.Fatalf("Run: %v", err)
	}
	return decodeFrames(t, out.Bytes())
}

// TestHostNodesRequiresEndpoint confirms the nodes command surfaces the
// no-endpoint error before it would ever touch the network.
func TestHostNodesRequiresEndpoint(t *testing.T) {
	t.Setenv("HOME", t.TempDir()) // empty config -> zero endpoints

	frames := runHost(t, map[string]any{"id": 7, "cmd": "nodes"})
	if len(frames) != 1 {
		t.Fatalf("got %d frames, want 1", len(frames))
	}
	if frames[0]["ok"] != false {
		t.Errorf("ok = %v, want false", frames[0]["ok"])
	}
	if msg, _ := frames[0]["error"].(string); !strings.Contains(msg, "endpoint") {
		t.Errorf("error = %q, want it to mention endpoints", msg)
	}
}

// TestHostSpawnValidation exercises the spawn command's request validation. With
// a configured endpoint resolveEndpoint succeeds, so name/node validation runs
// and rejects bad input with a single error frame — no goroutine, no network.
func TestHostSpawnValidation(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	if err := config.Save(&config.Config{Endpoints: []config.Endpoint{{
		Name: "home", APIURL: "https://pve.example:8006/api2/json",
	}}}); err != nil {
		t.Fatalf("save config: %v", err)
	}

	cases := []struct {
		name    string
		req     map[string]any
		wantSub string
	}{
		{"missing name", map[string]any{"id": 1, "cmd": "spawn", "node": "pve"}, "name is required"},
		{"empty name", map[string]any{"id": 2, "cmd": "spawn", "name": "  ", "node": "pve"}, "name is required"},
		{"invalid name", map[string]any{"id": 3, "cmd": "spawn", "name": "bad name!", "node": "pve"}, "invalid VM name"},
		{"missing node", map[string]any{"id": 4, "cmd": "spawn", "name": "web"}, "node is required"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			frames := runHost(t, tc.req)
			if len(frames) != 1 {
				t.Fatalf("got %d frames, want 1: %v", len(frames), frames)
			}
			if frames[0]["ok"] != false {
				t.Fatalf("ok = %v, want false", frames[0]["ok"])
			}
			if msg, _ := frames[0]["error"].(string); !strings.Contains(msg, tc.wantSub) {
				t.Errorf("error = %q, want it to contain %q", msg, tc.wantSub)
			}
		})
	}
}

// TestHostK8sCreateValidation exercises the k8sCreate command's request
// validation. With a configured endpoint resolveEndpoint succeeds, so cluster
// name / node validation runs and rejects bad input with a single error frame —
// no goroutine, no network, and the single-op slot is never touched.
func TestHostK8sCreateValidation(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	if err := config.Save(&config.Config{Endpoints: []config.Endpoint{{
		Name: "home", APIURL: "https://pve.example:8006/api2/json",
	}}}); err != nil {
		t.Fatalf("save config: %v", err)
	}

	cases := []struct {
		name    string
		req     map[string]any
		wantSub string
	}{
		{"missing cluster", map[string]any{"id": 1, "cmd": "k8sCreate", "node": "pve"}, "cluster name is required"},
		{"empty cluster", map[string]any{"id": 2, "cmd": "k8sCreate", "cluster": "  ", "node": "pve"}, "cluster name is required"},
		{"invalid cluster", map[string]any{"id": 3, "cmd": "k8sCreate", "cluster": "Bad_Name", "node": "pve"}, "invalid cluster name"},
		{"missing node", map[string]any{"id": 4, "cmd": "k8sCreate", "cluster": "web"}, "node is required"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			frames := runHost(t, tc.req)
			if len(frames) != 1 {
				t.Fatalf("got %d frames, want 1: %v", len(frames), frames)
			}
			if frames[0]["ok"] != false {
				t.Fatalf("ok = %v, want false", frames[0]["ok"])
			}
			if msg, _ := frames[0]["error"].(string); !strings.Contains(msg, tc.wantSub) {
				t.Errorf("error = %q, want it to contain %q", msg, tc.wantSub)
			}
		})
	}
}

// TestHostK8sDestroyRequiresConfirmation confirms destroy refuses unless the
// request echoes the cluster name in "confirm" — the host-side backstop behind
// the popup's typed confirmation. This path returns before the single-op slot or
// any network call.
func TestHostK8sDestroyRequiresConfirmation(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	if err := config.Save(&config.Config{Endpoints: []config.Endpoint{{
		Name: "home", APIURL: "https://pve.example:8006/api2/json",
	}}}); err != nil {
		t.Fatalf("save config: %v", err)
	}

	cases := []struct {
		name    string
		req     map[string]any
		wantSub string
	}{
		{"no confirm", map[string]any{"id": 1, "cmd": "k8sDestroy", "cluster": "web"}, "destroy not confirmed"},
		{"wrong confirm", map[string]any{"id": 2, "cmd": "k8sDestroy", "cluster": "web", "confirm": "wat"}, "destroy not confirmed"},
		{"invalid cluster", map[string]any{"id": 3, "cmd": "k8sDestroy", "cluster": "Bad_Name", "confirm": "Bad_Name"}, "invalid cluster name"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			frames := runHost(t, tc.req)
			if len(frames) != 1 {
				t.Fatalf("got %d frames, want 1: %v", len(frames), frames)
			}
			if frames[0]["ok"] != false {
				t.Fatalf("ok = %v, want false", frames[0]["ok"])
			}
			if msg, _ := frames[0]["error"].(string); !strings.Contains(msg, tc.wantSub) {
				t.Errorf("error = %q, want it to contain %q", msg, tc.wantSub)
			}
		})
	}
}

// TestHostK8sCreateConcurrencyRejected confirms that a k8sCreate is rejected when
// the single long-running-operation slot is already taken. Pre-occupying the slot
// keeps the test deterministic and free of any goroutine or network call: the
// command boundary short-circuits to errOpBusy.
func TestHostK8sCreateConcurrencyRejected(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	if err := config.Save(&config.Config{Endpoints: []config.Endpoint{{
		Name: "home", APIURL: "https://pve.example:8006/api2/json",
	}}}); err != nil {
		t.Fatalf("save config: %v", err)
	}

	in := bytes.NewReader(frame(t, map[string]any{
		"id": 1, "cmd": "k8sCreate", "cluster": "web", "node": "pve",
	}))
	var out bytes.Buffer
	h := NewHost(in, &out)
	if !h.tryStartOp("busy") {
		t.Fatal("expected the op slot to start free")
	}
	if err := h.Run(); err != nil {
		t.Fatalf("Run: %v", err)
	}
	frames := decodeFrames(t, out.Bytes())
	if len(frames) != 1 {
		t.Fatalf("got %d frames, want 1: %v", len(frames), frames)
	}
	if frames[0]["ok"] != false {
		t.Fatalf("ok = %v, want false", frames[0]["ok"])
	}
	if msg, _ := frames[0]["error"].(string); !strings.Contains(msg, "already running") {
		t.Errorf("error = %q, want it to mention another operation is already running", msg)
	}
}

// TestHostSpawnConcurrencyRejected confirms spawn shares the same single-op slot:
// a spawn is rejected while another operation holds it.
func TestHostSpawnConcurrencyRejected(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	if err := config.Save(&config.Config{Endpoints: []config.Endpoint{{
		Name: "home", APIURL: "https://pve.example:8006/api2/json",
	}}}); err != nil {
		t.Fatalf("save config: %v", err)
	}

	in := bytes.NewReader(frame(t, map[string]any{
		"id": 1, "cmd": "spawn", "name": "web", "node": "pve",
	}))
	var out bytes.Buffer
	h := NewHost(in, &out)
	if !h.tryStartOp("busy") {
		t.Fatal("expected the op slot to start free")
	}
	if err := h.Run(); err != nil {
		t.Fatalf("Run: %v", err)
	}
	frames := decodeFrames(t, out.Bytes())
	if len(frames) != 1 {
		t.Fatalf("got %d frames, want 1: %v", len(frames), frames)
	}
	if frames[0]["ok"] != false {
		t.Fatalf("ok = %v, want false", frames[0]["ok"])
	}
	if msg, _ := frames[0]["error"].(string); !strings.Contains(msg, "already running") {
		t.Errorf("error = %q, want it to mention another operation is already running", msg)
	}
}

// TestHostGuestActionValidation exercises the guestAction command's request
// validation. With a configured endpoint resolveEndpoint succeeds, so the
// vmid / action / confirm gates run and reject bad input with a single error
// frame before app.GuestAction (and thus any Keychain or network access).
func TestHostGuestActionValidation(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	if err := config.Save(&config.Config{Endpoints: []config.Endpoint{{
		Name: "home", APIURL: "https://pve.example:8006/api2/json",
	}}}); err != nil {
		t.Fatalf("save config: %v", err)
	}

	cases := []struct {
		name    string
		req     map[string]any
		wantSub string
	}{
		{"missing vmid", map[string]any{"id": 1, "cmd": "guestAction", "action": "start"}, "vmid is required"},
		{"missing action", map[string]any{"id": 2, "cmd": "guestAction", "vmid": 142}, "unknown guest action"},
		{"bad action", map[string]any{"id": 3, "cmd": "guestAction", "vmid": 142, "action": "explode"}, "unknown guest action"},
		{"stop not exposed", map[string]any{"id": 4, "cmd": "guestAction", "vmid": 142, "action": "stop"}, "unknown guest action"},
		{"delete no confirm", map[string]any{"id": 5, "cmd": "guestAction", "vmid": 142, "action": "delete"}, "delete not confirmed"},
		{"delete blank confirm", map[string]any{"id": 6, "cmd": "guestAction", "vmid": 142, "action": "delete", "confirm": "  "}, "delete not confirmed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			frames := runHost(t, tc.req)
			if len(frames) != 1 {
				t.Fatalf("got %d frames, want 1: %v", len(frames), frames)
			}
			if frames[0]["ok"] != false {
				t.Fatalf("ok = %v, want false", frames[0]["ok"])
			}
			if msg, _ := frames[0]["error"].(string); !strings.Contains(msg, tc.wantSub) {
				t.Errorf("error = %q, want it to contain %q", msg, tc.wantSub)
			}
		})
	}
}

// TestHostGuestDeleteRejectedWhileOpRunning confirms a destructive delete is
// refused while the single long-running-operation slot is held by a spawn or
// k8s operation. A quick-action never takes the slot, but delete reads it and
// bails out before touching the guest — the confirm gate is satisfied so the
// op-busy check is what must fire.
func TestHostGuestDeleteRejectedWhileOpRunning(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	if err := config.Save(&config.Config{Endpoints: []config.Endpoint{{
		Name: "home", APIURL: "https://pve.example:8006/api2/json",
	}}}); err != nil {
		t.Fatalf("save config: %v", err)
	}

	in := bytes.NewReader(frame(t, map[string]any{
		"id": 1, "cmd": "guestAction", "vmid": 142, "action": "delete", "confirm": "web",
	}))
	var out bytes.Buffer
	h := NewHost(in, &out)
	if !h.tryStartOp("spawn web") {
		t.Fatal("expected the op slot to start free")
	}
	if err := h.Run(); err != nil {
		t.Fatalf("Run: %v", err)
	}
	frames := decodeFrames(t, out.Bytes())
	if len(frames) != 1 {
		t.Fatalf("got %d frames, want 1: %v", len(frames), frames)
	}
	if frames[0]["ok"] != false {
		t.Fatalf("ok = %v, want false", frames[0]["ok"])
	}
	if msg, _ := frames[0]["error"].(string); !strings.Contains(msg, "cannot delete while") {
		t.Errorf("error = %q, want it to mention a running operation blocks delete", msg)
	}
}

// TestK8sCreateDoneFrame pins the k8s-done create frame contract, including the
// config_merged flag the popup uses to distinguish "cluster up but kubeconfig not
// merged" from a clean success.
func TestK8sCreateDoneFrame(t *testing.T) {
	res := app.K8sCreateResult{
		Cluster: "web", Context: "proxkey-web", Node1IP: "10.0.0.5",
		Nodes: []app.K8sNode{
			{VMID: 101, Name: "web-1", Node: "pve", Host: "10.0.0.5", Role: "control-plane"},
			{VMID: 102, Name: "web-2", Node: "pve", Host: "10.0.0.6", Role: "control-plane"},
		},
		Addons:       []string{"dns", "hostpath-storage"},
		ConfigMerged: false,
		Warning:      "cluster is up but merging the kubeconfig failed",
	}
	frame := k8sCreateDoneFrame("home", res)
	if frame["event"] != "k8s-done" || frame["op"] != "create" {
		t.Errorf("event/op = %v/%v, want k8s-done/create", frame["event"], frame["op"])
	}
	if frame["endpoint"] != "home" || frame["cluster"] != "web" || frame["context"] != "proxkey-web" {
		t.Errorf("routing fields wrong: %v", frame)
	}
	if frame["config_merged"] != false {
		t.Errorf("config_merged = %v, want false", frame["config_merged"])
	}
	if frame["warning"] == nil || frame["warning"] == "" {
		t.Errorf("expected a warning to be carried, got %v", frame["warning"])
	}
	nodes, ok := frame["nodes"].([]map[string]any)
	if !ok || len(nodes) != 2 {
		t.Fatalf("nodes = %v, want 2 entries", frame["nodes"])
	}
	if nodes[0]["name"] != "web-1" || nodes[0]["host"] != "10.0.0.5" {
		t.Errorf("node[0] = %v", nodes[0])
	}
}

// TestHostHandlesMultipleRequests confirms the loop keeps serving until EOF.
func TestHostHandlesMultipleRequests(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	var in bytes.Buffer
	in.Write(frame(t, map[string]any{"id": 1, "cmd": "endpoints"}))
	in.Write(frame(t, map[string]any{"id": 2, "cmd": "endpoints"}))
	in.Write(frame(t, map[string]any{"id": 3, "cmd": "bogus"}))

	var out bytes.Buffer
	if err := NewHost(&in, &out).Run(); err != nil {
		t.Fatalf("Run: %v", err)
	}
	frames := decodeFrames(t, out.Bytes())
	if len(frames) != 3 {
		t.Fatalf("got %d frames, want 3", len(frames))
	}
	for i, want := range []float64{1, 2, 3} {
		if frames[i]["id"] != want {
			t.Errorf("frame %d id = %v, want %v", i, frames[i]["id"], want)
		}
	}
	if frames[2]["ok"] != false {
		t.Error("third response should be an error")
	}
}
