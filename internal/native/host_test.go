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

// --- network mode -----------------------------------------------------------

// writeConfig drops a config.json into a temp HOME and returns the HOME.
func writeConfigWithSections(t *testing.T, cfg *config.Config) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	if err := config.Save(cfg); err != nil {
		t.Fatal(err)
	}
	return home
}

// baseEndpointConfig is the minimum needed for spawn/k8sCreate to get past
// endpoint resolution and reach the network-mode gate.
func baseEndpointConfig() *config.Config {
	return &config.Config{Endpoints: []config.Endpoint{
		{Name: "home", APIURL: "https://pve.invalid:8006", TokenID: "root@pam!t"},
	}}
}

// The popup is not a trusted input surface, so a mode the host does not know is
// rejected by name rather than passed further in. This mirrors the guest-action
// allowlist.
func TestHostRejectsUnknownNetMode(t *testing.T) {
	writeConfigWithSections(t, baseEndpointConfig())

	for _, bad := range []string{"wireguard", "zerotier", "DHCP; rm -rf /", "overlay", "1"} {
		frames := runHost(t, map[string]any{
			"id": 1, "cmd": "spawn", "endpoint": "home",
			"name": "web", "node": "pve1", "net": bad,
		})
		if len(frames) == 0 {
			t.Fatalf("%q: no response", bad)
		}
		resp := frames[0]
		if resp["ok"] != false {
			t.Errorf("%q was accepted; an unknown mode must be refused", bad)
			continue
		}
		msg, _ := resp["error"].(string)
		if !strings.Contains(msg, "unknown network mode") {
			t.Errorf("%q: error = %q, want it to name the problem", bad, msg)
		}
		// The message must list what IS accepted.
		for _, want := range []string{"dhcp", "static", "nebula", "tailscale"} {
			if !strings.Contains(msg, want) {
				t.Errorf("%q: error should list %q as valid: %s", bad, want, msg)
			}
		}
	}
}

// An omitted mode is DHCP, which is what every existing extension build sends —
// so the new field must not break them.
func TestHostOmittedNetModeIsAccepted(t *testing.T) {
	writeConfigWithSections(t, baseEndpointConfig())

	frames := runHost(t, map[string]any{
		"id": 1, "cmd": "spawn", "endpoint": "home", "name": "web", "node": "pve1",
	})
	if len(frames) == 0 {
		t.Fatal("no response")
	}
	if frames[0]["ok"] != true {
		t.Fatalf("an omitted net mode must be accepted, got %v", frames[0]["error"])
	}
	data, _ := frames[0]["data"].(map[string]any)
	if data["net"] != "dhcp" {
		t.Errorf("net = %v, want dhcp", data["net"])
	}
}

// The host cannot prompt — there is nobody on the other end of a pipe — so a
// mode with no configuration must come back with the exact command to run.
func TestHostMissingNetConfigNamesTheCommand(t *testing.T) {
	cases := []struct {
		mode string
		want string
	}{
		{"static", "proxkey net static setup"},
		{"nebula", "proxkey net nebula setup"},
		{"tailscale", "proxkey net tailscale setup"},
	}
	for _, tc := range cases {
		t.Run(tc.mode, func(t *testing.T) {
			writeConfigWithSections(t, baseEndpointConfig())

			for _, cmd := range []string{"spawn", "k8sCreate"} {
				req := map[string]any{"id": 1, "cmd": cmd, "endpoint": "home", "node": "pve1", "net": tc.mode}
				if cmd == "spawn" {
					req["name"] = "web"
				} else {
					req["cluster"] = "lab"
				}
				frames := runHost(t, req)
				if len(frames) == 0 {
					t.Fatalf("%s: no response", cmd)
				}
				if frames[0]["ok"] != false {
					t.Fatalf("%s: an unconfigured mode must be refused", cmd)
				}
				msg, _ := frames[0]["error"].(string)
				if !strings.Contains(msg, tc.want) {
					t.Errorf("%s: error must name the command to run (%q), got: %s", cmd, tc.want, msg)
				}
				// It must not read like an internal failure.
				if strings.Contains(strings.ToLower(msg), "panic") || msg == "" {
					t.Errorf("%s: unhelpful error: %q", cmd, msg)
				}
			}
		})
	}
}

// A configured mode must get past the gate. The spawn itself then fails against
// an unreachable endpoint, which is fine — the gate is what is under test, and
// it runs before any network call.
func TestHostAcceptsConfiguredNetMode(t *testing.T) {
	cfg := baseEndpointConfig()
	cfg.StaticIPs = &config.StaticIPs{
		CIDR: "10.0.0.0/24", Gateway: "10.0.0.1",
		RangeStart: "10.0.0.50", RangeEnd: "10.0.0.99",
	}
	writeConfigWithSections(t, cfg)

	frames := runHost(t, map[string]any{
		"id": 7, "cmd": "spawn", "endpoint": "home", "name": "web", "node": "pve1", "net": "static",
	})
	if len(frames) == 0 {
		t.Fatal("no response")
	}
	if frames[0]["ok"] != true {
		t.Fatalf("a configured mode must be accepted, got %v", frames[0]["error"])
	}
	data, _ := frames[0]["data"].(map[string]any)
	if data["net"] != "static" {
		t.Errorf("net = %v, want static", data["net"])
	}
}

// The mode is validated BEFORE the operation slot is taken, so a bad request
// cannot leave the host wedged as busy.
func TestHostBadNetModeDoesNotConsumeTheOpSlot(t *testing.T) {
	writeConfigWithSections(t, baseEndpointConfig())

	h := NewHost(bytes.NewReader(nil), &bytes.Buffer{})
	if desc, busy := h.opInFlight(); busy {
		t.Fatalf("a fresh host must be idle, got %q", desc)
	}
	frames := runHost(t, map[string]any{
		"id": 1, "cmd": "spawn", "endpoint": "home", "name": "web", "node": "pve1", "net": "bogus",
	})
	if frames[0]["ok"] != false {
		t.Fatal("expected a rejection")
	}
	// A second, valid request must still be accepted.
	frames = runHost(t, map[string]any{
		"id": 2, "cmd": "spawn", "endpoint": "home", "name": "web2", "node": "pve1",
	})
	if frames[0]["ok"] != true {
		t.Errorf("the op slot was consumed by a rejected request: %v", frames[0]["error"])
	}
}

// --- netInfo ----------------------------------------------------------------

// netInfo is called while the popup paints, so it must be purely local: config
// plus the Nebula CA directory, no API call and no guest contacted.
func TestHostNetInfoReportsModes(t *testing.T) {
	writeConfigWithSections(t, baseEndpointConfig())

	frames := runHost(t, map[string]any{"id": 1, "cmd": "netInfo"})
	if len(frames) == 0 {
		t.Fatal("no response")
	}
	if frames[0]["ok"] != true {
		t.Fatalf("netInfo failed: %v", frames[0]["error"])
	}
	data, _ := frames[0]["data"].(map[string]any)
	modes, _ := data["modes"].([]any)
	if len(modes) != 4 {
		t.Fatalf("got %d modes, want 4", len(modes))
	}
	seen := map[string]bool{}
	for _, m := range modes {
		mm, _ := m.(map[string]any)
		name, _ := mm["mode"].(string)
		seen[name] = true
		configured, _ := mm["configured"].(bool)
		switch name {
		case "dhcp":
			if !configured {
				t.Error("dhcp needs no configuration and must always be available")
			}
		default:
			if configured {
				t.Errorf("%s has no config section and must report unconfigured", name)
			}
			hint, _ := mm["hint"].(string)
			if !strings.Contains(hint, "proxkey net "+name+" setup") {
				t.Errorf("%s hint must name the setup command, got %q", name, hint)
			}
		}
		if lbl, _ := mm["label"].(string); lbl == "" {
			t.Errorf("%s has no label for the selector", name)
		}
	}
	for _, want := range []string{"dhcp", "static", "nebula", "tailscale"} {
		if !seen[want] {
			t.Errorf("mode %q missing from netInfo", want)
		}
	}
	// Always present, even with no nebula section, so the popup can index it
	// without a nil check.
	if _, ok := data["overlayIPs"].(map[string]any); !ok {
		t.Errorf("overlayIPs must always be an object, got %T", data["overlayIPs"])
	}
}

func TestHostNetInfoMarksConfiguredModes(t *testing.T) {
	cfg := baseEndpointConfig()
	cfg.Tailscale = &config.Tailscale{Tags: []string{"tag:k8s"}}
	writeConfigWithSections(t, cfg)

	frames := runHost(t, map[string]any{"id": 1, "cmd": "netInfo"})
	data, _ := frames[0]["data"].(map[string]any)
	modes, _ := data["modes"].([]any)
	for _, m := range modes {
		mm, _ := m.(map[string]any)
		if mm["mode"] == "tailscale" {
			if configured, _ := mm["configured"].(bool); !configured {
				t.Error("a present tailscale section must report configured")
			}
			if hint, _ := mm["hint"].(string); hint != "" {
				t.Errorf("a configured mode needs no hint, got %q", hint)
			}
		}
	}
}
