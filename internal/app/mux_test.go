package app

import (
	"strings"
	"testing"

	"github.com/RavenOfTime/proxkey/internal/config"
)

// By default a command connection carries the multiplexing options so it attaches
// to a shared master instead of authenticating (and prompting Secretive) afresh.
func TestSSHCommandCarriesMultiplexingByDefault(t *testing.T) {
	args := argsOf(sshCommand(config.Endpoint{Name: "e"}, "root", "10.0.0.9", false, "true"))
	if !hasArg(args, "ControlMaster=no") {
		t.Errorf("command connections must not become masters, got %v", args)
	}
	if !hasArgWithPrefix(args, "ControlPath=") {
		t.Errorf("command connection must set a ControlPath to find the master, got %v", args)
	}
	// The security options must survive alongside the new mux options.
	if !hasArg(args, "BatchMode=yes") || !hasArg(args, "StrictHostKeyChecking=yes") {
		t.Errorf("multiplexing must not drop the host-key/batch policy, got %v", args)
	}
}

// PROXKEY_NO_MUX turns multiplexing off entirely for debugging, leaving the exact
// pre-multiplexing invocation.
func TestNoMuxEnvDisablesMultiplexing(t *testing.T) {
	t.Setenv(noMuxEnv, "1")
	args := argsOf(sshCommand(config.Endpoint{Name: "e"}, "root", "10.0.0.9", false, "true"))
	for _, a := range args {
		if strings.HasPrefix(a, "ControlMaster=") || strings.HasPrefix(a, "ControlPath=") || strings.HasPrefix(a, "ControlPersist=") {
			t.Errorf("PROXKEY_NO_MUX must strip all Control* options, got %v", args)
		}
	}
	// It must still connect, just without multiplexing.
	if !hasArg(args, "root@10.0.0.9") || !hasArg(args, "BatchMode=yes") {
		t.Errorf("disabling mux must not change the underlying connection, got %v", args)
	}
	if _, ok := controlPath(); ok {
		t.Error("controlPath must report unavailable when PROXKEY_NO_MUX is set")
	}
}

// The master connection is the one that authenticates once and persists, so it
// must carry ControlPersist and background itself (-N -f).
func TestMasterCommandPersistsAndBackgrounds(t *testing.T) {
	args := argsOf(masterCommand(config.Endpoint{Name: "e"}, "root", "10.0.0.9", false))
	for _, want := range []string{"ControlMaster=auto", "ControlPersist=" + controlPersist, "-N", "-f", "root@10.0.0.9"} {
		if !hasArg(args, want) {
			t.Errorf("master command missing %q, got %v", want, args)
		}
	}
	if !hasArgWithPrefix(args, "ControlPath=") {
		t.Errorf("master must set a ControlPath, got %v", args)
	}
}

func TestMasterCommandRefusesWhenMuxDisabled(t *testing.T) {
	t.Setenv(noMuxEnv, "1")
	if _, err := masterCommand(config.Endpoint{Name: "e"}, "root", "h", false); err == nil {
		t.Error("masterCommand must fail when multiplexing is disabled")
	}
}

// ssh refuses a ControlPath whose expansion exceeds the sun_path limit (104 on
// macOS/BSD), so the chosen path — with %C expanded to its worst-case width —
// must stay comfortably under it, or multiplexing must report itself unavailable
// rather than hand ssh a path it will reject.
func TestControlPathStaysWithinSocketLimit(t *testing.T) {
	path, ok := controlPath()
	if !ok {
		t.Skip("multiplexing unavailable in this environment")
	}
	if !strings.Contains(path, "%C") {
		t.Fatalf("controlPath should contain the %%C token, got %q", path)
	}
	worst := len(path) - len("%C") + controlTokenBudget
	if worst > 104 {
		t.Errorf("worst-case ControlPath length %d exceeds the 104-char sun_path limit (path %q)", worst, path)
	}
	if worst > controlPathSocketLimit {
		t.Errorf("controlPath returned %q whose worst-case length %d exceeds its own %d cap", path, worst, controlPathSocketLimit)
	}
}

func hasArgWithPrefix(hay []string, prefix string) bool {
	for _, s := range hay {
		if strings.HasPrefix(s, prefix) {
			return true
		}
	}
	return false
}
