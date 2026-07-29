package app

import (
	"os/exec"
	"strings"
	"testing"

	"github.com/RavenOfTime/proxkey/internal/config"
	"github.com/RavenOfTime/proxkey/internal/proxmox"
	"github.com/RavenOfTime/proxkey/internal/secretive"
)

// argsOf takes the two results of an ssh command builder directly, so call sites
// stay one line: Go only allows a multi-value call as the sole argument.
func argsOf(cmd *exec.Cmd, err error) []string {
	if err != nil {
		return []string{"build failed: " + err.Error()}
	}
	return cmd.Args
}

func TestSSHCommandTargetsTheGivenUser(t *testing.T) {
	ep := config.Endpoint{Name: "e"}
	args := argsOf(sshCommand(ep, "ubuntu", "10.0.0.9", false, "true"))
	if !hasArg(args, "ubuntu@10.0.0.9") {
		t.Errorf("expected ubuntu@10.0.0.9 in %v", args)
	}
	// The node helper must keep its hardcoded root, unaffected by the new param.
	nodeArgs := argsOf(nodeSSHCommand(ep, "192.0.2.1", "true"))
	if !hasArg(nodeArgs, "root@192.0.2.1") {
		t.Errorf("expected root@192.0.2.1 in %v", nodeArgs)
	}
}

func TestSSHCommandHostKeyPolicyIsFailClosed(t *testing.T) {
	args := argsOf(sshCommand(config.Endpoint{Name: "e"}, "root", "h", true, "true"))
	if !hasArg(args, "StrictHostKeyChecking=yes") {
		t.Errorf("default must be fail-closed, got %v", args)
	}
	trusting := config.Endpoint{Name: "e", TrustNewHosts: true}
	args = argsOf(sshCommand(trusting, "root", "h", true, "true"))
	if !hasArg(args, "StrictHostKeyChecking=accept-new") {
		t.Errorf("trust_new_hosts must relax the policy, got %v", args)
	}
}

// The node path is machine-to-machine: a password prompt there would hang a
// watch loop or the native host with nobody to answer it.
func TestNodeSSHNeverPrompts(t *testing.T) {
	args := argsOf(nodeSSHCommand(config.Endpoint{Name: "e"}, "192.0.2.1", "true"))
	if !hasArg(args, "BatchMode=yes") {
		t.Errorf("node ssh must stay in batch mode, got %v", args)
	}
}

// Under `go test` stdin is not a character device, which stands in for the
// Chrome native host: prompting must stay disabled even when asked for.
func TestGuestSSHBatchModeWithoutATerminal(t *testing.T) {
	if stdinIsTerminal() {
		t.Skip("stdin is a terminal in this environment")
	}
	args := argsOf(sshCommand(config.Endpoint{Name: "e"}, "root", "h", true, "true"))
	if !hasArg(args, "BatchMode=yes") {
		t.Errorf("without a terminal ssh must not be allowed to prompt, got %v", args)
	}
}

// The bootstrap connection runs because the Secretive key is NOT yet authorized
// on the target. Pinning SSH_AUTH_SOCK at Secretive there would hide the
// operator's working credentials and guarantee a Permission denied.
func TestBootstrapUsesTheOperatorsAgentButTheNodePathDoesNot(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", "/tmp/operator-agent.sock")

	cmd, err := sshCommand(config.Endpoint{Name: "e"}, "root", "guest", true, "true")
	if err != nil {
		t.Fatalf("sshCommand: %v", err)
	}
	if !hasArg(cmd.Env, "SSH_AUTH_SOCK=/tmp/operator-agent.sock") {
		t.Error("bootstrap ssh must inherit the operator's agent")
	}

	nodeCmd, err := nodeSSHCommand(config.Endpoint{Name: "e"}, "192.0.2.1", "true")
	if err != nil {
		t.Fatalf("nodeSSHCommand: %v", err)
	}
	sock, err := secretive.SocketPath()
	if err != nil {
		t.Fatalf("SocketPath: %v", err)
	}
	if !hasArg(nodeCmd.Env, "SSH_AUTH_SOCK="+sock) {
		t.Error("node ssh must still pin the Secretive agent")
	}
	if hasArg(nodeCmd.Env, "SSH_AUTH_SOCK=/tmp/operator-agent.sock") {
		t.Error("node ssh must not inherit an unrelated agent")
	}
}

func TestAppendKeyScriptIsIdempotentAndQuoted(t *testing.T) {
	script := appendKeyScript(" " + key + "\n")
	if !strings.Contains(script, "grep -qxF") {
		t.Error("append must be guarded by an exact-match grep so a repeat adds nothing")
	}
	if strings.Contains(script, "\n") {
		t.Error("the script must be a single line: ssh joins its command arguments with spaces")
	}
	if !strings.Contains(script, "'"+key+"'") {
		t.Errorf("key must be single-quoted verbatim after trimming, got %q", script)
	}
	if !strings.Contains(script, "chmod 700 ~/.ssh") || !strings.Contains(script, "chmod 600 ~/.ssh/authorized_keys") {
		t.Error("script must fix up permissions; sshd ignores a group-writable authorized_keys")
	}
}

func TestKeyScriptsSurviveAQuoteInTheKey(t *testing.T) {
	nasty := "ssh-ed25519 AAAA' ; rm -rf / ; echo '"
	for name, script := range map[string]string{
		"append": appendKeyScript(nasty),
		"remove": removeKeyScript(nasty),
	} {
		if strings.Contains(script, "; rm -rf / ;") && !strings.Contains(script, `'\''`) {
			t.Errorf("%s script did not escape the embedded quote: %s", name, script)
		}
	}
}

func TestRemoveKeyScriptToleratesAMissingFile(t *testing.T) {
	script := removeKeyScript(key)
	if !strings.HasPrefix(script, "test -f ~/.ssh/authorized_keys") {
		t.Error("script must check the file exists before filtering it")
	}
	if !strings.HasSuffix(script, "|| true") {
		t.Error("a guest that was never keyed must not make revoke fail")
	}
}

func TestHostResolverPrefersTheOverride(t *testing.T) {
	// A nil client is safe precisely because the override must short-circuit
	// discovery entirely.
	h := &hostResolver{override: "10.1.2.3", res: proxmox.Resource{Type: "qemu"}}
	got, err := h.get()
	if err != nil || got != "10.1.2.3" {
		t.Fatalf("get() = %q, %v; want the override with no discovery", got, err)
	}
	if h.done {
		t.Error("discovery must not run when --host was supplied")
	}
}

func hasArg(hay []string, needle string) bool {
	for _, s := range hay {
		if s == needle {
			return true
		}
	}
	return false
}
