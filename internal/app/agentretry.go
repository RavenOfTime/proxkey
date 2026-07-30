package app

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/RavenOfTime/proxkey/internal/logging"
)

// Resilience against a missed / timed-out SSH agent approval.
//
// The user's key lives in Secretive (Secure Enclave), which pops a macOS
// approval prompt the first time proxkey authenticates to a new host in a run.
// A long spawn or k8s create SSHes to each freshly-created host at unpredictable
// times (template bootstrap, per-node microk8s install, join, kubeconfig fetch),
// so those prompts appear minutes apart. If the operator misses one, or it times
// out, or they deny it by reflex, ssh fails with "agent refused operation" /
// "sign_and_send_pubkey: signing failed" and, without this, the whole multi-
// minute run dies instantly.
//
// withAgentRetry wraps the connection-establishing SSH run sites so an
// agent-refusal is retried a few times with a gap, a visible nudge, and a macOS
// notification — giving the operator a moment to notice the menu-bar prompt and
// approve it. It is deliberately narrow: a *genuine* authorization failure
// (Permission denied with no agent-refusal marker) is never retried, so a key
// that is simply not authorized still fails fast with the existing message.
//
// Placement: every SSH run site first calls establishMaster (mux.go), whose
// single background master is the one connection that actually authenticates
// when multiplexing is available; the command that follows attaches to it
// without prompting. So the refusal surfaces either at the master (which now
// reports it, rather than failing silently and leaving the following direct
// command to refuse too) or, with multiplexing off (PROXKEY_NO_MUX /
// unavailable), at the command itself. Wrapping the whole run-site body —
// establishMaster plus the command — in withAgentRetry therefore covers both.
//
// A retry genuinely re-drives establishMaster, so a later approval brings the
// shared master up and every subsequent command on the run attaches to it for
// free. That depends on mux.go leaving a FAILED master retryable; it once used a
// sync.Once, which is spent by the first attempt however it ended, and a single
// missed approval then condemned that host to authenticate on every command for
// the rest of the run. If this comment and mux.go ever disagree again, mux.go is
// the one to fix.

const (
	// sshAgentRetryAttempts is the total number of tries (1 initial + retries)
	// before an agent refusal is reported as a hard failure.
	sshAgentRetryAttempts = 3

	// sshAgentRetryDelay is the gap between attempts, long enough for the
	// operator to spot the Secretive prompt in the menu bar and approve it.
	sshAgentRetryDelay = 10 * time.Second
)

// sshRetrySleep and notifyFn are indirected so tests can drive the retry loop
// without real time passing or a real macOS notification firing.
var (
	sshRetrySleep = time.Sleep
	notifyFn      = notifySecretiveApproval
)

// looksLikeAgentRefusal reports whether ssh failed because the SSH agent
// (Secretive) declined or timed out the signing request, as opposed to the key
// genuinely not being authorized. A missed/denied/timed-out Secure Enclave
// approval prints "agent refused operation" and "sign_and_send_pubkey: signing
// failed for <type> ... from agent", usually followed by the generic
// "Permission denied (publickey)". The agent-refusal markers are what
// distinguish it from a plain unauthorized key, which prints only the latter.
//
// The last two markers cover the other end of a slow approval, where the SERVER
// gives up first. sshd's LoginGraceTime is 120 seconds by default, and an
// operator who takes longer than that to answer a prompt — entirely possible when
// several nodes are queued — gets the connection dropped mid-authentication:
// "Timeout before authentication" on the node, and on our side "Connection closed
// by <ip> port 22" with no agent marker at all. It is the same human failure with
// a different reporter, and retrying is just as right. The cost of reading these
// too broadly (a genuine mid-session network drop) is three bounded retries over
// twenty seconds; the cost of reading them too narrowly is a twenty-minute
// cluster build discarded for a prompt answered a moment late.
func looksLikeAgentRefusal(output string) bool {
	o := strings.ToLower(output)
	for _, n := range []string{
		"agent refused operation",
		"sign_and_send_pubkey: signing failed",
		"signing failed for",
		"timeout before authentication",
		"connection closed by",
	} {
		if strings.Contains(o, n) {
			return true
		}
	}
	return false
}

// withAgentRetry runs an SSH operation, retrying when it fails with an
// agent-refusal. run must perform one full attempt (establish the master and
// run the command) and return the command's captured output alongside its
// error, so the refusal can be detected from either. A non-refusal result — a
// success, or any other error including a plain "Permission denied" — is
// returned immediately without retrying.
func withAgentRetry(run func() (string, error)) (string, error) {
	var (
		out string
		err error
	)
	for attempt := 1; attempt <= sshAgentRetryAttempts; attempt++ {
		out, err = run()
		if err == nil {
			return out, nil
		}
		if !looksLikeAgentRefusal(out + "\n" + err.Error()) {
			return out, err
		}
		if attempt == sshAgentRetryAttempts {
			return out, agentRefusalError(err)
		}
		emitAgentNudge(fmt.Sprintf(
			"SSH key approval was declined or timed out — approve the Secretive prompt "+
				"(check the menu bar); retrying in %s (attempt %d/%d)",
			sshAgentRetryDelay, attempt+1, sshAgentRetryAttempts))
		notifyFn()
		sshRetrySleep(sshAgentRetryDelay)
	}
	return out, err
}

// errAgentApproval marks a failure that exhausted the SSH agent approval retries.
//
// Callers that must tell "the operator did not approve the key" apart from
// "something else went wrong with this connection" test for it with errors.Is
// rather than re-reading the message. The warm-up pass in k8s.go is the one that
// cares: an unapproved key is worth stopping the build for, while anything else
// belongs to the stage that actually needed the connection, which reports it far
// better than a pre-flight step can.
var errAgentApproval = errors.New("ssh agent approval was not granted")

// agentRefusalError wraps the last refusal in a message explaining the Secretive
// approval flow and the per-key setting that removes the prompt entirely.
func agentRefusalError(err error) error {
	return fmt.Errorf("%w: %w\n\n"+
		"The SSH agent (Secretive) declined or timed out the signing request %d times. "+
		"proxkey needs one key approval per new host: when the approval prompt appears "+
		"(the Secretive icon in the macOS menu bar), approve it promptly. "+
		"To stop being prompted for this key, disable its per-use authentication "+
		"(\"require authentication before use\") in Secretive, or lengthen how long an "+
		"approval is remembered.",
		errAgentApproval, err, sshAgentRetryAttempts)
}

// activeProgress is the progress sink of the long-running operation currently in
// flight (a spawn or a k8s create). The native host serializes these — at most
// one runs at a time in the process — so a single package-level slot is enough
// to route a retry nudge to that operation's progress stream (CLI stdout and the
// extension's event frames alike) without threading a progress hook through
// every SSH helper. It is nil outside such an operation (e.g. a bare keyify).
var (
	activeProgressMu sync.Mutex
	activeProgress   func(string)
)

// setActiveProgress installs p as the active progress sink and returns a
// function that restores the previous sink; call it deferred for the duration of
// an operation. Nested operations (a spawn driven by a k8s create) restore
// correctly because each save/restore is stacked.
func setActiveProgress(p func(string)) func() {
	activeProgressMu.Lock()
	prev := activeProgress
	activeProgress = p
	activeProgressMu.Unlock()
	return func() {
		activeProgressMu.Lock()
		activeProgress = prev
		activeProgressMu.Unlock()
	}
}

// emitAgentNudge surfaces a retry nudge everywhere it can be seen. It is always
// logged; it is sent to the active progress sink when an operation set one (so a
// spawn/k8s run narrates it to the CLI and the extension); and failing that it
// is written to stderr when proxkey has a terminal (a bare keyify run). It never
// writes to stderr under the native host (no terminal there), where stdout
// carries the wire protocol and unsolicited output would be noise.
func emitAgentNudge(msg string) {
	logging.Info("ssh agent approval nudge", "message", msg)
	activeProgressMu.Lock()
	p := activeProgress
	activeProgressMu.Unlock()
	if p != nil {
		p(msg)
		return
	}
	if stdinIsTerminal() {
		fmt.Fprintln(os.Stderr, msg)
	}
}

// notifySecretiveApproval fires a local macOS notification so the operator
// notices that an approval is waiting, even if the proxkey window is not in
// focus. It shells out to osascript (stdlib only, and proxkey already shells to
// ssh/kubectl); osascript's `display notification` writes nothing to stdout, so
// it is safe under the native-messaging host. A missing osascript (non-macOS,
// tests) is a silent no-op.
func notifySecretiveApproval() {
	path, err := exec.LookPath("osascript")
	if err != nil {
		return
	}
	const script = `display notification "Approve the SSH key prompt in the menu bar to continue." ` +
		`with title "proxkey needs SSH key approval"`
	cmd := exec.Command(path, "-e", script)
	// Detach from proxkey's stdio: nil streams route to /dev/null, keeping the
	// native-messaging stdout frame stream untouched.
	cmd.Stdin, cmd.Stdout, cmd.Stderr = nil, nil, nil
	_ = cmd.Run()
}
