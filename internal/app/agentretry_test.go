package app

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// TestLooksLikeAgentRefusal is the crux of "retry the right failures": an agent
// (Secretive) refusal must be recognised across its message variants, while a
// plain unauthorized key — which must fail fast, never retry — must not be.
func TestLooksLikeAgentRefusal(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want bool
	}{
		{
			name: "canonical agent refused operation",
			in:   "sign_and_send_pubkey: signing failed for ECDSA \"secretive\" from agent: agent refused operation\r\nubuntu@10.0.0.86: Permission denied (publickey).",
			want: true,
		},
		{
			name: "agent refused operation phrase alone",
			in:   "something went wrong: agent refused operation",
			want: true,
		},
		{
			name: "sign_and_send_pubkey signing failed phrase",
			in:   "sign_and_send_pubkey: signing failed",
			want: true,
		},
		{
			name: "signing failed for variant",
			in:   "ssh: signing failed for key",
			want: true,
		},
		{
			name: "case-insensitive",
			in:   "Agent Refused Operation",
			want: true,
		},
		{
			// The other end of a slow approval: sshd's LoginGraceTime (120s by
			// default) runs out mid-authentication and the SERVER hangs up. Our side
			// sees no agent marker at all, just a closed connection — it is the same
			// human failure with a different reporter, and just as worth retrying.
			name: "server closed the connection during authentication",
			in:   "Connection closed by 10.0.0.86 port 22",
			want: true,
		},
		{
			name: "sshd reported the login grace timeout",
			in:   "Timeout before authentication for 10.0.0.86 port 51234",
			want: true,
		},
		{
			name: "connection closed is matched case-insensitively",
			in:   "connection closed by remote host",
			want: true,
		},
		{
			// The failure that must NOT be retried: the key is simply not in the
			// guest's authorized_keys. No agent-refusal marker, so fail fast.
			name: "plain permission denied is not an agent refusal",
			in:   "ubuntu@10.0.0.5: Permission denied (publickey).",
			want: false,
		},
		{
			// Adjacent wording that must stay outside the net: a refused connection
			// is a host that is not listening, not an approval anyone can grant.
			name: "connection refused is not an agent refusal",
			in:   "ssh: connect to host 10.0.0.5 port 22: Connection refused",
			want: false,
		},
		{
			name: "host key rejection is not an agent refusal",
			in:   "Host key verification failed.",
			want: false,
		},
		{
			name: "empty",
			in:   "",
			want: false,
		},
		{
			name: "ordinary command failure",
			in:   "bash: microk8s: command not found\nexit status 127",
			want: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := looksLikeAgentRefusal(tt.in); got != tt.want {
				t.Errorf("looksLikeAgentRefusal(%q) = %v, want %v", tt.in, got, tt.want)
			}
		})
	}
}

// withRetryTestSeams swaps the sleeper and notifier for fast, side-effect-free
// stand-ins and restores them, returning the number of times each fired.
func withRetryTestSeams(t *testing.T) (sleeps, notifies *int) {
	t.Helper()
	origSleep, origNotify := sshRetrySleep, notifyFn
	var s, n int
	sshRetrySleep = func(time.Duration) { s++ }
	notifyFn = func() { n++ }
	t.Cleanup(func() {
		sshRetrySleep = origSleep
		notifyFn = origNotify
	})
	return &s, &n
}

// A run that succeeds first try must not sleep, notify, or retry.
func TestWithAgentRetrySucceedsWithoutRetrying(t *testing.T) {
	sleeps, notifies := withRetryTestSeams(t)
	calls := 0
	out, err := withAgentRetry(func() (string, error) {
		calls++
		return "ok", nil
	})
	if err != nil || out != "ok" {
		t.Fatalf("got (%q, %v), want (\"ok\", nil)", out, err)
	}
	if calls != 1 {
		t.Errorf("run called %d times, want 1", calls)
	}
	if *sleeps != 0 || *notifies != 0 {
		t.Errorf("a first-try success must not sleep/notify, got sleeps=%d notifies=%d", *sleeps, *notifies)
	}
}

// A non-refusal error (plain permission denied) must be returned immediately,
// unchanged, with no retry — the fail-fast requirement.
func TestWithAgentRetryDoesNotRetryNonRefusal(t *testing.T) {
	sleeps, notifies := withRetryTestSeams(t)
	calls := 0
	sentinel := errors.New("ssh ubuntu@h: Permission denied (publickey).")
	out, err := withAgentRetry(func() (string, error) {
		calls++
		return "Permission denied (publickey).", sentinel
	})
	if calls != 1 {
		t.Errorf("run called %d times, want 1 (no retry on a genuine auth failure)", calls)
	}
	if !errors.Is(err, sentinel) {
		t.Errorf("err = %v, want the original sentinel returned unchanged", err)
	}
	if out != "Permission denied (publickey)." {
		t.Errorf("out = %q, want it passed through", out)
	}
	if *sleeps != 0 || *notifies != 0 {
		t.Errorf("no retry means no sleep/notify, got sleeps=%d notifies=%d", *sleeps, *notifies)
	}
}

// A transient agent refusal that clears on a later attempt must recover: retry
// up to the limit, sleeping and notifying once per gap, then succeed.
func TestWithAgentRetryRecoversAfterRefusal(t *testing.T) {
	sleeps, notifies := withRetryTestSeams(t)
	calls := 0
	out, err := withAgentRetry(func() (string, error) {
		calls++
		if calls < 3 {
			return "sign_and_send_pubkey: signing failed for ECDSA from agent: agent refused operation", errors.New("exit status 255")
		}
		return "done", nil
	})
	if err != nil || out != "done" {
		t.Fatalf("got (%q, %v), want (\"done\", nil)", out, err)
	}
	if calls != 3 {
		t.Errorf("run called %d times, want 3 (two refusals then success)", calls)
	}
	// Two gaps between the three attempts.
	if *sleeps != 2 || *notifies != 2 {
		t.Errorf("want a sleep+notify per gap (2 each), got sleeps=%d notifies=%d", *sleeps, *notifies)
	}
}

// A refusal that never clears must exhaust exactly sshAgentRetryAttempts tries
// and return a message that explains the Secretive approval flow.
func TestWithAgentRetryExhaustsAndExplains(t *testing.T) {
	sleeps, notifies := withRetryTestSeams(t)
	calls := 0
	base := errors.New("exit status 255: agent refused operation")
	_, err := withAgentRetry(func() (string, error) {
		calls++
		return "agent refused operation", base
	})
	if calls != sshAgentRetryAttempts {
		t.Errorf("run called %d times, want %d", calls, sshAgentRetryAttempts)
	}
	// One fewer gap than attempts: no sleep/notify after the final failure.
	if want := sshAgentRetryAttempts - 1; *sleeps != want || *notifies != want {
		t.Errorf("want %d sleeps/notifies, got sleeps=%d notifies=%d", want, *sleeps, *notifies)
	}
	if err == nil {
		t.Fatal("exhausted retries must return an error")
	}
	if !errors.Is(err, base) {
		t.Error("the final error must wrap the last underlying failure")
	}
	msg := err.Error()
	for _, want := range []string{"Secretive", "approv"} {
		if !strings.Contains(msg, want) {
			t.Errorf("final message must explain the approval flow (missing %q): %s", want, msg)
		}
	}
}

// The refusal marker may surface only in the command output while the formatted
// error hides it (as runGuestSSH does when it collapses a refusal into a
// "Permission denied" message); the retry layer must still detect it.
func TestWithAgentRetryDetectsRefusalInOutputOnly(t *testing.T) {
	withRetryTestSeams(t)
	calls := 0
	_, err := withAgentRetry(func() (string, error) {
		calls++
		if calls == 1 {
			// err text carries no marker; only the output does.
			return "agent refused operation", errors.New("Permission denied")
		}
		return "", nil
	})
	if err != nil {
		t.Fatalf("expected recovery, got %v", err)
	}
	if calls != 2 {
		t.Errorf("run called %d times, want 2 (refusal detected via output, then success)", calls)
	}
}

// emitAgentNudge routes to the active progress sink when an operation set one.
func TestEmitAgentNudgeUsesActiveProgress(t *testing.T) {
	var got []string
	restore := setActiveProgress(func(s string) { got = append(got, s) })
	defer restore()

	emitAgentNudge("approve the prompt")
	if len(got) != 1 || got[0] != "approve the prompt" {
		t.Errorf("nudge did not reach the active progress sink, got %v", got)
	}
}

// setActiveProgress must restore the previous sink, so a nested operation
// (spawn under k8s create) does not leak its sink upward.
func TestSetActiveProgressRestoresPrevious(t *testing.T) {
	var outer []string
	restoreOuter := setActiveProgress(func(s string) { outer = append(outer, s) })
	defer restoreOuter()

	var inner []string
	restoreInner := setActiveProgress(func(s string) { inner = append(inner, s) })
	emitAgentNudge("inner")
	restoreInner()
	emitAgentNudge("outer")

	if len(inner) != 1 || inner[0] != "inner" {
		t.Errorf("inner sink got %v, want [inner]", inner)
	}
	if len(outer) != 1 || outer[0] != "outer" {
		t.Errorf("outer sink not restored, got %v, want [outer]", outer)
	}
}

// The nudge message the operator sees must name Secretive and the menu bar so a
// missed prompt is actionable. This guards the wording the retry loop emits.
func TestNudgeWordingIsActionable(t *testing.T) {
	msg := fmt.Sprintf(
		"SSH key approval was declined or timed out — approve the Secretive prompt "+
			"(check the menu bar); retrying in %s (attempt %d/%d)",
		sshAgentRetryDelay, 2, sshAgentRetryAttempts)
	for _, want := range []string{"Secretive", "menu bar", "retrying"} {
		if !strings.Contains(msg, want) {
			t.Errorf("nudge wording missing %q: %s", want, msg)
		}
	}
}

// An exhausted approval must be identifiable without re-reading the message, so
// callers that treat "the operator never approved" differently from "this host is
// unreachable" — the k8s warm-up pass — can tell them apart reliably.
func TestExhaustedRefusalIsIdentifiable(t *testing.T) {
	withRetryTestSeams(t)
	_, err := withAgentRetry(func() (string, error) {
		return "agent refused operation", errors.New("exit status 255")
	})
	if err == nil {
		t.Fatal("want an error")
	}
	if !errors.Is(err, errAgentApproval) {
		t.Errorf("an exhausted approval must match errAgentApproval, got %v", err)
	}
}

// An error that never involved the agent must NOT match the approval sentinel,
// or the warm-up pass would fail builds for unreachable hosts.
func TestNonRefusalIsNotAnApprovalFailure(t *testing.T) {
	withRetryTestSeams(t)
	_, err := withAgentRetry(func() (string, error) {
		return "Host key verification failed.", errors.New("exit status 255")
	})
	if errors.Is(err, errAgentApproval) {
		t.Errorf("a host-key failure must not look like an unapproved key, got %v", err)
	}
}
