package app

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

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
	args := argsOf(masterCommand(context.Background(), config.Endpoint{Name: "e"}, "root", "10.0.0.9", false))
	for _, want := range []string{"ControlMaster=auto", "ControlPersist=" + controlPersist, "-N", "-f", "root@10.0.0.9"} {
		if !hasArg(args, want) {
			t.Errorf("master command missing %q, got %v", want, args)
		}
	}
	if !hasArgWithPrefix(args, "ControlPath=") {
		t.Errorf("master must set a ControlPath, got %v", args)
	}
}

// A master that cannot even reach the host must give up in seconds rather than
// sit in the OS connect timeout holding the authentication gate shut behind it.
func TestMasterCommandBoundsTheConnect(t *testing.T) {
	args := argsOf(masterCommand(context.Background(), config.Endpoint{Name: "e"}, "root", "10.0.0.9", false))
	if !hasArg(args, "ConnectTimeout="+masterConnectTimeout) {
		t.Errorf("master command must bound its TCP connect, got %v", args)
	}
}

func TestMasterCommandRefusesWhenMuxDisabled(t *testing.T) {
	t.Setenv(noMuxEnv, "1")
	if _, err := masterCommand(context.Background(), config.Endpoint{Name: "e"}, "root", "h", false); err == nil {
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

// --- master establishment ----------------------------------------------------

// muxTestEnv makes establishMaster testable: a short enough HOME that controlPath
// reports available (a temp dir under the system temp root is often too long for
// the 104-char sun_path limit, which would otherwise skip these tests exactly
// where they matter), and a clean per-host master map.
func muxTestEnv(t *testing.T) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "pkmux")
	if err != nil {
		t.Skipf("cannot create a short temp home: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	t.Setenv("HOME", dir)
	if _, ok := controlPath(); !ok {
		t.Skipf("multiplexing unavailable with HOME=%s", dir)
	}
	resetMastersForTest()
	t.Cleanup(resetMastersForTest)

	// A master this process "opened" is alive unless a test says otherwise; the
	// real check would shell out to ssh against an address that is not there.
	stubMasterCheck(t, func(config.Endpoint, string, string, bool) bool { return true })
}

// stubMasterCheck swaps the master liveness probe and restores it after.
func stubMasterCheck(t *testing.T, fn func(config.Endpoint, string, string, bool) bool) {
	t.Helper()
	prev := masterCheck
	masterCheck = fn
	t.Cleanup(func() { masterCheck = prev })
}

// stubMasterAttempt swaps the real ssh invocation for fn and restores it after.
func stubMasterAttempt(t *testing.T, fn func(context.Context, config.Endpoint, string, string, bool) error) {
	t.Helper()
	prev := masterAttempt
	masterAttempt = fn
	t.Cleanup(func() { masterAttempt = prev })
}

var muxTestEP = config.Endpoint{Name: "e"}

// Two workers reaching the same host must produce ONE connection attempt, not
// two. The contended host in a parallel create is the PVE node, which every
// worker touches for the template, the snippet and the host-key keyscan.
func TestEstablishMasterIsSingleflightPerHost(t *testing.T) {
	muxTestEnv(t)

	st := masterFor("root@10.0.0.1")
	if st != masterFor("root@10.0.0.1") {
		t.Fatal("the same host must map to the same state slot")
	}
	if st == masterFor("root@10.0.0.2") {
		t.Fatal("different hosts must have different state slots")
	}
	resetMastersForTest()

	var attempts atomic.Int64
	stubMasterAttempt(t, func(context.Context, config.Endpoint, string, string, bool) error {
		attempts.Add(1)
		time.Sleep(2 * time.Millisecond)
		return nil
	})

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := establishMaster(muxTestEP, "root", "10.0.0.1", false); err != nil {
				t.Errorf("establishMaster: %v", err)
			}
		}()
	}
	wg.Wait()
	if got := attempts.Load(); got != 1 {
		t.Errorf("%d connection attempts for one host; want exactly 1 (and one Secretive prompt)", got)
	}
}

// The regression this whole change exists for: a master that FAILS must leave the
// host retryable. A sync.Once is spent by its first call however that call ended,
// so one missed approval used to condemn that host to authenticate on every
// subsequent command for the rest of the run.
func TestEstablishMasterRetriesAfterFailure(t *testing.T) {
	muxTestEnv(t)

	var attempts atomic.Int64
	stubMasterAttempt(t, func(context.Context, config.Endpoint, string, string, bool) error {
		if attempts.Add(1) == 1 {
			return errors.New("exit status 255: agent refused operation")
		}
		return nil
	})

	if err := establishMaster(muxTestEP, "ubuntu", "10.0.0.5", false); err == nil {
		t.Fatal("a failed master must report its failure, not swallow it")
	}
	if got := attempts.Load(); got != 1 {
		t.Fatalf("attempts after the first call = %d, want 1", got)
	}

	// The approval landed on the second try: this must actually reconnect.
	if err := establishMaster(muxTestEP, "ubuntu", "10.0.0.5", false); err != nil {
		t.Fatalf("second call must retry and succeed, got %v", err)
	}
	if got := attempts.Load(); got != 2 {
		t.Fatalf("attempts after the second call = %d, want 2 (the failure must be retryable)", got)
	}

	// And once it is up, no further host ever reconnects.
	for i := 0; i < 3; i++ {
		if err := establishMaster(muxTestEP, "ubuntu", "10.0.0.5", false); err != nil {
			t.Fatalf("call %d after success: %v", i, err)
		}
	}
	if got := attempts.Load(); got != 2 {
		t.Errorf("attempts after success = %d, want 2 (a live master must not be rebuilt)", got)
	}
}

// The failure must carry ssh's own words, because that is the only thing telling
// a declined approval apart from an unreachable host — and the retry layer routes
// on exactly that difference.
func TestEstablishMasterSurfacesTheReason(t *testing.T) {
	muxTestEnv(t)
	stubMasterAttempt(t, func(context.Context, config.Endpoint, string, string, bool) error {
		return errors.New("exit status 255: sign_and_send_pubkey: signing failed for ED25519 from agent: agent refused operation")
	})
	err := establishMaster(muxTestEP, "ubuntu", "10.0.0.5", false)
	if err == nil {
		t.Fatal("want an error")
	}
	if !looksLikeAgentRefusal(err.Error()) {
		t.Errorf("the master's failure must stay recognisable as an agent refusal, got %q", err)
	}
}

// The point of the gate: N distinct hosts, contacted at once by a parallel
// create, must still authenticate strictly one at a time. macOS shows one
// biometric prompt at a time, so simultaneous requests queue up unseen and age
// out while the operator answers the first.
func TestMasterAuthGateSerializesAcrossHosts(t *testing.T) {
	muxTestEnv(t)

	var inFlight, peak atomic.Int64
	stubMasterAttempt(t, func(context.Context, config.Endpoint, string, string, bool) error {
		n := inFlight.Add(1)
		for {
			old := peak.Load()
			if n <= old || peak.CompareAndSwap(old, n) {
				break
			}
		}
		time.Sleep(2 * time.Millisecond)
		inFlight.Add(-1)
		return nil
	})

	hosts := []string{"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5", "10.0.0.6", "10.0.0.7", "10.0.0.8"}
	var wg sync.WaitGroup
	for _, h := range hosts {
		wg.Add(1)
		go func(h string) {
			defer wg.Done()
			if err := establishMaster(muxTestEP, "ubuntu", h, false); err != nil {
				t.Errorf("establishMaster(%s): %v", h, err)
			}
		}(h)
	}
	wg.Wait()

	if got := peak.Load(); got != 1 {
		t.Errorf("%d master authentications ran at once; want 1 (one approval prompt in flight)", got)
	}
	// The gate must be handed back, or the next run deadlocks.
	select {
	case masterAuthGate <- struct{}{}:
		<-masterAuthGate
	default:
		t.Error("the auth gate was not released")
	}
}

// Serialising must not mean starving: every host still gets its own full
// deadline, measured from when it wins the gate rather than when it arrived.
func TestMasterAuthGateGivesEachHostItsOwnDeadline(t *testing.T) {
	muxTestEnv(t)

	prev := masterEstablishTimeout
	masterEstablishTimeout = 60 * time.Millisecond
	t.Cleanup(func() { masterEstablishTimeout = prev })

	var short atomic.Int64
	stubMasterAttempt(t, func(ctx context.Context, _ config.Endpoint, _, _ string, _ bool) error {
		dl, ok := ctx.Deadline()
		if !ok {
			t.Error("a master attempt must run under a deadline")
			return nil
		}
		if time.Until(dl) < masterEstablishTimeout/2 {
			short.Add(1)
		}
		time.Sleep(20 * time.Millisecond) // longer than the stagger between queue slots
		return nil
	})

	var wg sync.WaitGroup
	for _, h := range []string{"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"} {
		wg.Add(1)
		go func(h string) {
			defer wg.Done()
			_ = establishMaster(muxTestEP, "ubuntu", h, false)
		}(h)
	}
	wg.Wait()

	if got := short.Load(); got != 0 {
		t.Errorf("%d hosts inherited a deadline already spent queuing; each must get the full %s", got, masterEstablishTimeout)
	}
}

// An approval nobody ever answers must not pin the gate, and hence every other
// node, for the rest of the run.
func TestMasterAttemptIsBounded(t *testing.T) {
	muxTestEnv(t)

	prev := masterEstablishTimeout
	masterEstablishTimeout = 30 * time.Millisecond
	t.Cleanup(func() { masterEstablishTimeout = prev })

	stubMasterAttempt(t, func(ctx context.Context, _ config.Endpoint, _, _ string, _ bool) error {
		<-ctx.Done()
		return ctx.Err()
	})

	done := make(chan error, 1)
	go func() { done <- establishMaster(muxTestEP, "ubuntu", "10.0.0.5", false) }()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("a wedged master must fail with a deadline, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a wedged master pinned the caller; the establish deadline is not being applied")
	}
}

// A cancelled build must not leave workers queued behind the gate waiting for a
// prompt nobody is going to answer.
func TestEstablishMasterHonoursCancellationWhileQueued(t *testing.T) {
	muxTestEnv(t)

	var (
		release = make(chan struct{})
		holding = make(chan struct{})
		holder  sync.WaitGroup
	)
	stubMasterAttempt(t, func(context.Context, config.Endpoint, string, string, bool) error {
		close(holding)
		<-release
		return nil
	})

	// Occupy the gate with a first host, and wait until it is genuinely held.
	holder.Add(1)
	go func() {
		defer holder.Done()
		_ = establishMaster(muxTestEP, "ubuntu", "10.0.0.1", false)
	}()
	<-holding

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := establishMasterCtx(ctx, muxTestEP, "ubuntu", "10.0.0.2", false)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("a queued caller must give up when the build is cancelled, got %v", err)
	}

	// Let the holder finish and join it, so the gate is free and the stub is not
	// swapped back out from under a live attempt.
	close(release)
	holder.Wait()
}

// A master reaped by ControlPersist while its node idled through another node's
// install must be rebuilt through the gate. Believing the stale flag would send
// the next command down the direct-connect fallback, which authenticates on its
// own — outside the gate, and so back to simultaneous prompts.
func TestEstablishMasterReconnectsWhenTheMasterHasGone(t *testing.T) {
	muxTestEnv(t)

	var attempts atomic.Int64
	stubMasterAttempt(t, func(context.Context, config.Endpoint, string, string, bool) error {
		attempts.Add(1)
		return nil
	})

	if err := establishMaster(muxTestEP, "ubuntu", "10.0.0.5", false); err != nil {
		t.Fatalf("establishMaster: %v", err)
	}
	if got := attempts.Load(); got != 1 {
		t.Fatalf("attempts = %d, want 1", got)
	}

	// While it sat idle, ControlPersist reaped it.
	stubMasterCheck(t, func(config.Endpoint, string, string, bool) bool { return false })
	if err := establishMaster(muxTestEP, "ubuntu", "10.0.0.5", false); err != nil {
		t.Fatalf("reconnect: %v", err)
	}
	if got := attempts.Load(); got != 2 {
		t.Errorf("attempts = %d, want 2 (a dead master must be rebuilt, not assumed)", got)
	}
}

// The liveness probe must never be the thing that authenticates: it talks to the
// local control socket, so it carries no gate and must raise no prompt.
func TestMasterAliveDoesNotConnect(t *testing.T) {
	muxTestEnv(t)
	// No master was ever opened for this host, so the probe must simply say no.
	if masterAlive(muxTestEP, "ubuntu", "203.0.113.9", false) {
		t.Error("a host with no master must not report one")
	}
}

// With multiplexing off there is nothing to establish, and callers must be told
// so rather than left to conclude the host is broken.
func TestEstablishMasterReportsMuxUnavailable(t *testing.T) {
	t.Setenv(noMuxEnv, "1")
	stubMasterAttempt(t, func(context.Context, config.Endpoint, string, string, bool) error {
		t.Error("no connection may be attempted when multiplexing is unavailable")
		return nil
	})
	if err := establishMaster(muxTestEP, "root", "10.0.0.9", false); err != errMuxUnavailable {
		t.Errorf("want errMuxUnavailable, got %v", err)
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
