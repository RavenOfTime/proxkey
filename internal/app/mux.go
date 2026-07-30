package app

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/RavenOfTime/proxkey/internal/config"
	"github.com/RavenOfTime/proxkey/internal/logging"
)

// SSH connection multiplexing (OpenSSH ControlMaster) lets every proxkey ssh to a
// given host share ONE authenticated transport. This matters because the user's
// key usually lives in Secretive (Secure Enclave), where each signature can pop a
// Touch ID / approval prompt: without multiplexing a single spawn fires 5-8
// separate ssh processes (template bootstrap, snippet write, repeated ARP reads,
// guest key push) and a 3-node k8s create fires dozens, each its own prompt. With
// a shared master there is one signature per host per run.
//
// The scheme: establishMaster() opens a background master (`ssh -N -f`) once per
// host, which authenticates a single time and persists (ControlPersist). Every
// other proxkey ssh is built with ControlMaster=no + the same ControlPath, so it
// attaches to that master as a pure client — no new authentication, no prompt.
// Clients use ControlMaster=no (never "auto") on purpose: an auto client can be
// promoted to master and then, backgrounded by ControlPersist, inherit the Go
// exec output pipes and block cmd.Wait until the persist timer expires. A
// ControlMaster=no client never persists, so capture code (CombinedOutput,
// buffered Start/Wait, interactive MultiWriter) is untouched and exits promptly.
//
// Two properties beyond "one master per host" are what make this survivable on a
// Secure Enclave key, and both are load-bearing:
//
//   - A FAILED master must stay retryable. An approval that is missed, denied or
//     merely slow is the likeliest failure on this path, and if one failure
//     permanently marked the host as "tried" then every later command to it would
//     authenticate on its own — turning a single missed prompt into a prompt per
//     command for the rest of the run. That is exactly the pile-up the retry layer
//     in agentretry.go exists to recover from, and it can only do so if
//     establishMaster is willing to try again.
//
//   - Only ONE master may authenticate at a time, process-wide. A parallel cluster
//     create contacts N brand-new guests within seconds of each other and each
//     needs its own signature; the per-host serialisation below does nothing to
//     space those out, because they are different hosts. macOS presents one
//     biometric prompt at a time, so N simultaneous requests queue up unseen and
//     age out while the operator is answering the first. masterAuthGate makes the
//     prompts strictly sequential, which is the only arrangement a human can
//     actually answer.

const (
	// noMuxEnv disables multiplexing entirely when set to any non-empty value.
	// Useful for debugging a connection in isolation.
	noMuxEnv = "PROXKEY_NO_MUX"

	// controlPersist keeps a master alive this long after its last client so a
	// single spawn or k8s run (and a quick follow-up command) reuses it, while an
	// idle master still tears itself down rather than lingering forever.
	controlPersist = "10m"

	// controlPathSocketLimit is a conservative cap below the macOS/BSD sun_path
	// limit (104). ssh refuses a ControlPath whose expansion exceeds it, so a path
	// that would overrun is treated as "multiplexing unavailable" rather than
	// breaking the connection.
	controlPathSocketLimit = 100

	// controlTokenBudget is how many characters we assume the %C token can expand
	// to. %C is a hash (currently 40 hex chars); 64 leaves generous headroom.
	controlTokenBudget = 64

	// masterConnectTimeout bounds the TCP connect of a master, in seconds. It is
	// deliberately short: reaching a guest proxkey just built on the local network
	// either works promptly or is not going to. Note it bounds the CONNECT only —
	// ssh applies no timeout at all to the agent signature that follows, which is
	// what masterEstablishTimeout is for.
	masterConnectTimeout = "15"
)

var (
	masterMu sync.Mutex
	// masters records the state of each host's background master in THIS process,
	// keyed by user@host, so establishMaster connects at most once per host per run.
	masters = map[string]*masterState{}
)

// masterAuthGate admits one master connection attempt at a time, process-wide.
//
// This gates AUTHENTICATION, not work: it is held only for the seconds a single
// `ssh -N -f` spends connecting and signing, never while a command runs over the
// resulting master. A parallel create still clones, boots and installs N nodes at
// once; only the moments that can raise a Secure Enclave prompt are forced into
// single file.
//
// Lock ordering is masterState.mu -> masterAuthGate and never the reverse: the
// gate is taken inside one host's critical section and released before that
// section ends, and nothing holding the gate reaches for another host's mutex. A
// cycle is therefore not constructible.
var masterAuthGate = make(chan struct{}, 1)

// masterEstablishTimeout bounds one master attempt once it holds the gate.
//
// It must exceed sshd's LoginGraceTime (120s by default), because the interesting
// case is an operator taking their time over an approval: cutting that off before
// the server does would replace a recoverable "agent refused operation" with a
// confusing local kill. It exists so an approval nobody ever answers cannot pin a
// worker — or the gate, and hence every other node — indefinitely.
//
// A variable so tests can drive the deadline without waiting three minutes.
var masterEstablishTimeout = 180 * time.Second

// masterAttempt performs one real master connection, and masterCheck asks
// whether one is still running. Both are indirected so tests can exercise the
// gate, the deadline and the retry semantics without a real ssh.
var (
	masterAttempt = execMasterCommand
	masterCheck   = masterAlive
)

// masterState is one host's master: the mutex that makes concurrent callers for
// that host take turns, and whether the master is known to be up.
//
// A plain "have we done it yet" boolean was enough while proxkey was
// single-threaded, but check-then-act is a race as soon as two goroutines can
// reach it together — and a parallel cluster create makes that routine. Two
// workers would both see "no master", both spawn `ssh -N -f` for the same host,
// and the loser would find the socket already taken. Worse, the most contended
// host is the one every node shares: the PVE node (template bootstrap, snippet
// write, ssh-keyscan fallback) is hit by all N workers as root@<node>.
//
// A mutex plus a success flag gives the wanted semantics: the first caller
// connects, every other caller for that host BLOCKS until it finishes and then
// reuses it, and — unlike a sync.Once, which is spent the moment its function
// returns, however it returned — a FAILURE leaves the slot exactly as it found
// it, so the next caller tries again. See the retry note at the top of this file.
type masterState struct {
	mu sync.Mutex
	up bool
}

// masterFor returns the state slot for a host, creating it once.
func masterFor(key string) *masterState {
	masterMu.Lock()
	defer masterMu.Unlock()
	st, ok := masters[key]
	if !ok {
		st = &masterState{}
		masters[key] = st
	}
	return st
}

// controlPath returns the ssh ControlPath pattern (containing the %C token ssh
// expands to a per-connection hash) and whether multiplexing is available. It is
// unavailable when disabled via env, when the home directory is unknown, or when
// every candidate socket path would exceed the OS sun_path limit.
func controlPath() (string, bool) {
	if os.Getenv(noMuxEnv) != "" {
		return "", false
	}
	var candidates []string
	if home, err := os.UserHomeDir(); err == nil {
		// Preferred: ~/.ssh, which persists between separate proxkey invocations so
		// a master can be reused across runs within its ControlPersist window.
		candidates = append(candidates, filepath.Join(home, ".ssh"))
	}
	candidates = append(candidates, os.TempDir())
	for _, dir := range candidates {
		pattern := filepath.Join(dir, "proxkey-%C")
		// Worst-case expanded length: the pattern with %C replaced by its budget.
		if len(pattern)-len("%C")+controlTokenBudget > controlPathSocketLimit {
			continue
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			continue
		}
		return pattern, true
	}
	return "", false
}

// muxClientOpts returns the ssh options that make a command connection attach to
// an existing master, or nil when multiplexing is unavailable.
func muxClientOpts() []string {
	path, ok := controlPath()
	if !ok {
		return nil
	}
	return []string{
		"-o", "ControlMaster=no",
		"-o", "ControlPath=" + path,
	}
}

// masterCommand builds the background master invocation (`ssh -N -f`) for a host.
// It carries the same security options and agent env as a normal connection, so
// its single authentication is the one the operator sees.
func masterCommand(ctx context.Context, ep config.Endpoint, user, host string, bootstrap bool) (*exec.Cmd, error) {
	path, ok := controlPath()
	if !ok {
		return nil, errMuxUnavailable
	}
	opts, env, err := sshSecurityOpts(ep, bootstrap)
	if err != nil {
		return nil, err
	}
	args := append(opts,
		"-o", "ConnectTimeout="+masterConnectTimeout,
		"-o", "ControlMaster=auto",
		"-o", "ControlPath="+path,
		"-o", "ControlPersist="+controlPersist,
		"-N", "-f",
		user+"@"+host,
	)
	cmd := exec.CommandContext(ctx, "ssh", args...)
	cmd.Env = env
	return cmd, nil
}

// errMuxUnavailable signals that multiplexing is turned off or cannot be used;
// callers treat it as "just connect directly" rather than an error to surface.
var errMuxUnavailable = errMux("ssh multiplexing unavailable")

type errMux string

func (e errMux) Error() string { return string(e) }

// establishMaster opens the background master for user@host on the process
// background context. See establishMasterCtx.
func establishMaster(ep config.Endpoint, user, host string, bootstrap bool) error {
	return establishMasterCtx(context.Background(), ep, user, host, bootstrap)
}

// establishMasterCtx opens the background master for user@host if one is not
// already up, and reports why it could not when it fails.
//
// It remains best-effort from the CALLER's point of view: every run site follows
// it with a command connection that simply connects directly (as proxkey did
// before multiplexing) when no master materialised, which at worst costs the
// extra prompts this is trying to avoid. The error is returned rather than
// swallowed because it carries the one detail that decides what happens next —
// ssh's own stderr, which is how "the operator has not approved the key yet" is
// told apart from "this host is not reachable". agentretry.go retries the former
// and fails fast on the latter.
//
// A failure leaves the host's state untouched, so the next call tries again.
func establishMasterCtx(ctx context.Context, ep config.Endpoint, user, host string, bootstrap bool) error {
	if _, ok := controlPath(); !ok {
		return errMuxUnavailable
	}
	st := masterFor(user + "@" + host)

	// Exactly one caller per host runs the attempt; the rest block here and then
	// see up == true, which is what keeps a parallel create to one signature per
	// host rather than one per goroutine.
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.up {
		if masterCheck(ep, user, host, bootstrap) {
			return nil
		}
		logging.Debug("ssh master is no longer running, reconnecting",
			"endpoint", ep.Name, "user", user, "host", host)
		st.up = false
	}
	if err := runMaster(ctx, ep, user, host, bootstrap); err != nil {
		logging.Debug("ssh master not established, connecting directly",
			"endpoint", ep.Name, "user", user, "host", host, "err", err.Error())
		return err
	}
	st.up = true
	logging.Debug("ssh master established", "endpoint", ep.Name, "user", user, "host", host)
	return nil
}

// runMaster waits for its turn to prompt, then makes one bounded attempt.
//
// The deadline starts AFTER the gate is won rather than when the caller arrived:
// a node at the back of the queue must get the same three minutes to be approved
// as the one at the front, or a queue would systematically fail its own tail.
func runMaster(ctx context.Context, ep config.Endpoint, user, host string, bootstrap bool) error {
	select {
	case masterAuthGate <- struct{}{}:
	case <-ctx.Done():
		return fmt.Errorf("cancelled while waiting to authenticate to %s@%s: %w", user, host, ctx.Err())
	}
	defer func() { <-masterAuthGate }()

	runCtx, cancel := context.WithTimeout(ctx, masterEstablishTimeout)
	defer cancel()
	return masterAttempt(runCtx, ep, user, host, bootstrap)
}

// execMasterCommand runs one master connection to completion and reports what ssh
// said when it fails.
//
// stderr is captured to a temporary FILE rather than the usual bytes.Buffer, and
// that is not a style choice. os/exec turns any non-*os.File writer into a pipe,
// and `ssh -f` backgrounds a child that inherits it — cmd.Wait would then block
// until that child exits, which under ControlPersist is ten minutes. An *os.File
// is dup'd straight through with no such coupling. Capturing it at all matters
// because the contents are the only thing distinguishing a declined approval
// ("agent refused operation") from an ordinary connection failure; discarded to
// /dev/null, as this used to be, every master failure looks identically like
// "exit status 255" and the retry layer cannot tell which are worth another try.
func execMasterCommand(ctx context.Context, ep config.Endpoint, user, host string, bootstrap bool) error {
	cmd, err := masterCommand(ctx, ep, user, host, bootstrap)
	if err != nil {
		return err
	}

	var errLog *os.File
	if bootstrap && stdinIsTerminal() {
		// A bootstrap master may need a password; give it the real terminal so the
		// operator types it once and the persisted master serves every reuse. These
		// are *os.File, so they do not create the exec pipe that would otherwise let
		// the backgrounded master stall cmd.Wait.
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	} else if f, ferr := os.CreateTemp("", "proxkey-master-*.log"); ferr == nil {
		errLog = f
		defer func() {
			_ = f.Close()
			_ = os.Remove(f.Name())
		}()
		cmd.Stderr = f
		// Stdin and Stdout stay nil, which os/exec connects to the null device
		// directly — again without creating a pipe.
	}

	runErr := cmd.Run()
	if runErr == nil {
		return nil
	}
	if detail := readMasterLog(errLog); detail != "" {
		runErr = fmt.Errorf("%w: %s", runErr, detail)
	}
	if ctx.Err() == context.DeadlineExceeded {
		return fmt.Errorf("the ssh master to %s@%s did not finish authenticating within %s "+
			"(an approval prompt left unanswered does exactly this): %w",
			user, host, masterEstablishTimeout, runErr)
	}
	return runErr
}

// masterAlive reports whether the background master for a host is still running.
//
// Recording that a master was STARTED is not the same as it still being there,
// and the gap between those two is how simultaneous prompts get back in. A
// follower's connection sits unused for the whole of the seed's microk8s
// install, which is long enough for ControlPersist to reap it; a laptop sleep or
// a changed network drops one at any time. Trusting a stale flag sends the next
// command down the un-multiplexed fallback path, where it authenticates on its
// own — outside the gate, and therefore back to N prompts at once. Checking
// turns that into an ordinary reconnect, gated like any other.
//
// `ssh -O check` asks the control socket directly: local, no network, no
// signature, a few milliseconds. stderr stays nil, which os/exec sends to the
// null device without a pipe.
func masterAlive(ep config.Endpoint, user, host string, bootstrap bool) bool {
	path, ok := controlPath()
	if !ok {
		return false
	}
	_, env, err := sshSecurityOpts(ep, bootstrap)
	if err != nil {
		return false
	}
	cmd := exec.Command("ssh", "-O", "check", "-o", "ControlPath="+path, user+"@"+host)
	cmd.Env = env
	return cmd.Run() == nil
}

// readMasterLog returns what the master wrote to stderr, or "" when nothing is
// available. A failure to read it is not worth reporting over the run error it
// would have annotated.
func readMasterLog(f *os.File) string {
	if f == nil {
		return ""
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return ""
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

// resetMastersForTest clears the per-host master state. Tests only.
func resetMastersForTest() {
	masterMu.Lock()
	defer masterMu.Unlock()
	masters = map[string]*masterState{}
}
