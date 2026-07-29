package app

import (
	"os"
	"os/exec"
	"path/filepath"
	"sync"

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
)

var (
	masterMu sync.Mutex
	// masters records hosts whose background master is up in THIS process, keyed by
	// user@host, so establishMaster runs at most once per host per run.
	masters = map[string]bool{}
)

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
func masterCommand(ep config.Endpoint, user, host string, bootstrap bool) (*exec.Cmd, error) {
	path, ok := controlPath()
	if !ok {
		return nil, errMuxUnavailable
	}
	opts, env, err := sshSecurityOpts(ep, bootstrap)
	if err != nil {
		return nil, err
	}
	args := append(opts,
		"-o", "ControlMaster=auto",
		"-o", "ControlPath="+path,
		"-o", "ControlPersist="+controlPersist,
		"-N", "-f",
		user+"@"+host,
	)
	cmd := exec.Command("ssh", args...)
	cmd.Env = env
	return cmd, nil
}

// errMuxUnavailable signals that multiplexing is turned off or cannot be used;
// callers treat it as "just connect directly" rather than an error to surface.
var errMuxUnavailable = errMux("ssh multiplexing unavailable")

type errMux string

func (e errMux) Error() string { return string(e) }

// establishMaster opens the background master for user@host once per process. It
// is best-effort: on any failure it returns silently and the following command
// connection simply connects directly (as proxkey did before multiplexing),
// which at worst costs the extra prompts this is trying to avoid. It never hangs
// (BatchMode fails fast; the -f master backgrounds after authenticating) and
// never blocks the caller's cmd.Wait, because the backgrounded master inherits
// real files (a terminal or /dev/null), never a Go exec pipe.
func establishMaster(ep config.Endpoint, user, host string, bootstrap bool) {
	if _, ok := controlPath(); !ok {
		return
	}
	key := user + "@" + host
	masterMu.Lock()
	up := masters[key]
	masterMu.Unlock()
	if up {
		return
	}

	cmd, err := masterCommand(ep, user, host, bootstrap)
	if err != nil {
		return
	}

	if bootstrap && stdinIsTerminal() {
		// A bootstrap master may need a password; give it the real terminal so the
		// operator types it once and the persisted master serves every reuse. These
		// are *os.File, so they do not create the exec pipe that would otherwise let
		// the backgrounded master stall cmd.Wait.
		cmd.Stdin = os.Stdin
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
	} else if devnull, derr := os.OpenFile(os.DevNull, os.O_RDWR, 0); derr == nil {
		defer devnull.Close()
		cmd.Stdin = devnull
		cmd.Stdout = devnull
		cmd.Stderr = devnull
	}

	if runErr := cmd.Run(); runErr != nil {
		logging.Debug("ssh master not established, connecting directly",
			"endpoint", ep.Name, "user", user, "host", host, "err", runErr.Error())
		return
	}
	masterMu.Lock()
	masters[key] = true
	masterMu.Unlock()
	logging.Debug("ssh master established", "endpoint", ep.Name, "user", user, "host", host)
}
