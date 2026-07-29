// Package logging gives proxkey a persistent, redacted diagnostic log on disk
// so failures — especially the long-running spawn/k8s flows and the
// extension-driven native-host sessions — can be debugged after the fact.
//
// Everything written through this package passes through Redact first, so
// secrets (API token secrets, ssh keys, microk8s join tokens, kubeconfig
// material) never reach the file. The log lives at
// ~/Library/Logs/proxkey/proxkey.log (macOS convention), created 0700/0600 to
// match the permission discipline of the config and keychain packages.
//
// Logging is fail-open: if the file cannot be opened (permissions, full disk,
// no home directory), proxkey runs normally with logging silently disabled. It
// never writes to stdout or stderr — the native-messaging host multiplexes its
// wire protocol over stdout, and any stray byte there would corrupt a frame.
package logging

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
)

// maxLogBytes is the size at which the log is rotated on the next Init. 5 MiB
// keeps a meaningful amount of history without unbounded growth. Stdlib only,
// so rotation is a plain rename rather than a background writer.
const maxLogBytes = 5 << 20

var (
	mu     sync.Mutex
	logger *slog.Logger = slog.New(discardHandler{})
	file   *os.File
)

// Init sets up the file logger. debug selects the level: Info by default, Debug
// when debug is true (from --verbose or PROXKEY_DEBUG=1). It is safe to call
// more than once and safe to call never — until it succeeds, all logging is
// discarded. A failure to open the file is not reported to the caller: logging
// is a diagnostic aid, never a reason to fail the operation the user asked for.
func Init(debug bool) {
	mu.Lock()
	defer mu.Unlock()

	path, err := Path()
	if err != nil {
		return // no home dir; stay on the discard handler
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	rotateIfLarge(path)

	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	file = f

	level := slog.LevelInfo
	if debug {
		level = slog.LevelDebug
	}
	inner := slog.NewTextHandler(f, &slog.HandlerOptions{Level: level})
	logger = slog.New(redactHandler{inner: inner})
}

// Enabled reports whether the file logger is active (Init succeeded). Callers
// can use it to skip building an expensive debug payload, though every logging
// call is already safe when logging is disabled.
func Enabled() bool {
	mu.Lock()
	defer mu.Unlock()
	return file != nil
}

// Close closes the underlying log file. Writes are unbuffered (slog writes
// straight to the *os.File), so nothing is lost if Close is skipped on exit;
// it exists for tidiness and tests.
func Close() {
	mu.Lock()
	defer mu.Unlock()
	if file != nil {
		_ = file.Close()
		file = nil
		logger = slog.New(discardHandler{})
	}
}

// Dir returns the log directory (~/Library/Logs/proxkey).
func Dir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "Library", "Logs", "proxkey"), nil
}

// Path returns the full path to proxkey.log.
func Path() (string, error) {
	dir, err := Dir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "proxkey.log"), nil
}

// L returns the active logger. It is never nil.
func L() *slog.Logger {
	mu.Lock()
	defer mu.Unlock()
	return logger
}

// Debug/Info/Warn/Error are convenience wrappers over the active logger. Their
// message and any string attributes are redacted by the handler before hitting
// disk, so callers may pass values that contain secrets.
func Debug(msg string, args ...any) { L().Debug(msg, args...) }
func Info(msg string, args ...any)  { L().Info(msg, args...) }
func Warn(msg string, args ...any)  { L().Warn(msg, args...) }
func Error(msg string, args ...any) { L().Error(msg, args...) }

// rotateIfLarge renames the log to proxkey.log.1 (and shifts .1 to .2) when it
// has grown past maxLogBytes, keeping two generations of history.
func rotateIfLarge(path string) {
	info, err := os.Stat(path)
	if err != nil || info.Size() < maxLogBytes {
		return
	}
	_ = os.Rename(path+".1", path+".2")
	_ = os.Rename(path, path+".1")
}

// --- discard handler --------------------------------------------------------

// discardHandler is the no-op handler used before Init and after Close. It
// keeps the logger non-nil so call sites never need a guard.
type discardHandler struct{}

func (discardHandler) Enabled(context.Context, slog.Level) bool  { return false }
func (discardHandler) Handle(context.Context, slog.Record) error { return nil }
func (h discardHandler) WithAttrs([]slog.Attr) slog.Handler      { return h }
func (h discardHandler) WithGroup(string) slog.Handler           { return h }
