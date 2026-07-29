package app

import (
	"fmt"
	"time"

	"github.com/RavenOfTime/proxkey/internal/config"
	"github.com/RavenOfTime/proxkey/internal/proxmox"
)

// PollInterval is the default cluster-task poll cadence.
const PollInterval = 3 * time.Second

// OnceLookback is how far back a single (--once) poll looks for create tasks,
// since a one-shot run has no prior state to diff against.
const OnceLookback = 10 * time.Minute

// DefaultWatchTTL bounds how long an armed watcher stays armed. A watcher
// installs your SSH key automatically, so leaving one running indefinitely
// widens the window in which an unrelated guest can be keyified. Fifteen
// minutes comfortably covers a create wizard, including template clones and
// slow storage.
const DefaultWatchTTL = 15 * time.Minute

// DefaultWatchLimit is how many guests one armed watcher will keyify. The
// create wizard makes exactly one guest, so the default is one.
const DefaultWatchLimit = 1

// createTaskTypes maps Proxmox task types to guest types.
var createTaskTypes = map[string]string{
	"qmcreate": "qemu",
	"vzcreate": "lxc",
}

// WatchScope bounds what an armed watcher is allowed to do.
//
// Without bounds, "watch this endpoint" means "install my key on every guest
// anyone creates here until I say stop" — including guests created by another
// administrator, by Terraform, or by a backup restore that happens to land in
// the same window. Scoping turns the feature back into what operators actually
// ask for: key the guest I am creating right now.
type WatchScope struct {
	// VMID restricts the watcher to a single guest ID. Zero means any newly
	// created guest, which is the fallback used when the browser extension
	// could not read the ID out of the create wizard.
	VMID int

	// Limit caps how many guests may be keyified before the watcher retires.
	// Zero means DefaultWatchLimit.
	Limit int

	// TTL bounds the watcher's lifetime. Zero means DefaultWatchTTL.
	TTL time.Duration
}

func (s WatchScope) limit() int {
	if s.Limit <= 0 {
		return DefaultWatchLimit
	}
	return s.Limit
}

func (s WatchScope) ttl() time.Duration {
	if s.TTL <= 0 {
		return DefaultWatchTTL
	}
	return s.TTL
}

// Describe renders the scope for logs and user-facing messages.
func (s WatchScope) Describe() string {
	if s.VMID != 0 {
		return fmt.Sprintf("vmid %d only, expires in %s", s.VMID, s.ttl())
	}
	return fmt.Sprintf("next %d new guest(s), expires in %s", s.limit(), s.ttl())
}

// WatchEvent is emitted by a Watcher.
type WatchEvent struct {
	Kind     string // "created" | "keyified" | "skipped" | "expired" | "error"
	Endpoint string
	VMID     int
	Type     string // qemu | lxc
	Name     string
	Alias    string
	Host     string
	Message  string
}

// Watcher polls one endpoint's cluster task log for newly finished create tasks
// and auto-keyifies the resulting guests, within the bounds of its WatchScope.
type Watcher struct {
	cfg      *config.Config
	ep       config.Endpoint
	client   *proxmox.Client
	seen     map[string]bool
	scope    WatchScope
	deadline time.Time
	done     int           // guests keyified so far
	Lookback time.Duration // used only when the watcher has not been primed
	primed   bool
}

// NewWatcher builds a Watcher for an endpoint with an explicit scope.
func NewWatcher(cfg *config.Config, ep config.Endpoint, scope WatchScope) (*Watcher, error) {
	client, err := ClientFor(ep)
	if err != nil {
		return nil, err
	}
	return &Watcher{
		cfg:      cfg,
		ep:       ep,
		client:   client,
		seen:     map[string]bool{},
		scope:    scope,
		deadline: time.Now().Add(scope.ttl()),
	}, nil
}

// Endpoint returns the endpoint this watcher observes.
func (w *Watcher) Endpoint() config.Endpoint { return w.ep }

// Scope returns the bounds this watcher operates under.
func (w *Watcher) Scope() WatchScope { return w.scope }

// Finished reports whether the watcher has met its limit or outlived its TTL.
func (w *Watcher) Finished() bool {
	return w.done >= w.scope.limit() || time.Now().After(w.deadline)
}

// Expired reports whether the watcher stopped because its TTL elapsed rather
// than because it did its job.
func (w *Watcher) Expired() bool {
	return w.done < w.scope.limit() && time.Now().After(w.deadline)
}

// inScope reports whether this watcher is permitted to keyify a guest. A
// watcher pinned to one VM ID touches nothing else; an unpinned one accepts any
// new guest but is still bounded by its limit and TTL.
func (w *Watcher) inScope(vmid int) bool {
	return w.scope.VMID == 0 || vmid == w.scope.VMID
}

// Prime marks all currently-finished create tasks as seen so that a continuous
// watch does not re-keyify pre-existing guests on startup.
func (w *Watcher) Prime() error {
	tasks, err := w.client.ClusterTasks()
	if err != nil {
		return fmt.Errorf("endpoint %s: read cluster tasks: %w", w.ep.Name, err)
	}
	for _, t := range tasks {
		if _, ok := createTaskTypes[t.Type]; ok && t.Finished() {
			w.seen[t.UPID] = true
		}
	}
	w.primed = true
	return nil
}

// Poll performs one poll cycle, emitting events via emit.
func (w *Watcher) Poll(emit func(WatchEvent)) error {
	tasks, err := w.client.ClusterTasks()
	if err != nil {
		return fmt.Errorf("endpoint %s: read cluster tasks: %w", w.ep.Name, err)
	}
	cutoff := int64(0)
	if !w.primed && w.Lookback > 0 {
		cutoff = time.Now().Add(-w.Lookback).Unix()
	}

	for _, t := range tasks {
		if w.Finished() {
			break
		}
		guestType, isCreate := createTaskTypes[t.Type]
		if !isCreate || !t.Finished() || w.seen[t.UPID] {
			continue
		}
		w.seen[t.UPID] = true
		if !w.primed && t.EndTime < cutoff {
			continue // too old for a one-shot run
		}
		vmid, ok := proxmox.ParseVMID(t.ID)
		if !ok {
			continue
		}

		// A guest outside the scope is reported but never touched, so the
		// operator can see that something else was created concurrently.
		if !w.inScope(vmid) {
			emit(WatchEvent{
				Kind: "skipped", Endpoint: w.ep.Name, VMID: vmid, Type: guestType,
				Message: fmt.Sprintf("not the guest this watch is scoped to (vmid %d)", w.scope.VMID),
			})
			continue
		}

		emit(WatchEvent{Kind: "created", Endpoint: w.ep.Name, VMID: vmid, Type: guestType})

		res, err := Keyify(w.cfg, w.ep, fmt.Sprintf("%d", vmid), "", "")
		if err != nil {
			emit(WatchEvent{
				Kind: "error", Endpoint: w.ep.Name, VMID: vmid, Type: guestType,
				Message: err.Error(),
			})
			continue
		}
		w.done++
		emit(WatchEvent{
			Kind: "keyified", Endpoint: w.ep.Name, VMID: vmid, Type: guestType,
			Name: res.Name, Alias: res.Alias, Host: res.Host, Message: res.Warning,
		})
	}
	// After the first successful poll we always have state to diff against.
	w.primed = true
	return nil
}

// Run polls until stop is closed or the watcher's scope is exhausted. It emits
// an "expired" event if the TTL elapsed without the watcher doing its job, so
// callers can clear any armed state instead of waiting forever.
func (w *Watcher) Run(stop <-chan struct{}, interval time.Duration, emit func(WatchEvent)) error {
	if interval <= 0 {
		interval = PollInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		if w.Finished() {
			if w.Expired() {
				emit(WatchEvent{
					Kind: "expired", Endpoint: w.ep.Name,
					Message: fmt.Sprintf("watch on %s expired after %s without a matching new guest",
						w.ep.Name, w.scope.ttl()),
				})
			}
			return nil
		}
		select {
		case <-stop:
			return nil
		case <-ticker.C:
			if err := w.Poll(emit); err != nil {
				emit(WatchEvent{Kind: "error", Endpoint: w.ep.Name, Message: err.Error()})
			}
		}
	}
}
