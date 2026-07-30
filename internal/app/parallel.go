package app

import (
	"context"
	"fmt"
	"sync"
	"time"
)

// Bounded parallelism for the per-node stages of a cluster create.
//
// A three-node create spends almost all of its wall-clock time doing the same
// slow, independent thing three times: cloning a disk image, waiting out a cloud
// image's first boot, waiting for a DHCP lease, installing a snap. None of those
// steps on node 2 depends on node 1, so running them one after another simply
// multiplies the wait by N.
//
// What is NOT parallelised is as deliberate as what is. Overlay address
// allocation and certificate signing run to completion before any VM exists,
// because the allocator is a read-then-write against a directory of certificates
// and two concurrent passes would hand out the same address. The joins run one at
// a time because they are membership changes in a raft cluster. See k8s.go.
//
// This is deliberately a small stdlib helper rather than golang.org/x/sync's
// errgroup: proxkey has no third-party dependencies, and that is a property
// worth more than the fifty lines below.

const (
	// DefaultProvisionConcurrency is how many nodes are provisioned at once when
	// --concurrency is not given.
	//
	// Four is chosen against the bottleneck, which is the Proxmox node rather
	// than proxkey: each concurrent node is a full disk clone competing for the
	// same storage, plus a booting VM competing for the same CPU. Beyond a
	// handful the clones start slowing each other down and the wall-clock win
	// flattens, while the failure blast radius keeps growing.
	DefaultProvisionConcurrency = 4

	// maxProvisionConcurrency caps what --concurrency will accept. A number far
	// above this is nearly always a typo, and honouring it would bury the node
	// under simultaneous disk clones.
	maxProvisionConcurrency = 16
)

// stageStagger is the delay between starting one worker and the next.
//
// It spreads the first moments of each worker, where the expensive shared
// resource is the node's storage: N disk clones submitted in the same instant
// contend for the same allocation lock, whose timeout is around ten seconds (see
// cloneWithRetry in spawn.go). A few seconds of skew costs nothing against a
// multi-minute stage and keeps that lock out of the retry path.
//
// It is NOT what keeps Secure Enclave prompts apart. That was its original job
// and it was never equal to it — three seconds is shorter than a person takes to
// notice a prompt, let alone answer one, so approvals still piled up. Serialising
// them is now mux.go's masterAuthGate, which admits exactly one authentication at
// a time regardless of how many workers are running.
//
// It is a variable so tests can run the scheduler without real time passing.
var stageStagger = 3 * time.Second

// NormalizeConcurrency clamps a requested concurrency into the accepted range.
// Zero (or less) means "use the default", which is what an omitted flag gives.
func NormalizeConcurrency(n int) (int, error) {
	if n <= 0 {
		return DefaultProvisionConcurrency, nil
	}
	if n > maxProvisionConcurrency {
		return 0, fmt.Errorf("--concurrency %d is above the maximum of %d; that many simultaneous disk clones "+
			"would slow the Proxmox node down rather than speed the build up", n, maxProvisionConcurrency)
	}
	return n, nil
}

// parallelStage runs fn for each of n items with at most limit running at once.
//
// The first failure cancels the context handed to every other worker and is the
// error returned; workers that have not started are skipped. label names an item
// in that error, so a failure reads as "spawn lab-2: ..." rather than as an
// anonymous index.
//
// fn must respect ctx: it is how a long wait on one node is cut short when
// another has already failed the build.
func parallelStage(ctx context.Context, n, limit int, label func(int) string, fn func(context.Context, int) error) error {
	if n <= 0 {
		return nil
	}
	if limit <= 0 {
		limit = DefaultProvisionConcurrency
	}
	if limit > n {
		limit = n
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		firstErr error
	)
	sem := make(chan struct{}, limit)

	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()

			// Take a slot, or give up if the build has already failed.
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			// Re-check after acquiring: a worker can wait a long time for a slot,
			// and the run may have failed while it queued.
			if ctx.Err() != nil {
				return
			}
			// Stagger first contact with each host. Only the first `limit` workers
			// start together, so the delay is indexed within that opening batch;
			// later workers inherit the spacing of the slot they replace.
			if d := stageStaggerFor(i, limit); d > 0 && !sleepCtx(ctx, d) {
				return
			}
			if err := fn(ctx, i); err != nil {
				mu.Lock()
				if firstErr == nil {
					firstErr = fmt.Errorf("%s: %w", label(i), err)
					// Cancel inside the lock so the error that wins the race is the
					// one that stopped everyone else.
					cancel()
				}
				mu.Unlock()
			}
		}(i)
	}
	wg.Wait()

	mu.Lock()
	defer mu.Unlock()
	return firstErr
}

// stageStaggerFor is how long worker i waits before starting. Only the opening
// batch is spread out; past that, workers start as slots free up and are already
// naturally separated.
func stageStaggerFor(i, limit int) time.Duration {
	if i <= 0 || i >= limit {
		return 0
	}
	return time.Duration(i) * stageStagger
}

// sleepCtx sleeps for d, returning false if the context was cancelled first.
func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// progressSink wraps a progress callback so concurrent workers can report
// without interleaving mid-line, and prefixes each message with the node it came
// from — without which parallel output is a stream of unattributed status lines.
type progressSink struct {
	mu sync.Mutex
	fn func(string)
}

func newProgressSink(fn func(string)) *progressSink { return &progressSink{fn: fn} }

// emit reports a message attributed to a node. An empty node reports a message
// about the build as a whole.
func (p *progressSink) emit(node, msg string) {
	if p == nil || p.fn == nil {
		return
	}
	if node != "" {
		msg = "[" + node + "] " + msg
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.fn(msg)
}

// nodeFn returns a plain func(string) that attributes everything to one node, for
// handing to APIs that take a bare progress callback (SpawnOptions.Progress).
func (p *progressSink) nodeFn(node string) func(string) {
	if p == nil || p.fn == nil {
		return nil
	}
	return func(msg string) { p.emit(node, msg) }
}
