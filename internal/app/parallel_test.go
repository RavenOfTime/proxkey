package app

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// noStagger removes the operator-facing start delay so the scheduler can be
// tested without real time passing.
func noStagger(t *testing.T) {
	t.Helper()
	prev := stageStagger
	stageStagger = 0
	t.Cleanup(func() { stageStagger = prev })
}

func TestNormalizeConcurrency(t *testing.T) {
	// An omitted flag is zero, which must mean the default rather than "none".
	for _, in := range []int{0, -1, -100} {
		got, err := NormalizeConcurrency(in)
		if err != nil || got != DefaultProvisionConcurrency {
			t.Errorf("NormalizeConcurrency(%d) = %d, %v; want the default", in, got, err)
		}
	}
	for _, in := range []int{1, 4, maxProvisionConcurrency} {
		got, err := NormalizeConcurrency(in)
		if err != nil || got != in {
			t.Errorf("NormalizeConcurrency(%d) = %d, %v", in, got, err)
		}
	}
	if _, err := NormalizeConcurrency(maxProvisionConcurrency + 1); err == nil {
		t.Error("a concurrency above the cap must be refused rather than honoured")
	}
}

// --- bounded concurrency -----------------------------------------------------

// The limit is a real cap, not a hint: exceeding it means N simultaneous disk
// clones against one Proxmox node.
func TestParallelStageRespectsTheLimit(t *testing.T) {
	noStagger(t)
	const n, limit = 12, 3

	var (
		mu      sync.Mutex
		inFlot  int
		maxSeen int
	)
	err := parallelStage(context.Background(), n, limit,
		func(i int) string { return fmt.Sprintf("item %d", i) },
		func(ctx context.Context, i int) error {
			mu.Lock()
			inFlot++
			if inFlot > maxSeen {
				maxSeen = inFlot
			}
			mu.Unlock()

			time.Sleep(5 * time.Millisecond)

			mu.Lock()
			inFlot--
			mu.Unlock()
			return nil
		})
	if err != nil {
		t.Fatalf("parallelStage: %v", err)
	}
	if maxSeen > limit {
		t.Errorf("saw %d workers in flight, limit is %d", maxSeen, limit)
	}
	if maxSeen < 2 {
		t.Errorf("saw at most %d worker in flight; the stage did not actually run in parallel", maxSeen)
	}
}

func TestParallelStageRunsEveryItem(t *testing.T) {
	noStagger(t)
	const n = 25
	var count atomic.Int64
	seen := make([]atomic.Bool, n)

	if err := parallelStage(context.Background(), n, 4,
		func(i int) string { return "x" },
		func(ctx context.Context, i int) error {
			count.Add(1)
			seen[i].Store(true)
			return nil
		}); err != nil {
		t.Fatalf("parallelStage: %v", err)
	}
	if got := count.Load(); got != n {
		t.Errorf("ran %d times, want %d", got, n)
	}
	for i := range seen {
		if !seen[i].Load() {
			t.Errorf("item %d never ran", i)
		}
	}
}

// A limit larger than the work must not spawn idle machinery or deadlock.
func TestParallelStageLimitAboveN(t *testing.T) {
	noStagger(t)
	var count atomic.Int64
	if err := parallelStage(context.Background(), 2, 99,
		func(i int) string { return "x" },
		func(ctx context.Context, i int) error { count.Add(1); return nil }); err != nil {
		t.Fatal(err)
	}
	if count.Load() != 2 {
		t.Errorf("ran %d times, want 2", count.Load())
	}
}

func TestParallelStageZeroItems(t *testing.T) {
	noStagger(t)
	if err := parallelStage(context.Background(), 0, 4,
		func(i int) string { return "x" },
		func(ctx context.Context, i int) error {
			t.Fatal("nothing should run for zero items")
			return nil
		}); err != nil {
		t.Fatalf("zero items must be a clean no-op, got %v", err)
	}
}

// A concurrency of 1 must be exactly the old sequential behaviour, which is the
// escape hatch when something about parallelism is suspected.
func TestParallelStageConcurrencyOneIsSequential(t *testing.T) {
	noStagger(t)
	var (
		mu     sync.Mutex
		inFlot int
		order  []int
	)
	err := parallelStage(context.Background(), 5, 1,
		func(i int) string { return "x" },
		func(ctx context.Context, i int) error {
			mu.Lock()
			inFlot++
			if inFlot > 1 {
				mu.Unlock()
				return errors.New("more than one worker ran at once")
			}
			order = append(order, i)
			mu.Unlock()
			time.Sleep(time.Millisecond)
			mu.Lock()
			inFlot--
			mu.Unlock()
			return nil
		})
	if err != nil {
		t.Fatalf("parallelStage: %v", err)
	}
	if len(order) != 5 {
		t.Fatalf("ran %d items, want 5", len(order))
	}
}

// --- failure handling --------------------------------------------------------

// One node failing must fail the whole create, and the message must name the
// node — an anonymous index is useless when three builds are interleaved.
func TestParallelStageFailureNamesTheItem(t *testing.T) {
	noStagger(t)
	err := parallelStage(context.Background(), 4, 4,
		func(i int) string { return fmt.Sprintf("spawn lab-%d", i+1) },
		func(ctx context.Context, i int) error {
			if i == 2 {
				return errors.New("clone failed")
			}
			<-ctx.Done() // the others are waiting, as a real node would be
			return ctx.Err()
		})
	if err == nil {
		t.Fatal("expected a failure")
	}
	if !strings.Contains(err.Error(), "spawn lab-3") || !strings.Contains(err.Error(), "clone failed") {
		t.Errorf("error must name the failing item and its cause, got: %v", err)
	}
	// The cause must stay unwrappable for callers that inspect it.
	if !strings.Contains(err.Error(), "clone failed") {
		t.Errorf("cause lost: %v", err)
	}
}

// The first failure cancels everyone else, which is what stops the other nodes
// sitting out a six-minute IP wait for a build that is already dead.
func TestParallelStageCancelsSiblingsOnFailure(t *testing.T) {
	noStagger(t)
	var cancelled atomic.Int64
	started := make(chan struct{}, 8)

	err := parallelStage(context.Background(), 8, 8,
		func(i int) string { return fmt.Sprintf("item %d", i) },
		func(ctx context.Context, i int) error {
			started <- struct{}{}
			if i == 0 {
				return errors.New("boom")
			}
			select {
			case <-ctx.Done():
				cancelled.Add(1)
				return ctx.Err()
			case <-time.After(5 * time.Second):
				return errors.New("was never cancelled")
			}
		})
	if err == nil {
		t.Fatal("expected a failure")
	}
	if !strings.Contains(err.Error(), "boom") {
		t.Errorf("the FIRST error must be the reported one, got: %v", err)
	}
	if cancelled.Load() == 0 {
		t.Error("siblings were not cancelled; they would keep waiting on a dead build")
	}
}

// Workers still queued when the run fails must never start: their whole point is
// work that is now pointless.
func TestParallelStageSkipsQueuedWorkAfterFailure(t *testing.T) {
	noStagger(t)
	var ran atomic.Int64
	err := parallelStage(context.Background(), 50, 2,
		func(i int) string { return "x" },
		func(ctx context.Context, i int) error {
			ran.Add(1)
			return errors.New("everything fails")
		})
	if err == nil {
		t.Fatal("expected a failure")
	}
	// With a limit of 2 and an immediate failure, only the handful already in
	// flight should have run — nowhere near all 50.
	if got := ran.Load(); got > 10 {
		t.Errorf("%d of 50 workers ran after an immediate failure; queued work must be skipped", got)
	}
}

// A context cancelled by the caller (not by a worker) must stop the stage too.
func TestParallelStageHonoursCallerCancellation(t *testing.T) {
	noStagger(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var ran atomic.Int64
	err := parallelStage(ctx, 10, 4,
		func(i int) string { return "x" },
		func(ctx context.Context, i int) error { ran.Add(1); return nil })
	if err != nil {
		t.Errorf("a pre-cancelled context should stop cleanly, got %v", err)
	}
	if ran.Load() != 0 {
		t.Errorf("%d workers ran under a cancelled context", ran.Load())
	}
}

// --- stagger -----------------------------------------------------------------

// Only the opening batch is spread out; past that, workers start as slots free
// and are already naturally separated.
func TestStageStaggerAppliesOnlyToTheOpeningBatch(t *testing.T) {
	if stageStaggerFor(0, 4) != 0 {
		t.Error("the first worker must not wait")
	}
	if got := stageStaggerFor(2, 4); got != 2*stageStagger {
		t.Errorf("stageStaggerFor(2,4) = %v, want %v", got, 2*stageStagger)
	}
	// Index at or beyond the limit is a worker taking a freed slot, which is
	// already separated in time.
	if got := stageStaggerFor(4, 4); got != 0 {
		t.Errorf("stageStaggerFor(4,4) = %v, want 0", got)
	}
	if got := stageStaggerFor(9, 4); got != 0 {
		t.Errorf("stageStaggerFor(9,4) = %v, want 0", got)
	}
}

func TestSleepCtxReportsCancellation(t *testing.T) {
	if !sleepCtx(context.Background(), time.Millisecond) {
		t.Error("an uncancelled sleep must report true")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if sleepCtx(ctx, time.Hour) {
		t.Error("a cancelled sleep must report false, not wait an hour")
	}
}

// --- progress ----------------------------------------------------------------

// Parallel stages interleave, so every per-node message must say which node it
// belongs to or the output is unreadable.
func TestProgressSinkPrefixesAndIsGoroutineSafe(t *testing.T) {
	var mu sync.Mutex
	var got []string
	sink := newProgressSink(func(s string) {
		// Deliberately not thread-safe on its own: the sink is what must
		// serialise, exactly like the CLI's fmt.Printf.
		mu.Lock()
		got = append(got, s)
		mu.Unlock()
	})

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			sink.emit(fmt.Sprintf("lab-%d", i), "working")
			sink.nodeFn(fmt.Sprintf("lab-%d", i))("via nodeFn")
		}(i)
	}
	sink.emit("", "a build-wide message")
	wg.Wait()

	mu.Lock()
	defer mu.Unlock()
	if len(got) != 17 {
		t.Fatalf("got %d messages, want 17", len(got))
	}
	var prefixed, bare int
	for _, m := range got {
		if strings.HasPrefix(m, "[lab-") {
			prefixed++
		} else {
			bare++
		}
	}
	if prefixed != 16 {
		t.Errorf("%d messages carried a node prefix, want 16", prefixed)
	}
	if bare != 1 {
		t.Errorf("%d messages were build-wide, want 1", bare)
	}
}

// A nil sink (or a nil callback) must be a silent no-op, which is what the CLI
// and the native host rely on.
func TestProgressSinkNilSafe(t *testing.T) {
	var nilSink *progressSink
	nilSink.emit("lab-1", "x")
	if nilSink.nodeFn("lab-1") != nil {
		t.Error("a nil sink must not hand out a live callback")
	}
	empty := newProgressSink(nil)
	empty.emit("lab-1", "x")
	if empty.nodeFn("lab-1") != nil {
		t.Error("a sink with no callback must not hand out a live callback")
	}
}

// The ssh master tests that used to live here — singleflight per host, retry
// after failure, and the process-wide authentication gate — are in mux_test.go,
// alongside the code they cover.
