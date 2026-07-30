package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/RavenOfTime/proxkey/internal/config"
	"github.com/RavenOfTime/proxkey/internal/proxmox"
	"github.com/RavenOfTime/proxkey/internal/sshcfg"
)

// --- vmid reservation --------------------------------------------------------

// /cluster/nextid is a READ of the lowest free id, not a reservation. Calling it
// once per node in parallel hands every node the same id and the clones collide,
// so the ids must be chosen in one pass up front.
func TestReserveVMIDsReturnsDistinctFreeIDs(t *testing.T) {
	inUse := []proxmox.Resource{
		{Type: "qemu", VMID: 100}, {Type: "qemu", VMID: 101},
		{Type: "lxc", VMID: 103}, // a container still occupies the id space
		{Type: "qemu", VMID: 105},
	}
	var nextidCalls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/cluster/nextid"):
			nextidCalls.Add(1)
			fmt.Fprint(w, `{"data":"102"}`)
		case strings.HasSuffix(r.URL.Path, "/cluster/resources"):
			body, _ := json.Marshal(map[string]any{"data": inUse})
			w.Write(body)
		default:
			http.Error(w, "unexpected "+r.URL.Path, http.StatusNotImplemented)
		}
	}))
	defer srv.Close()
	client := proxmox.New(srv.URL, "root@pam!t", "secret", proxmox.Options{Insecure: true})

	ids, err := reserveVMIDs(client, 4)
	if err != nil {
		t.Fatalf("reserveVMIDs: %v", err)
	}
	// 102 is free; 103 is a container and 105 a VM, so both are skipped.
	want := []int{102, 104, 106, 107}
	if len(ids) != len(want) {
		t.Fatalf("got %v, want %v", ids, want)
	}
	for i := range want {
		if ids[i] != want[i] {
			t.Errorf("ids = %v, want %v", ids, want)
			break
		}
	}
	// One pass, not one call per node.
	if got := nextidCalls.Load(); got != 1 {
		t.Errorf("/cluster/nextid was called %d times; reservation must be a single pass", got)
	}

	seen := map[int]bool{}
	for _, id := range ids {
		if seen[id] {
			t.Fatalf("duplicate vmid %d in %v", id, ids)
		}
		seen[id] = true
	}
}

func TestReserveVMIDsZero(t *testing.T) {
	ids, err := reserveVMIDs(nil, 0)
	if err != nil || len(ids) != 0 {
		t.Errorf("reserving zero ids must be a no-op, got %v / %v", ids, err)
	}
}

// --- clone lock retry --------------------------------------------------------

func TestLooksLikeGuestLocked(t *testing.T) {
	locked := []string{
		"VM is locked (clone)",
		"can't lock file '/var/lock/qemu-server/lock-9000.conf' - got timeout",
		"unable to acquire lock",
		"CT is locked (create)",
	}
	for _, m := range locked {
		if !looksLikeGuestLocked(m) {
			t.Errorf("%q should be recognised as a transient lock", m)
		}
	}
	notLocked := []string{
		"storage 'local-lvm' does not exist",
		"403 Permission check failed",
		"no such volume",
		"",
	}
	for _, m := range notLocked {
		if looksLikeGuestLocked(m) {
			t.Errorf("%q is a real failure and must not be retried", m)
		}
	}
}

// Proxmox locks the SOURCE template for the duration of a clone, so concurrent
// clones from one template are rejected rather than queued. Waiting our turn is
// the right response: the parallel win comes from the boots and installs that
// follow, which dwarf the clone.
func TestCloneWithRetryWaitsOutTheTemplateLock(t *testing.T) {
	prev := cloneLockPoll
	cloneLockPoll = time.Millisecond
	defer func() { cloneLockPoll = prev }()

	var attempts atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if n < 3 {
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprint(w, `{"errors":"VM is locked (clone)"}`)
			return
		}
		fmt.Fprint(w, `{"data":"UPID:pve1:0000:clone::root@pam:"}`)
	}))
	defer srv.Close()
	client := proxmox.New(srv.URL, "root@pam!t", "secret", proxmox.Options{Insecure: true})

	var announced []string
	pool := &vmidPool{ids: []int{102, 103}}
	vmid, upid, err := cloneWithRetry(context.Background(), client, "pve1", 9000, "lab-2", "local-lvm", pool,
		func(m string) { announced = append(announced, m) })
	if err != nil {
		t.Fatalf("cloneWithRetry: %v", err)
	}
	if vmid != 102 {
		t.Errorf("vmid = %d, want the first reserved id 102 (a lock is not a collision)", vmid)
	}
	if !strings.HasPrefix(upid, "UPID:") {
		t.Errorf("upid = %q", upid)
	}
	if attempts.Load() != 3 {
		t.Errorf("made %d attempts, want 3 (two rejections then success)", attempts.Load())
	}
	// The operator should be told why a node is sitting still, but only once.
	var lockNotices int
	for _, m := range announced {
		if strings.Contains(m, "storage lock") {
			lockNotices++
		}
	}
	if lockNotices != 1 {
		t.Errorf("announced the wait %d times, want exactly 1: %v", lockNotices, announced)
	}
}

// A real failure must not be retried for fifteen minutes.
func TestCloneWithRetryDoesNotRetryRealFailures(t *testing.T) {
	var attempts atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		http.Error(w, `{"errors":"storage 'nope' does not exist"}`, http.StatusInternalServerError)
	}))
	defer srv.Close()
	client := proxmox.New(srv.URL, "root@pam!t", "secret", proxmox.Options{Insecure: true})

	pool := &vmidPool{ids: []int{102}}
	if _, _, err := cloneWithRetry(context.Background(), client, "pve1", 9000, "lab-2", "nope", pool, nil); err == nil {
		t.Fatal("a real failure must surface immediately")
	}
	if attempts.Load() != 1 {
		t.Errorf("made %d attempts on a non-lock error, want 1", attempts.Load())
	}
}

// A cancelled build must stop waiting for the template rather than hold the slot
// for the full timeout.
func TestCloneWithRetryHonoursCancellation(t *testing.T) {
	prev := cloneLockPoll
	cloneLockPoll = 10 * time.Millisecond
	defer func() { cloneLockPoll = prev }()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"errors":"VM is locked (clone)"}`, http.StatusInternalServerError)
	}))
	defer srv.Close()
	client := proxmox.New(srv.URL, "root@pam!t", "secret", proxmox.Options{Insecure: true})

	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(30 * time.Millisecond); cancel() }()

	done := make(chan error, 1)
	go func() {
		pool := &vmidPool{ids: []int{102}}
		_, _, err := cloneWithRetry(ctx, client, "pve1", 9000, "lab-2", "local-lvm", pool, nil)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected a cancellation error")
		}
		if !strings.Contains(err.Error(), "cancelled") {
			t.Errorf("error should say it was cancelled, got: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cloneWithRetry ignored cancellation")
	}
}

// --- shared file writes ------------------------------------------------------

// Every node in a parallel create writes its own ssh Host block into one file,
// via read-modify-write. Without serialisation that is a lost update, and the
// guest whose block vanished is unreachable by name.
func TestConcurrentSSHConfigWritesAllSurvive(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	const n = 12
	var wg sync.WaitGroup
	errs := make([]error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs[i] = sshcfg.WriteBlock(sshcfg.Block{
				Endpoint: "home",
				VMID:     100 + i,
				Name:     fmt.Sprintf("lab-%d", i),
				HostName: fmt.Sprintf("10.0.0.%d", 50+i),
				User:     "ubuntu",
			})
		}(i)
	}
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("WriteBlock %d: %v", i, err)
		}
	}
	blocks, err := sshcfg.AllBlocks()
	if err != nil {
		t.Fatalf("AllBlocks: %v", err)
	}
	if len(blocks) != n {
		t.Fatalf("%d of %d Host blocks survived concurrent writes", len(blocks), n)
	}
	seen := map[int]bool{}
	for _, b := range blocks {
		seen[b.VMID] = true
	}
	for i := 0; i < n; i++ {
		if !seen[100+i] {
			t.Errorf("the block for vmid %d was lost", 100+i)
		}
	}
}

// Same story for known_hosts: a lost entry means the first ssh to that guest
// fails closed on an unknown host key.
func TestConcurrentHostKeyPinsAllSurvive(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	const n = 12
	var wg sync.WaitGroup
	errs := make([]error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs[i] = pinHostKeysToFile(fmt.Sprintf("10.0.0.%d", 50+i), []hostKeyEntry{
				{keyType: "ssh-ed25519", keyB64: fmt.Sprintf("AAAAC3NzaC1lZDI1NTE5AAAAI%040d", i)},
			})
		}(i)
	}
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("pinHostKeysToFile %d: %v", i, err)
		}
	}
	path, err := knownHostsPath()
	if err != nil {
		t.Fatal(err)
	}
	data, err := readFileString(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		host := fmt.Sprintf("10.0.0.%d", 50+i)
		if !strings.Contains(data, host) {
			t.Errorf("the host key for %s was lost to a concurrent write", host)
		}
	}
}

// --- backend ordering --------------------------------------------------------

// Allocation must complete for EVERY node before any VM is created, because the
// allocator is a read-then-write and a second concurrent pass would hand out an
// address the first had already taken but not yet written.
func TestBackendPlanAssignsEveryNodeBeforeAnySpawn(t *testing.T) {
	b := testStaticBackend(t, nil)
	names := []string{"lab-1", "lab-2", "lab-3"}

	// Before Plan, no node has networking to spawn with.
	for _, name := range names {
		if _, ok := b.SpawnNet(name); ok {
			t.Fatalf("%s had an address before Plan ran", name)
		}
	}
	if err := b.Plan(names); err != nil {
		t.Fatalf("Plan: %v", err)
	}
	// After Plan, all of them do — one pass, all decided.
	addrs := map[string]bool{}
	for _, name := range names {
		sn, ok := b.SpawnNet(name)
		if !ok {
			t.Fatalf("%s has no address after Plan", name)
		}
		if addrs[sn.KnownIP] {
			t.Fatalf("%s was given an address already handed out: %s", name, sn.KnownIP)
		}
		addrs[sn.KnownIP] = true
	}
}

// The nebula allocator's ledger is the CA directory, so signing must also happen
// once, up front — a concurrent scan would read the directory before the other
// worker's certificate landed in it.
func TestNebulaPlanSignsEveryNodeUpFront(t *testing.T) {
	caDir := t.TempDir()
	writeFixture(t, caDir, "ca.crt", "CA")
	writeFixture(t, caDir, "ca.key", "CAKEY")

	var mu sync.Mutex
	var signed []string
	defer stubNebulaCert(func(bin string, args ...string) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		if args[0] == "sign" {
			for i, a := range args {
				if a == "-name" {
					signed = append(signed, args[i+1])
				}
			}
			// The signer writes into the CA directory, which is what the next
			// scan reads; emulate that so the fixture stays honest.
			for i, a := range args {
				if a == "-out-crt" {
					writeFixtureRaw(args[i+1], "CERT")
				}
				if a == "-out-key" {
					writeFixtureRaw(args[i+1], "KEY")
				}
			}
			return "", nil
		}
		return `[{"details":{"name":"x","networks":[],"isCa":false},"version":2}]`, nil
	})()

	b, err := newNebulaBackend(config.Nebula{
		LighthouseHost: "203.0.113.9:4242",
		LighthouseIP:   "10.42.0.1",
		OverlayCIDR:    "10.42.0.0/24",
		CADir:          caDir,
		RangeStart:     "10.42.0.50",
		RangeEnd:       "10.42.0.99",
	})
	if err != nil {
		t.Fatalf("newNebulaBackend: %v", err)
	}
	if err := b.Plan([]string{"lab-1", "lab-2", "lab-3"}); err != nil {
		t.Fatalf("Plan: %v", err)
	}
	if len(signed) != 3 {
		t.Fatalf("signed %v, want all three before any VM exists", signed)
	}
	// Distinct addresses, decided in one single-threaded pass.
	addrs := map[string]bool{}
	for _, a := range b.PlannedAddresses() {
		if addrs[a.OverlayIP] {
			t.Fatalf("address %s was allocated twice: %+v", a.OverlayIP, b.PlannedAddresses())
		}
		addrs[a.OverlayIP] = true
	}
	if len(addrs) != 3 {
		t.Errorf("got %d distinct addresses, want 3", len(addrs))
	}
}

// --- helpers -----------------------------------------------------------------

func readFileString(path string) (string, error) {
	b, err := os.ReadFile(path)
	return string(b), err
}

// writeFixtureRaw stands in for what nebula-cert would write, so the next
// inventory scan sees the certificate the signer claims to have produced.
func writeFixtureRaw(path, content string) {
	_ = os.WriteFile(path, []byte(content), 0o600)
}

// --- vmid pool ---------------------------------------------------------------

// Proxmox has no way to reserve a vmid, so one that was free when it was chosen
// can be taken by somebody else's create before the clone runs. That must cost a
// retry at another id, not the whole build.
func TestCloneWithRetryTakesAnotherIDWhenOneIsTaken(t *testing.T) {
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := make([]byte, 512)
		n, _ := r.Body.Read(body)
		seen = append(seen, string(body[:n]))
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(string(body[:n]), "newid=102") {
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprint(w, `{"errors":"unable to create VM 102: config file already exists"}`)
			return
		}
		fmt.Fprint(w, `{"data":"UPID:pve1:0000:clone::root@pam:"}`)
	}))
	defer srv.Close()
	client := proxmox.New(srv.URL, "root@pam!t", "secret", proxmox.Options{Insecure: true})

	pool := &vmidPool{ids: []int{102, 103}}
	vmid, _, err := cloneWithRetry(context.Background(), client, "pve1", 9000, "lab-1", "local-lvm", pool, nil)
	if err != nil {
		t.Fatalf("cloneWithRetry: %v", err)
	}
	if vmid != 103 {
		t.Errorf("vmid = %d, want 103 (the spare, after 102 was taken)", vmid)
	}
}

// Running out of spares is a real failure and must say so.
func TestCloneWithRetryFailsWhenSparesRunOut(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"errors":"config file already exists"}`, http.StatusInternalServerError)
	}))
	defer srv.Close()
	client := proxmox.New(srv.URL, "root@pam!t", "secret", proxmox.Options{Insecure: true})

	pool := &vmidPool{ids: []int{102, 103}}
	_, _, err := cloneWithRetry(context.Background(), client, "pve1", 9000, "lab-1", "local-lvm", pool, nil)
	if err == nil {
		t.Fatal("expected a failure once the spares are exhausted")
	}
	if !strings.Contains(err.Error(), "spare vmids") {
		t.Errorf("the error should say the spares ran out, got: %v", err)
	}
}

// The pool hands each caller a distinct id, which is the whole point when N
// workers clone at once.
func TestVMIDPoolHandsOutDistinctIDsUnderConcurrency(t *testing.T) {
	pool := &vmidPool{ids: []int{100, 101, 102, 103, 104, 105, 106, 107}}
	var mu sync.Mutex
	got := map[int]bool{}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			id, ok := pool.next()
			if !ok {
				t.Error("pool ran dry early")
				return
			}
			mu.Lock()
			if got[id] {
				t.Errorf("vmid %d handed out twice", id)
			}
			got[id] = true
			mu.Unlock()
		}()
	}
	wg.Wait()
	if len(got) != 8 {
		t.Errorf("got %d distinct ids, want 8", len(got))
	}
	if _, ok := pool.next(); ok {
		t.Error("an exhausted pool must report empty")
	}
}

// The batch reserves spares beyond the guests it needs, so a collision has
// somewhere to go.
func TestNewVMIDPoolReservesSpares(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/cluster/nextid") {
			fmt.Fprint(w, `{"data":"200"}`)
			return
		}
		fmt.Fprint(w, `{"data":[]}`)
	}))
	defer srv.Close()
	client := proxmox.New(srv.URL, "root@pam!t", "secret", proxmox.Options{Insecure: true})

	pool, err := newVMIDPool(client, 3)
	if err != nil {
		t.Fatalf("newVMIDPool: %v", err)
	}
	if len(pool.ids) != 3+spareVMIDs {
		t.Errorf("reserved %d ids for 3 guests, want %d", len(pool.ids), 3+spareVMIDs)
	}
}
