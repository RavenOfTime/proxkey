package app

import (
	"fmt"
	"strings"
	"time"

	"github.com/RavenOfTime/proxkey/internal/config"
	"github.com/RavenOfTime/proxkey/internal/logging"
	"github.com/RavenOfTime/proxkey/internal/proxmox"
	"github.com/RavenOfTime/proxkey/internal/sshcfg"
)

// Guest lifecycle quick-actions exposed to the extension. These are the small,
// per-guest operations (power state and teardown) that sit alongside keyify /
// revoke — deliberately distinct from the long-running spawn / k8s operations,
// which own the single-op slot and stream progress events. A quick-action runs
// synchronously and returns one result: each underlying Proxmox task finishes
// well inside the native-messaging request window for a single guest.

// guestActions is the allow-list of lifecycle actions. Anything outside it is
// rejected before any Proxmox call is made.
var guestActions = map[string]bool{
	"start":    true,
	"shutdown": true,
	"reboot":   true,
	"delete":   true,
}

// ValidGuestAction reports whether action is a recognised lifecycle action.
func ValidGuestAction(action string) bool {
	return guestActions[strings.TrimSpace(action)]
}

const (
	// guestTaskTimeout bounds a start / shutdown / reboot task, and the delete's
	// own destroy task. A graceful shutdown waits on the guest OS, so it is the
	// slowest of the three. The whole action runs synchronously over native
	// messaging, whose request window is 90s, so this ceiling stays under it with
	// margin (a delete adds the stop below on top) while giving a real OS halt
	// room; a guest that will not halt in time surfaces as a task-timeout error.
	guestTaskTimeout = 60 * time.Second

	// guestStopBeforeDeleteTimeout bounds the hard stop that precedes a delete of
	// a running guest. A hard stop is near-instant (it does not wait on the guest
	// OS), so a short ceiling is enough and keeps stop+delete comfortably inside
	// the request window.
	guestStopBeforeDeleteTimeout = 20 * time.Second
)

// GuestActionResult reports the outcome of a lifecycle quick-action.
type GuestActionResult struct {
	Action string `json:"action"`
	VMID   int    `json:"vmid"`
	Name   string `json:"name"`
	Type   string `json:"type"` // qemu | lxc
	// RemovedBlock is set by delete: whether an ssh config block existed and was
	// removed for the now-deleted guest.
	RemovedBlock bool   `json:"removed_block,omitempty"`
	Warning      string `json:"warning,omitempty"`
}

// GuestAction runs a lifecycle quick-action (start, shutdown, reboot, delete) on
// a single guest, resolving it by numeric vmid or name.
//
// The status preconditions mirror what the popup already gates on (start only
// when stopped; shutdown / reboot only when running) but are re-checked here so
// a stale popup or a direct host call cannot, say, hard-stop a guest that a start
// request was meant for. delete is destructive and doubly gated: confirm must
// echo the guest's real (server-resolved) name, the authoritative check behind
// the popup's typed confirmation and the host's non-empty-confirm backstop.
func GuestAction(cfg *config.Config, ep config.Endpoint, identifier, action, confirm string) (GuestActionResult, error) {
	action = strings.TrimSpace(action)
	if !ValidGuestAction(action) {
		return GuestActionResult{}, fmt.Errorf("unknown guest action %q; want start, shutdown, reboot, or delete", action)
	}
	client, err := ClientFor(ep)
	if err != nil {
		return GuestActionResult{}, err
	}
	res, err := resolveResource(client, identifier)
	if err != nil {
		return GuestActionResult{}, err
	}
	if res.Type != "qemu" && res.Type != "lxc" {
		return GuestActionResult{}, fmt.Errorf("unsupported guest type %q", res.Type)
	}
	logging.Info("guest action start", "endpoint", ep.Name, "vmid", res.VMID, "name", res.Name, "type", res.Type, "action", action)

	result := GuestActionResult{Action: action, VMID: res.VMID, Name: res.Name, Type: res.Type}

	switch action {
	case "start":
		if res.Status == "running" {
			return result, fmt.Errorf("%s (vmid %d) is already running", res.Name, res.VMID)
		}
		if err := runGuestTask(client, res, guestStart, guestTaskTimeout); err != nil {
			return result, err
		}
	case "shutdown":
		if res.Status != "running" {
			return result, fmt.Errorf("%s (vmid %d) is not running", res.Name, res.VMID)
		}
		if err := runGuestTask(client, res, guestShutdown, guestTaskTimeout); err != nil {
			return result, err
		}
	case "reboot":
		if res.Status != "running" {
			return result, fmt.Errorf("%s (vmid %d) is not running; start it instead", res.Name, res.VMID)
		}
		if err := runGuestTask(client, res, guestReboot, guestTaskTimeout); err != nil {
			return result, err
		}
	case "delete":
		if strings.TrimSpace(confirm) != res.Name {
			return result, fmt.Errorf("delete not confirmed: the request must echo the guest name %q in \"confirm\"", res.Name)
		}
		removed, warning, err := deleteGuest(client, ep, res)
		result.RemovedBlock = removed
		result.Warning = warning
		if err != nil {
			return result, err
		}
	}

	logging.Info("guest action done", "endpoint", ep.Name, "vmid", res.VMID, "name", res.Name, "action", action)
	return result, nil
}

// guestOp is one power operation, resolved to the right Proxmox call per guest
// type. Returning ("", nil) is impossible: each op always yields a task UPID.
type guestOp func(client *proxmox.Client, res proxmox.Resource) (upid string, err error)

func guestStart(client *proxmox.Client, res proxmox.Resource) (string, error) {
	if res.Type == "lxc" {
		return client.StartLxc(res.Node, res.VMID)
	}
	return client.StartQemu(res.Node, res.VMID)
}

func guestShutdown(client *proxmox.Client, res proxmox.Resource) (string, error) {
	if res.Type == "lxc" {
		return client.ShutdownLxc(res.Node, res.VMID)
	}
	return client.ShutdownQemu(res.Node, res.VMID)
}

func guestReboot(client *proxmox.Client, res proxmox.Resource) (string, error) {
	if res.Type == "lxc" {
		return client.RebootLxc(res.Node, res.VMID)
	}
	return client.RebootQemu(res.Node, res.VMID)
}

func guestStop(client *proxmox.Client, res proxmox.Resource) (string, error) {
	if res.Type == "lxc" {
		return client.StopLxc(res.Node, res.VMID)
	}
	return client.StopQemu(res.Node, res.VMID)
}

func guestDelete(client *proxmox.Client, res proxmox.Resource) (string, error) {
	if res.Type == "lxc" {
		return client.DeleteLxc(res.Node, res.VMID)
	}
	return client.DeleteQemu(res.Node, res.VMID)
}

// runGuestTask starts a power op and waits for its task to finish.
func runGuestTask(client *proxmox.Client, res proxmox.Resource, op guestOp, timeout time.Duration) error {
	upid, err := op(client, res)
	if err != nil {
		return err
	}
	return client.WaitTask(res.Node, upid, timeout)
}

// deleteGuest hard-stops a running guest, deletes it, and removes the proxkey
// ssh config block that referenced it — the same per-VM teardown k8s destroy
// does for each cluster node. A hard stop (not a graceful shutdown) is used
// because teardown wants the guest gone promptly; ssh block removal is
// best-effort and folded into a warning rather than failing a completed delete.
func deleteGuest(client *proxmox.Client, ep config.Endpoint, res proxmox.Resource) (removedBlock bool, warning string, err error) {
	if res.Status == "running" {
		if err := runGuestTask(client, res, guestStop, guestStopBeforeDeleteTimeout); err != nil {
			return false, "", fmt.Errorf("stop %s before delete: %w", res.Name, err)
		}
	}
	if err := runGuestTask(client, res, guestDelete, guestTaskTimeout); err != nil {
		return false, "", fmt.Errorf("delete %s: %w", res.Name, err)
	}
	removed, rmErr := sshcfg.RemoveBlock(ep.Name, res.VMID)
	if rmErr != nil {
		return false, "remove ssh config block: " + rmErr.Error(), nil
	}
	return removed, "", nil
}
