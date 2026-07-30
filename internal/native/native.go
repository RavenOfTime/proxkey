// Package native implements the Chrome native-messaging wire protocol: a 4-byte
// little-endian uint32 length prefix followed by that many bytes of UTF-8 JSON,
// in both directions over stdin/stdout.
//
// IMPORTANT: nothing in this package may write to stdout except framed
// messages. All diagnostics go to stderr.
package native

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
)

// maxMessage is Chrome's inbound frame cap (1 MiB). We apply it in both
// directions defensively.
const maxMessage = 1 << 20

// Request is an inbound command frame. Params beyond the known fields are
// captured via the Extra map by decoding twice at the call site if needed; the
// typed fields cover every documented command.
type Request struct {
	ID       json.Number `json:"id"`
	Cmd      string      `json:"cmd"`
	Endpoint string      `json:"endpoint,omitempty"`
	VMID     int         `json:"vmid,omitempty"`
	User     string      `json:"user,omitempty"`
	Host     string      `json:"host,omitempty"`

	// Action selects a guest lifecycle quick-action for the "guestAction"
	// command: start | shutdown | reboot | delete. delete additionally requires
	// Confirm to echo the guest name (below), the same double-gate as k8sDestroy.
	Action string `json:"action,omitempty"`

	// Fields below are used by the "spawn" command (create a new VM).
	Name    string `json:"name,omitempty"`
	Node    string `json:"node,omitempty"`
	OS      string `json:"os,omitempty"`
	Cores   int    `json:"cores,omitempty"`
	Mem     int    `json:"mem,omitempty"`
	Disk    int    `json:"disk,omitempty"`
	Storage string `json:"storage,omitempty"`

	// Fields below are used by the "k8sCreate" / "k8sDestroy" commands. Cluster
	// is the cluster name (a stricter, lowercase-only shape than a VM Name);
	// Nodes is the node count; Addons is a comma-separated list layered on top of
	// the built-in defaults. Confirm must echo Cluster for a destroy to proceed —
	// a host-side backstop behind the popup's typed confirmation.
	Cluster string `json:"cluster,omitempty"`
	Nodes   int    `json:"nodes,omitempty"`
	Addons  string `json:"addons,omitempty"`
	Confirm string `json:"confirm,omitempty"`

	// Net selects how the guest(s) get an address that does not change:
	// dhcp (the default when omitted) | static | nebula | tailscale. It is used
	// by "spawn" and "k8sCreate".
	//
	// The value arrives from a popup the host does not control, so it is checked
	// against app.ValidNetMode rather than trusted, and the mode's configuration
	// section is verified before any work starts — the host cannot prompt for a
	// missing one over a pipe, so it returns the CLI command to run instead.
	Net string `json:"net,omitempty"`
}

// Response is an outbound reply frame.
type Response struct {
	ID    json.Number `json:"id"`
	OK    bool        `json:"ok"`
	Data  any         `json:"data,omitempty"`
	Error string      `json:"error,omitempty"`
}

// ReadMessage reads one framed message from r and returns its JSON payload.
// io.EOF is returned cleanly when the stream ends at a frame boundary.
func ReadMessage(r io.Reader) ([]byte, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return nil, err // includes io.EOF at a clean boundary
	}
	n := binary.LittleEndian.Uint32(lenBuf[:])
	if n == 0 {
		return []byte{}, nil
	}
	if n > maxMessage {
		return nil, fmt.Errorf("native: frame too large (%d bytes)", n)
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, err
	}
	return payload, nil
}

// WriteMessage writes payload to w with a 4-byte little-endian length prefix.
func WriteMessage(w io.Writer, payload []byte) error {
	if len(payload) > maxMessage {
		return fmt.Errorf("native: frame too large (%d bytes)", len(payload))
	}
	var lenBuf [4]byte
	binary.LittleEndian.PutUint32(lenBuf[:], uint32(len(payload)))
	if _, err := w.Write(lenBuf[:]); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

// WriteJSON marshals v and writes it as a single frame.
func WriteJSON(w io.Writer, v any) error {
	payload, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return WriteMessage(w, payload)
}

// ReadRequest reads and decodes a single Request frame.
func ReadRequest(r io.Reader) (*Request, error) {
	payload, err := ReadMessage(r)
	if err != nil {
		return nil, err
	}
	var req Request
	if err := json.Unmarshal(payload, &req); err != nil {
		return nil, err
	}
	return &req, nil
}
