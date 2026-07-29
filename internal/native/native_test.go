package native

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"strings"
	"testing"
)

// TestFramingRoundTrip is the contract test the Chrome extension depends on:
// 4-byte little-endian length prefix + UTF-8 JSON.
func TestFramingRoundTrip(t *testing.T) {
	payloads := [][]byte{
		[]byte(`{"id":1,"cmd":"list"}`),
		[]byte(`{}`),
		[]byte(`{"id":2,"cmd":"keyify","endpoint":"home","vmid":100}`),
		[]byte(`{"unicode":"héllo → 世界 🚀"}`),
	}
	var buf bytes.Buffer
	for _, p := range payloads {
		if err := WriteMessage(&buf, p); err != nil {
			t.Fatalf("WriteMessage: %v", err)
		}
	}
	for i, want := range payloads {
		got, err := ReadMessage(&buf)
		if err != nil {
			t.Fatalf("ReadMessage %d: %v", i, err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("frame %d = %q, want %q", i, got, want)
		}
	}
	if _, err := ReadMessage(&buf); err != io.EOF {
		t.Errorf("expected io.EOF at end of stream, got %v", err)
	}
}

// TestLengthPrefixIsLittleEndian pins the byte order explicitly.
func TestLengthPrefixIsLittleEndian(t *testing.T) {
	payload := []byte(`{"id":1}`) // 8 bytes
	var buf bytes.Buffer
	if err := WriteMessage(&buf, payload); err != nil {
		t.Fatal(err)
	}
	raw := buf.Bytes()
	if len(raw) != 4+len(payload) {
		t.Fatalf("frame length = %d, want %d", len(raw), 4+len(payload))
	}
	if got := binary.LittleEndian.Uint32(raw[:4]); got != uint32(len(payload)) {
		t.Errorf("LE length = %d, want %d", got, len(payload))
	}
	// Explicit bytes: 8 -> 08 00 00 00
	want := []byte{0x08, 0x00, 0x00, 0x00}
	if !bytes.Equal(raw[:4], want) {
		t.Errorf("prefix bytes = % x, want % x", raw[:4], want)
	}
	if !bytes.Equal(raw[4:], payload) {
		t.Errorf("body = %q, want %q", raw[4:], payload)
	}
}

func TestWriteJSONAndReadRequest(t *testing.T) {
	var buf bytes.Buffer
	out := map[string]any{"id": 7, "cmd": "keyify", "endpoint": "home", "vmid": 105, "user": "root"}
	if err := WriteJSON(&buf, out); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	req, err := ReadRequest(&buf)
	if err != nil {
		t.Fatalf("ReadRequest: %v", err)
	}
	if req.ID.String() != "7" {
		t.Errorf("ID = %q, want 7", req.ID)
	}
	if req.Cmd != "keyify" || req.Endpoint != "home" || req.VMID != 105 || req.User != "root" {
		t.Errorf("request = %+v", req)
	}
}

func TestResponseShapes(t *testing.T) {
	okBytes, err := json.Marshal(Response{ID: "3", OK: true, Data: map[string]any{"keyified": true}})
	if err != nil {
		t.Fatal(err)
	}
	got := string(okBytes)
	if !strings.Contains(got, `"id":3`) {
		t.Errorf("id must serialize as a JSON number, got %s", got)
	}
	if !strings.Contains(got, `"ok":true`) || !strings.Contains(got, `"keyified":true`) {
		t.Errorf("unexpected success shape: %s", got)
	}
	if strings.Contains(got, `"error"`) {
		t.Errorf("success response must omit error: %s", got)
	}

	errBytes, _ := json.Marshal(Response{ID: "4", OK: false, Error: "boom"})
	got = string(errBytes)
	if !strings.Contains(got, `"ok":false`) || !strings.Contains(got, `"error":"boom"`) {
		t.Errorf("unexpected error shape: %s", got)
	}
	if strings.Contains(got, `"data"`) {
		t.Errorf("error response must omit data: %s", got)
	}
}

func TestReadMessageRejectsOversizeFrame(t *testing.T) {
	var buf bytes.Buffer
	var lenBuf [4]byte
	binary.LittleEndian.PutUint32(lenBuf[:], maxMessage+1)
	buf.Write(lenBuf[:])
	if _, err := ReadMessage(&buf); err == nil {
		t.Fatal("expected an error for an oversize frame")
	}
}

func TestReadMessageZeroLength(t *testing.T) {
	var buf bytes.Buffer
	buf.Write([]byte{0, 0, 0, 0})
	got, err := ReadMessage(&buf)
	if err != nil {
		t.Fatalf("ReadMessage: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("expected empty payload, got %q", got)
	}
}

func TestReadMessageTruncatedBody(t *testing.T) {
	var buf bytes.Buffer
	var lenBuf [4]byte
	binary.LittleEndian.PutUint32(lenBuf[:], 100)
	buf.Write(lenBuf[:])
	buf.WriteString("short")
	if _, err := ReadMessage(&buf); err == nil {
		t.Fatal("expected an error for a truncated frame")
	}
}

// TestEventFrameShapes pins the unsolicited event contract.
func TestEventFrameShapes(t *testing.T) {
	created := eventFrame(watchEventCreated())
	if created["event"] != "created" || created["vmid"] != 105 || created["type"] != "qemu" {
		t.Errorf("created frame = %+v", created)
	}
	if _, hasID := created["id"]; hasID {
		t.Error("event frames must not carry an id")
	}

	keyified := eventFrame(watchEventKeyified())
	for _, k := range []string{"event", "endpoint", "vmid", "name", "alias", "host"} {
		if _, ok := keyified[k]; !ok {
			t.Errorf("keyified frame missing %q: %+v", k, keyified)
		}
	}
	if keyified["event"] != "keyified" {
		t.Errorf("event = %v, want keyified", keyified["event"])
	}

	errFrame := eventFrame(watchEventError())
	if errFrame["event"] != "error" {
		t.Errorf("event = %v, want error", errFrame["event"])
	}
	msg, _ := errFrame["message"].(string)
	if !strings.Contains(msg, "kaboom") {
		t.Errorf("message = %q, want it to contain kaboom", msg)
	}
}
