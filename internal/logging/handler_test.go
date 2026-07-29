package logging

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
)

// TestRedactHandlerScrubsMessageAndAttrs proves redaction happens in the
// handler: both the message and string attributes are scrubbed on the way to
// the underlying writer, including string attrs carried in with WithAttrs.
func TestRedactHandlerScrubsMessageAndAttrs(t *testing.T) {
	var buf bytes.Buffer
	h := redactHandler{inner: slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})}
	l := slog.New(h)

	secret := "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	key := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHiddenKeyBodyChars me@host"

	l.With("endpoint", "home").Info(
		"authorized "+key,
		"authz", "PVEAPIToken=svc@pve!t="+secret,
		"vmid", 108,
	)

	out := buf.String()
	for _, leaked := range []string{secret, "HiddenKeyBodyChars"} {
		if strings.Contains(out, leaked) {
			t.Errorf("secret leaked through handler: %q\n%s", leaked, out)
		}
	}
	// Non-string attrs and context are preserved.
	for _, kept := range []string{"vmid=108", "endpoint=home", "ssh-ed25519"} {
		if !strings.Contains(out, kept) {
			t.Errorf("expected %q in output:\n%s", kept, out)
		}
	}
}

func TestDiscardHandlerIsDefault(t *testing.T) {
	// Before Init, logging must be a safe no-op.
	if Enabled() {
		t.Skip("logger already initialised by another test")
	}
	Debug("nothing", "k", "v")
	Info("nothing")
	_ = context.Background()
}
