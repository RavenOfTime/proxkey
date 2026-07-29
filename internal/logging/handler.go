package logging

import (
	"context"
	"log/slog"
)

// redactHandler wraps another slog.Handler and passes every log record through
// Redact before it reaches the wrapped handler: the message text and every
// string-valued attribute (recursing into groups) are scrubbed. Doing this in
// the handler rather than at each call site makes redaction the default —
// forgetting to redact a value cannot leak it, because it is redacted on the
// way out regardless.
type redactHandler struct {
	inner slog.Handler
}

func (h redactHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.inner.Enabled(ctx, level)
}

func (h redactHandler) Handle(ctx context.Context, r slog.Record) error {
	nr := slog.NewRecord(r.Time, r.Level, Redact(r.Message), r.PC)
	r.Attrs(func(a slog.Attr) bool {
		nr.AddAttrs(redactAttr(a))
		return true
	})
	return h.inner.Handle(ctx, nr)
}

func (h redactHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	redacted := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		redacted[i] = redactAttr(a)
	}
	return redactHandler{inner: h.inner.WithAttrs(redacted)}
}

func (h redactHandler) WithGroup(name string) slog.Handler {
	return redactHandler{inner: h.inner.WithGroup(name)}
}

// redactAttr redacts a single attribute. String values are scrubbed; group
// values are scrubbed recursively; every other kind (numbers, bools,
// durations, times) is left as-is. A LogValuer is resolved first so its
// produced value is redacted too.
func redactAttr(a slog.Attr) slog.Attr {
	v := a.Value.Resolve()
	switch v.Kind() {
	case slog.KindString:
		a.Value = slog.StringValue(Redact(v.String()))
	case slog.KindGroup:
		group := v.Group()
		redacted := make([]slog.Attr, len(group))
		for i, ga := range group {
			redacted[i] = redactAttr(ga)
		}
		a.Value = slog.GroupValue(redacted...)
	default:
		a.Value = v
	}
	return a
}
