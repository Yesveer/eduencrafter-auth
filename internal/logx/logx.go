// Package logx provides a readable one-line log format:
//
//	2026-12-09 02:27:01 | INFO  | Connected to MongoDB | {"database": "lms-portal"}
//
// Attributes are rendered as a compact JSON object after the message. Use LOG_FORMAT=json
// for machine-readable logs (e.g. when shipping to a log aggregator).
package logx

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"
	"time"
)

// Setup installs the default logger. format is "text" (default) or "json"; level is debug|info|warn|error.
func Setup(format, level string) {
	lv := slog.LevelInfo
	switch strings.ToLower(level) {
	case "debug":
		lv = slog.LevelDebug
	case "warn":
		lv = slog.LevelWarn
	case "error":
		lv = slog.LevelError
	}
	var h slog.Handler
	if strings.EqualFold(format, "json") {
		h = slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: lv})
	} else {
		h = &Handler{w: os.Stdout, mu: &sync.Mutex{}, level: lv}
	}
	slog.SetDefault(slog.New(h))
}

// Handler is a slog.Handler writing "time | LEVEL | message | {attrs}".
type Handler struct {
	w      io.Writer
	mu     *sync.Mutex
	level  slog.Level
	attrs  []slog.Attr
	groups []string
}

func (h *Handler) Enabled(_ context.Context, l slog.Level) bool { return l >= h.level }

func (h *Handler) WithAttrs(as []slog.Attr) slog.Handler {
	c := *h
	c.attrs = append(append([]slog.Attr{}, h.attrs...), qualify(h.groups, as)...)
	return &c
}

func (h *Handler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	c := *h
	c.groups = append(append([]string{}, h.groups...), name)
	return &c
}

func qualify(groups []string, as []slog.Attr) []slog.Attr {
	if len(groups) == 0 {
		return as
	}
	out := make([]slog.Attr, len(as))
	for i, a := range as {
		a.Key = strings.Join(groups, ".") + "." + a.Key
		out[i] = a
	}
	return out
}

func (h *Handler) Handle(_ context.Context, r slog.Record) error {
	attrs := append([]slog.Attr{}, h.attrs...)
	var own []slog.Attr
	r.Attrs(func(a slog.Attr) bool { own = append(own, a); return true })
	attrs = append(attrs, qualify(h.groups, own)...)

	var b bytes.Buffer
	t := r.Time
	if t.IsZero() {
		t = time.Now()
	}
	b.WriteString(t.Format("2006-01-02 15:04:05"))
	b.WriteString(" | ")
	b.WriteString(fmt.Sprintf("%-5s", levelName(r.Level)))
	b.WriteString(" | ")
	b.WriteString(r.Message)
	if len(attrs) > 0 {
		b.WriteString(" | ")
		writeAttrs(&b, attrs)
	}
	b.WriteByte('\n')

	h.mu.Lock()
	defer h.mu.Unlock()
	_, err := h.w.Write(b.Bytes())
	return err
}

func levelName(l slog.Level) string {
	switch {
	case l >= slog.LevelError:
		return "ERROR"
	case l >= slog.LevelWarn:
		return "WARN"
	case l >= slog.LevelInfo:
		return "INFO"
	default:
		return "DEBUG"
	}
}

// writeAttrs renders attributes as {"k": v, ...}, keeping their order.
func writeAttrs(b *bytes.Buffer, attrs []slog.Attr) {
	b.WriteByte('{')
	first := true
	for _, a := range attrs {
		if a.Equal(slog.Attr{}) {
			continue
		}
		if !first {
			b.WriteString(", ")
		}
		first = false
		k, _ := json.Marshal(a.Key)
		b.Write(k)
		b.WriteString(": ")
		writeValue(b, a.Value.Resolve())
	}
	b.WriteByte('}')
}

func writeValue(b *bytes.Buffer, v slog.Value) {
	switch v.Kind() {
	case slog.KindGroup:
		writeAttrs(b, v.Group())
		return
	case slog.KindDuration:
		v = slog.StringValue(v.Duration().String())
	case slog.KindTime:
		v = slog.StringValue(v.Time().Format(time.RFC3339))
	}
	val := v.Any()
	if err, ok := val.(error); ok {
		val = err.Error()
	}
	if s, ok := val.(fmt.Stringer); ok {
		val = s.String()
	}
	j, err := json.Marshal(val)
	if err != nil {
		j, _ = json.Marshal(fmt.Sprint(val))
	}
	b.Write(j)
}
