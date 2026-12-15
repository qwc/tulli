// Package logging sets up tulli's logs (spec §5.1): plain text for people at a
// terminal, or JSON shaped after the Elastic Common Schema (ECS) for a log
// pipeline. tulli writes to stdout/stderr only; Filebeat, Fluent Bit or
// Vector ship the lines to Elasticsearch.
//
// Audit events (who did what) are ordinary log records with a fixed shape —
// event.dataset=tulli.audit plus event.kind/category/action/outcome — so one
// query finds them all. They can additionally be written to their own file.
package logging

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"time"
)

// ECSVersion is the schema version the JSON output follows.
const ECSVersion = "8.11.0"

// AuditDataset marks audit records.
const AuditDataset = "tulli.audit"

// Config selects format and level.
type Config struct {
	Format    string // "json" or "text"
	Level     string // debug, info, warn, error
	AuditFile string // also append audit records (JSON) here; "" = no
}

// FromEnv reads TULLI_LOG_FORMAT (default json in production mode, else
// text), TULLI_LOG_LEVEL (default info) and TULLI_AUDIT_LOG_FILE.
func FromEnv(getenv func(string) string) Config {
	format := strings.ToLower(getenv("TULLI_LOG_FORMAT"))
	if format == "" {
		format = "text"
		if strings.EqualFold(getenv("TULLI_ENV"), "production") {
			format = "json"
		}
	}
	return Config{Format: format, Level: getenv("TULLI_LOG_LEVEL"), AuditFile: getenv("TULLI_AUDIT_LOG_FILE")}
}

// New builds the logger writing to w. The returned close function closes the
// audit file, if any.
func New(w io.Writer, cfg Config) (*slog.Logger, func() error, error) {
	var lvl slog.Level
	switch strings.ToLower(cfg.Level) {
	case "", "info":
		lvl = slog.LevelInfo
	case "debug":
		lvl = slog.LevelDebug
	case "warn", "warning":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		return nil, nil, fmt.Errorf("TULLI_LOG_LEVEL %q: want debug, info, warn or error", cfg.Level)
	}
	var h slog.Handler
	switch cfg.Format {
	case "json":
		h = ecsHandler(w, lvl)
	case "text", "":
		h = slog.NewTextHandler(w, &slog.HandlerOptions{Level: lvl})
	default:
		return nil, nil, fmt.Errorf("TULLI_LOG_FORMAT %q: want json or text", cfg.Format)
	}
	closer := func() error { return nil }
	if cfg.AuditFile != "" {
		f, err := os.OpenFile(cfg.AuditFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, nil, fmt.Errorf("TULLI_AUDIT_LOG_FILE: %w", err)
		}
		h = &teeAudit{Handler: h, audit: ecsHandler(f, slog.LevelDebug)}
		closer = f.Close
	}
	return slog.New(h), closer, nil
}

// ecsHandler writes ECS-shaped JSON lines.
func ecsHandler(w io.Writer, lvl slog.Level) slog.Handler {
	return slog.NewJSONHandler(w, &slog.HandlerOptions{Level: lvl, ReplaceAttr: ecsAttr}).
		WithAttrs([]slog.Attr{slog.String("ecs.version", ECSVersion), slog.String("service.name", "tulli")})
}

// ecsAttr renames slog's built-in keys to ECS and maps "err".
func ecsAttr(groups []string, a slog.Attr) slog.Attr {
	if len(groups) > 0 {
		return a
	}
	switch a.Key {
	case slog.TimeKey:
		return slog.String("@timestamp", a.Value.Time().UTC().Format(time.RFC3339Nano))
	case slog.LevelKey:
		return slog.String("log.level", strings.ToLower(a.Value.String()))
	case slog.MessageKey:
		return slog.Attr{Key: "message", Value: a.Value}
	case "err", "error":
		return slog.String("error.message", a.Value.String())
	}
	return a
}

// teeAudit passes everything to the main handler and audit records also to
// the audit file.
type teeAudit struct {
	slog.Handler
	audit   slog.Handler
	isAudit bool // set by WithAttrs when the logger carries the dataset
}

func (t *teeAudit) Handle(ctx context.Context, r slog.Record) error {
	err := t.Handler.Handle(ctx, r)
	if t.isAudit || isAuditRecord(r) {
		if e := t.audit.Handle(ctx, r.Clone()); e != nil && err == nil {
			err = e
		}
	}
	return err
}

func (t *teeAudit) Enabled(ctx context.Context, l slog.Level) bool {
	return t.Handler.Enabled(ctx, l) || t.audit.Enabled(ctx, l)
}

func (t *teeAudit) WithAttrs(as []slog.Attr) slog.Handler {
	aud := t.isAudit
	for _, a := range as {
		if a.Key == "event.dataset" && a.Value.String() == AuditDataset {
			aud = true
		}
	}
	return &teeAudit{Handler: t.Handler.WithAttrs(as), audit: t.audit.WithAttrs(as), isAudit: aud}
}

func (t *teeAudit) WithGroup(name string) slog.Handler {
	return &teeAudit{Handler: t.Handler.WithGroup(name), audit: t.audit.WithGroup(name), isAudit: t.isAudit}
}

func isAuditRecord(r slog.Record) bool {
	found := false
	r.Attrs(func(a slog.Attr) bool {
		if a.Key == "event.dataset" && a.Value.String() == AuditDataset {
			found = true
			return false
		}
		return true
	})
	return found
}

// Outcomes (ECS event.outcome).
const (
	Success = "success"
	Failure = "failure"
)

// category maps an action to its ECS event.category.
func category(action string) string {
	switch {
	case strings.HasPrefix(action, "login"), action == "signout-all":
		return "authentication"
	case strings.HasPrefix(action, "user-"), strings.HasPrefix(action, "token-"), strings.HasPrefix(action, "password-"):
		return "iam"
	default:
		return "configuration"
	}
}

type ctxKey struct{}

// WithSourceIP stores the client address for Audit.
func WithSourceIP(ctx context.Context, ip string) context.Context {
	return context.WithValue(ctx, ctxKey{}, ip)
}

type authzKey struct{}

// WithAuthzSlot gives a request a place to record where its permission came
// from (spec §5.7); Audit adds it to every record of the request as
// tulli.authz once SetAuthz filled it.
func WithAuthzSlot(ctx context.Context) context.Context {
	return context.WithValue(ctx, authzKey{}, new(string))
}

// Authz is what SetAuthz recorded for the request ("" = nothing).
func Authz(ctx context.Context) string {
	if p, ok := ctx.Value(authzKey{}).(*string); ok {
		return *p
	}
	return ""
}

// SetAuthz records the permission source of the request ("global" or
// "team:<name>[,<name>]"). Without a slot it does nothing.
func SetAuthz(ctx context.Context, via string) {
	if p, ok := ctx.Value(authzKey{}).(*string); ok {
		*p = via
	}
}

// Audit writes one audit record: action like "login" or "repo-block",
// outcome Success or Failure, then ECS attributes (user.name, user.id,
// target.user.id, ...). The source address comes from the context.
func Audit(ctx context.Context, log *slog.Logger, action, outcome string, attrs ...any) {
	base := []any{
		"event.dataset", AuditDataset,
		"event.kind", "event",
		"event.category", category(action),
		"event.action", action,
		"event.outcome", outcome,
	}
	if ip, ok := ctx.Value(ctxKey{}).(string); ok && ip != "" {
		base = append(base, "source.ip", ip)
	}
	if p, ok := ctx.Value(authzKey{}).(*string); ok && *p != "" {
		base = append(base, "tulli.authz", *p)
	}
	log.InfoContext(ctx, "audit: "+action+" "+outcome, append(base, attrs...)...)
}

// AuditSink receives every audit record as flat ECS fields (the same keys as
// the JSON output, with @timestamp and message). It is called on the logging
// path, so it must not block; the webhook dispatcher queues the record.
type AuditSink interface {
	AuditRecord(ctx context.Context, fields map[string]any)
}

// WithAuditSink returns a logger that also hands audit records to sink
// (the audit webhook event, spec §5.2). Loggers derived from it (With,
// WithGroup) keep doing so.
func WithAuditSink(l *slog.Logger, sink AuditSink) *slog.Logger {
	return slog.New(&sinkHandler{Handler: l.Handler(), sink: sink})
}

type sinkHandler struct {
	slog.Handler
	sink    AuditSink
	attrs   []slog.Attr // from WithAttrs, part of every record
	isAudit bool
}

func (s *sinkHandler) Handle(ctx context.Context, r slog.Record) error {
	err := s.Handler.Handle(ctx, r)
	if s.isAudit || isAuditRecord(r) {
		fields := map[string]any{
			"@timestamp": r.Time.UTC().Format(time.RFC3339Nano),
			"message":    r.Message,
		}
		add := func(a slog.Attr) bool {
			a.Value = a.Value.Resolve()
			if a.Key == "err" || a.Key == "error" {
				a.Key = "error.message"
			}
			v := a.Value.Any()
			if e, ok := v.(error); ok { // errors marshal to {} otherwise
				v = e.Error()
			}
			fields[a.Key] = v
			return true
		}
		for _, a := range s.attrs {
			add(a)
		}
		r.Attrs(add)
		s.sink.AuditRecord(ctx, fields)
	}
	return err
}

func (s *sinkHandler) WithAttrs(as []slog.Attr) slog.Handler {
	aud := s.isAudit
	for _, a := range as {
		if a.Key == "event.dataset" && a.Value.String() == AuditDataset {
			aud = true
		}
	}
	return &sinkHandler{Handler: s.Handler.WithAttrs(as), sink: s.sink,
		attrs: append(append([]slog.Attr(nil), s.attrs...), as...), isAudit: aud}
}

// WithGroup keeps the sink; grouped attributes are not used by audit records.
func (s *sinkHandler) WithGroup(name string) slog.Handler {
	return &sinkHandler{Handler: s.Handler.WithGroup(name), sink: s.sink, attrs: s.attrs, isAudit: s.isAudit}
}
