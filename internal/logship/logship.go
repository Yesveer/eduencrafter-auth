// Package logship sends log entries to the log-manager in the background.
//
// Send never blocks a request: entries are queued and posted in batches every couple of seconds.
// If the log-manager is down, entries are kept (up to a cap) and retried; past the cap the oldest
// are dropped and counted. A nil *Shipper is valid and does nothing, so callers need no checks.
package logship

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// Entry matches the log-manager's ingest format.
type Entry struct {
	Time       time.Time         `json:"time"`
	Service    string            `json:"service,omitempty"`
	Kind       string            `json:"kind"`  // activity | request | security | system
	Level      string            `json:"level"` // info | warn | error
	Action     string            `json:"action,omitempty"`
	Message    string            `json:"message,omitempty"`
	OrgID      string            `json:"orgId,omitempty"`
	ActorID    string            `json:"actorId,omitempty"`
	ActorName  string            `json:"actorName,omitempty"`
	Target     string            `json:"target,omitempty"`
	IP         string            `json:"ip,omitempty"`
	UserAgent  string            `json:"userAgent,omitempty"`
	RequestID  string            `json:"requestId,omitempty"`
	Method     string            `json:"method,omitempty"`
	Path       string            `json:"path,omitempty"`
	Status     int               `json:"status,omitempty"`
	DurationMs int64             `json:"durationMs,omitempty"`
	Meta       map[string]string `json:"meta,omitempty"`
}

const (
	queueSize = 10000
	batchSize = 500  // per POST (the log-manager accepts up to 1000)
	keepMax   = 5000 // entries held while the log-manager is unreachable
	interval  = 2 * time.Second
)

type Shipper struct {
	url, key, service string
	client            *http.Client

	mu     sync.RWMutex // guards closed against Send racing Close
	closed bool
	ch     chan Entry
	done   chan struct{}

	dropped  atomic.Int64
	failing  bool
	lastWarn time.Time
}

// New returns a shipper posting to {baseURL}/internal/logs, or nil when baseURL is empty.
// Call Start once, and Close on shutdown to flush what is queued.
func New(baseURL, key, service string) *Shipper {
	if baseURL == "" {
		return nil
	}
	return &Shipper{
		url: baseURL + "/internal/logs", key: key, service: service,
		client: &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil, MaxIdleConnsPerHost: 2}},
		ch:     make(chan Entry, queueSize),
		done:   make(chan struct{}),
	}
}

// Start runs the background sender.
func (s *Shipper) Start() {
	if s != nil {
		go s.loop()
	}
}

// Send queues an entry. It never blocks; when the queue is full the entry is dropped and counted.
func (s *Shipper) Send(e Entry) {
	if s == nil {
		return
	}
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	if e.Service == "" {
		e.Service = s.service
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return
	}
	select {
	case s.ch <- e:
	default:
		s.dropped.Add(1)
	}
}

// Close stops accepting entries and sends what is queued, waiting at most until ctx ends.
func (s *Shipper) Close(ctx context.Context) {
	if s == nil {
		return
	}
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		close(s.ch)
	}
	s.mu.Unlock()
	select {
	case <-s.done:
	case <-ctx.Done():
		slog.Warn("Log shipping: gave up flushing on shutdown")
	}
}

func (s *Shipper) loop() {
	defer close(s.done)
	t := time.NewTicker(interval)
	defer t.Stop()
	var buf []Entry
	for {
		select {
		case e, ok := <-s.ch:
			if !ok {
				s.flush(buf)
				return
			}
			buf = append(buf, e)
			if len(buf) >= batchSize {
				buf = s.flush(buf)
			}
		case <-t.C:
			buf = s.flush(buf)
		}
	}
}

// flush posts buf in batches and returns what still has to be sent.
func (s *Shipper) flush(buf []Entry) []Entry {
	for len(buf) > 0 {
		n := min(len(buf), batchSize)
		if err := s.post(buf[:n]); err != nil {
			s.noteFailure(err)
			if len(buf) > keepMax { // keep the newest
				s.dropped.Add(int64(len(buf) - keepMax))
				buf = append([]Entry(nil), buf[len(buf)-keepMax:]...)
			}
			return buf
		}
		buf = buf[n:]
	}
	if s.failing {
		s.failing = false
		slog.Info("Log shipping recovered", "url", s.url)
	}
	if d := s.dropped.Swap(0); d > 0 {
		slog.Warn("Log shipping dropped entries", "count", d, "reason", "queue full or log-manager unreachable")
	}
	return nil
}

func (s *Shipper) post(batch []Entry) error {
	body, err := json.Marshal(map[string]any{"entries": batch})
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, s.url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Ingest-Key", s.key)
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return &statusErr{resp.StatusCode}
	}
	return nil
}

type statusErr struct{ code int }

func (e *statusErr) Error() string { return "log-manager answered " + http.StatusText(e.code) }

// noteFailure logs at most once a minute so an outage doesn't flood the console.
func (s *Shipper) noteFailure(err error) {
	s.failing = true
	if time.Since(s.lastWarn) >= time.Minute {
		s.lastWarn = time.Now()
		slog.Warn("Log shipping failed, will retry", "url", s.url, "err", err)
	}
}
