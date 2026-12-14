package guard

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Severity levels used in alerts and the SARIF/table reports.
const (
	SevCritical = "critical"
	SevHigh     = "high"
	SevMedium   = "medium"
	SevInfo     = "info"
)

// Alert is one forensic record emitted by the guard or the egress proxy.
type Alert struct {
	Time     time.Time `json:"time"`
	Rule     string    `json:"rule"`
	Severity string    `json:"severity"`
	Path     string    `json:"path,omitempty"`
	Action   string    `json:"action"`
	Detail   string    `json:"detail,omitempty"`
	Payload  string    `json:"payload,omitempty"`
	Hash     string    `json:"sha256,omitempty"`
}

// AlertLog appends alerts as JSON lines to .warden/alerts.jsonl and fans them
// out to in-process subscribers (the demo and guard supervisor).
type AlertLog struct {
	mu   sync.Mutex
	f    *os.File
	subs []chan Alert
	mem  []Alert
}

// OpenAlerts opens (creating if needed) the JSONL alert log.
func OpenAlerts(path string) (*AlertLog, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	return &AlertLog{f: f}, nil
}

// NewMemoryAlerts returns a log that keeps alerts only in memory (tests).
func NewMemoryAlerts() *AlertLog { return &AlertLog{} }

// Emit records an alert. It never blocks.
func (l *AlertLog) Emit(a Alert) {
	if l == nil {
		return
	}
	if a.Time.IsZero() {
		a.Time = time.Now().UTC()
	}
	l.mu.Lock()
	l.mem = append(l.mem, a)
	if l.f != nil {
		b, _ := json.Marshal(a)
		l.f.Write(append(b, '\n'))
	}
	subs := append([]chan Alert(nil), l.subs...)
	l.mu.Unlock()
	for _, ch := range subs {
		select {
		case ch <- a:
		default:
		}
	}
}

// Alerts returns a copy of all alerts emitted through this log.
func (l *AlertLog) Alerts() []Alert {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]Alert(nil), l.mem...)
}

// Subscribe returns a buffered channel of future alerts.
func (l *AlertLog) Subscribe() <-chan Alert {
	ch := make(chan Alert, 256)
	l.mu.Lock()
	l.subs = append(l.subs, ch)
	l.mu.Unlock()
	return ch
}

// Close flushes and closes the backing file.
func (l *AlertLog) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f != nil {
		err := l.f.Sync()
		l.f.Close()
		l.f = nil
		return err
	}
	return nil
}
