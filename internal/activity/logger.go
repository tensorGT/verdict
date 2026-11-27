package activity

import (
	"bufio"
	"encoding/json"
	"os"
	"sync"
	"time"
)

// Entry represents one logged user/admin action for live debugging and verification.
type Entry struct {
	Timestamp  string `json:"timestamp"`
	Event      string `json:"event"`
	Email      string `json:"email,omitempty"`
	UserID     string `json:"user_id,omitempty"`
	VisitorID  string `json:"visitor_id,omitempty"`
	RequestID  string `json:"request_id,omitempty"`
	RiskScore  int    `json:"risk_score"`
	Verdict    string `json:"verdict,omitempty"`
	Allowed    bool   `json:"allowed"`
	TrialGrant bool   `json:"trial_granted"`
	Detail     string `json:"detail,omitempty"`
}

// Logger appends JSONL activity records to a temporary local file and notifies SSE listeners.
type Logger struct {
	mu      sync.Mutex
	path    string
	subs    map[chan Entry]struct{}
}

func NewLogger(path string) *Logger {
	if path == "" {
		path = "./tmp-activity.jsonl"
	}
	return &Logger{
		path: path,
		subs: make(map[chan Entry]struct{}),
	}
}

func (l *Logger) Log(e Entry) {
	if e.Timestamp == "" {
		e.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}
	b, err := json.Marshal(e)
	if err != nil {
		return
	}

	l.mu.Lock()
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err == nil {
		_, _ = f.Write(append(b, '\n'))
		_ = f.Close()
	}
	for ch := range l.subs {
		select {
		case ch <- e:
		default:
		}
	}
	l.mu.Unlock()
}

func (l *Logger) ReadRecent(limit int) []Entry {
	l.mu.Lock()
	defer l.mu.Unlock()
	f, err := os.Open(l.path)
	if err != nil {
		return []Entry{}
	}
	defer f.Close()

	var all []Entry
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var e Entry
		if json.Unmarshal(sc.Bytes(), &e) == nil {
			all = append(all, e)
		}
	}
	if limit > 0 && len(all) > limit {
		all = all[len(all)-limit:]
	}
	// Reverse so newest is first.
	for i, j := 0, len(all)-1; i < j; i, j = i+1, j-1 {
		all[i], all[j] = all[j], all[i]
	}
	return all
}

func (l *Logger) Subscribe() chan Entry {
	ch := make(chan Entry, 32)
	l.mu.Lock()
	l.subs[ch] = struct{}{}
	l.mu.Unlock()
	return ch
}

func (l *Logger) Unsubscribe(ch chan Entry) {
	l.mu.Lock()
	delete(l.subs, ch)
	close(ch)
	l.mu.Unlock()
}
