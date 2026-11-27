package observability

import (
	"fmt"
	"net/http"
	"sync/atomic"
)

// Metrics tracks real-time Prometheus counters without external dependency bloat.
type Metrics struct {
	CollectTotal   atomic.Int64
	AllowTotal     atomic.Int64
	ChallengeTotal atomic.Int64
	DenyTrialTotal atomic.Int64
	BlockTotal     atomic.Int64
}

func (m *Metrics) RecordVerdict(verdict string) {
	switch verdict {
	case "allow":
		m.AllowTotal.Add(1)
	case "challenge":
		m.ChallengeTotal.Add(1)
	case "deny_trial":
		m.DenyTrialTotal.Add(1)
	case "block":
		m.BlockTotal.Add(1)
	}
}

func (m *Metrics) Handler(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	fmt.Fprintf(w, "# TYPE verdict_collect_total counter\nverdict_collect_total %d\n", m.CollectTotal.Load())
	fmt.Fprintf(w, "# TYPE verdict_decisions_total counter\n")
	fmt.Fprintf(w, "verdict_decisions_total{verdict=\"allow\"} %d\n", m.AllowTotal.Load())
	fmt.Fprintf(w, "verdict_decisions_total{verdict=\"challenge\"} %d\n", m.ChallengeTotal.Load())
	fmt.Fprintf(w, "verdict_decisions_total{verdict=\"deny_trial\"} %d\n", m.DenyTrialTotal.Load())
	fmt.Fprintf(w, "verdict_decisions_total{verdict=\"block\"} %d\n", m.BlockTotal.Load())
}
