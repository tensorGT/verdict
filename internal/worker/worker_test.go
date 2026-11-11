package worker_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/tensorGT/verdict/internal/worker"
)

type captureBus struct {
	mu     sync.Mutex
	topics []string
}

func (b *captureBus) Publish(_ context.Context, topic, _ string, _ []byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.topics = append(b.topics, topic)
	return nil
}

func (b *captureBus) Close() error { return nil }

func TestHashRingDeterministic(t *testing.T) {
	ring := worker.NewHashRing([]string{"worker-1", "worker-2"}, 150)
	o1 := ring.GetOwner("vis_abc123")
	o2 := ring.GetOwner("vis_abc123")
	if o1 == "" || o1 != o2 {
		t.Fatalf("expected deterministic owner, got %q and %q", o1, o2)
	}
}

func TestWebhookDispatchAndDLQ(t *testing.T) {
	var gotSig string
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSig = r.Header.Get("X-Verdict-Signature")
		w.WriteHeader(http.StatusOK)
	}))
	defer okSrv.Close()

	bus := &captureBus{}
	disp := worker.NewWebhookDispatcher(bus, "wh_secret")
	if err := disp.Dispatch(context.Background(), okSrv.URL, map[string]string{"event": "test"}); err != nil {
		t.Fatalf("expected webhook success, got %v", err)
	}
	if len(gotSig) < 10 {
		t.Fatalf("expected X-Verdict-Signature header, got %q", gotSig)
	}

	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer failSrv.Close()

	if err := disp.Dispatch(context.Background(), failSrv.URL, map[string]string{"event": "fail"}); err == nil {
		t.Fatalf("expected error on 500 webhook")
	}
	if len(bus.topics) != 1 || bus.topics[0] != "webhooks.dlq" {
		t.Fatalf("expected webhooks.dlq publish, got %v", bus.topics)
	}
}
