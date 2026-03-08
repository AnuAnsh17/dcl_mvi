package agent

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AnuAnsh17/dcl/internal/chain"
	"github.com/AnuAnsh17/dcl/internal/hasher"
	dclv1 "github.com/AnuAnsh17/dcl/proto/dcl/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// mockEvidenceStore tracks AppendEvent routing
type mockEvidenceStore struct {
	inserted int
	mu       sync.Mutex
}

func newMockEvidenceStore() *mockEvidenceStore {
	return &mockEvidenceStore{}
}
func (m *mockEvidenceStore) InsertEvidence(ctx context.Context, evidence *dclv1.EvidenceRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.inserted++
	return nil
}
func (m *mockEvidenceStore) GetEvidence(ctx context.Context, id string) (*dclv1.EvidenceRecord, error) {
	return nil, nil
}
func (m *mockEvidenceStore) GetChainTip(ctx context.Context, id string) (*dclv1.EvidenceRecord, int64, error) {
	return nil, -1, nil
}
func (m *mockEvidenceStore) GetChainSegment(ctx context.Context, id string, f, to int64) ([]*dclv1.EvidenceRecord, error) {
	return nil, nil
}
func (m *mockEvidenceStore) UpdateEvidenceFinalization(ctx context.Context, id string, r []byte, p [][]byte) error {
	return nil
}
func (m *mockEvidenceStore) GetLatestPolicy(ctx context.Context) (*dclv1.PolicySnapshot, error) {
	return &dclv1.PolicySnapshot{PolicyVersion: 1}, nil
}
func (m *mockEvidenceStore) GetPolicy(ctx context.Context, version uint64) (*dclv1.PolicySnapshot, error) {
	return &dclv1.PolicySnapshot{PolicyVersion: 1}, nil
}
func (m *mockEvidenceStore) GetPolicyByVersion(ctx context.Context, version uint64) (*dclv1.PolicySnapshot, error) {
	return &dclv1.PolicySnapshot{PolicyVersion: 1}, nil
}
func (m *mockEvidenceStore) InsertPolicy(ctx context.Context, policy *dclv1.PolicySnapshot) error {
	return nil
}

// mockTransport lets us simulate HTTP failure modes
type mockTransport struct {
	roundTripFunc func(req *http.Request) (*http.Response, error)
}

func (m *mockTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return m.roundTripFunc(req)
}

type mockTemporalClient struct{}

func (m *mockTemporalClient) FetchProof(eventBytes []byte) (*dclv1.TemporalProof, error) {
	return &dclv1.TemporalProof{
		NotarizationTime: timestamppb.New(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)),
	}, nil
}

type mockProofVerifier struct{}

func (m *mockProofVerifier) VerifyProof(_ *dclv1.TemporalProof, _ []byte) error { return nil }

// TestWatcherNoEventDrop simulates high concurrency to verify backpressure actively prevents events from being silently dropped.
func TestWatcherNoEventDrop(t *testing.T) {
	w := NewWatcher(NewHandler(nil, NewClassifier("dummy"), true), 0)

	var processedCount int
	var mu sync.Mutex

	go func() {
		for range w.events {
			mu.Lock()
			processedCount++
			mu.Unlock()
		}
	}()

	var wg sync.WaitGroup
	totalEvents := 1000

	for i := 0; i < totalEvents; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			w.Emit(ComplianceEvent{ID: "EVT"})
		}(i)
	}

	wg.Wait()
	time.Sleep(100 * time.Millisecond)

	mu.Lock()
	count := processedCount
	mu.Unlock()

	if count != totalEvents {
		t.Fatalf("Expected %d events processed, got %d. Silent drops occurred.", totalEvents, count)
	}
}

// TestWatcherBackpressure ensures Emit() blocks when consumers are slow.
func TestWatcherBackpressure(t *testing.T) {
	w := NewWatcher(NewHandler(nil, NewClassifier("dummy"), true), 10)

	for i := 0; i < 10; i++ {
		w.Emit(ComplianceEvent{ID: "EVT"})
	}

	emitted := make(chan struct{})
	go func() {
		w.Emit(ComplianceEvent{ID: "EVT-BLOCKED"})
		close(emitted)
	}()

	select {
	case <-emitted:
		t.Fatal("Emit returned instantly despite full buffer! Backpressure is broken.")
	case <-time.After(50 * time.Millisecond):
	}

	<-w.events
	<-emitted
}

// TestEventValidation validates structural requirements preventing nil/empty exploits.
func TestEventValidation(t *testing.T) {
	tests := []struct {
		name      string
		event     ComplianceEvent
		mustError bool
	}{
		{
			name:      "Valid event",
			event:     ComplianceEvent{ID: "123", Timestamp: time.Now(), Action: "DATA_ACCESS", Principal: "user"},
			mustError: false,
		},
		{
			name:      "Invalid Action Whitelist",
			event:     ComplianceEvent{ID: "123", Timestamp: time.Now(), Action: "HACK_DATABASE", Principal: "user"},
			mustError: true,
		},
		{
			name:      "Missing ID",
			event:     ComplianceEvent{Timestamp: time.Now(), Action: "DATA_ACCESS", Principal: "user"},
			mustError: true,
		},
		{
			name:      "Zero Timestamp",
			event:     ComplianceEvent{ID: "123", Action: "DATA_ACCESS", Principal: "user"},
			mustError: true,
		},
		{
			name:      "Missing Action",
			event:     ComplianceEvent{ID: "123", Timestamp: time.Now(), Principal: "user"},
			mustError: true,
		},
		{
			name:      "Missing Principal",
			event:     ComplianceEvent{ID: "123", Timestamp: time.Now(), Action: "DATA_ACCESS"},
			mustError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateEvent(tt.event)
			if (err != nil) != tt.mustError {
				t.Fatalf("expected error: %v, got: %v", tt.mustError, err)
			}
		})
	}
}

// TestOversizedContext proves bloated descriptions are caught deterministically.
func TestOversizedContext(t *testing.T) {
	ev := ComplianceEvent{
		ID:        "EVT-LARGE",
		Timestamp: time.Now(),
		Action:    "DATA_ACCESS",
		Principal: "user",
		Context:   strings.Repeat("A", 5000),
	}

	err := ValidateEvent(ev)
	if err == nil {
		t.Fatal("Expected validation error for context > 4096 bytes, got nil")
	}
}

// TestEventFlood validates stability under massive load.
func TestEventFlood(t *testing.T) {
	w := NewWatcher(NewHandler(nil, NewClassifier("dummy"), true), 100)
	go func() {
		for range w.events {
		}
	}()

	var wg sync.WaitGroup
	totalEvents := 10000

	for i := 0; i < totalEvents; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			w.Emit(ComplianceEvent{ID: "EVT"})
		}(i)
	}
	wg.Wait()
}

// TestLongRun verifies steady-state over a 30 second emission window.
func TestLongRun(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping LongRunTest in short mode")
	}
	w := NewWatcher(NewHandler(nil, NewClassifier("dummy"), true), 100)
	go func() {
		for range w.events {
		}
	}()

	timeout := time.After(30 * time.Second)
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-timeout:
			return // graceful healthy exit after 30 seconds
		case <-ticker.C:
			w.Emit(ComplianceEvent{ID: "EVT-STABLE"})
		}
	}
}

// TestGeminiFailures asserts LLM faults route deterministically through rules engine.
func TestGeminiFailures(t *testing.T) {
	tests := []struct {
		name string
		f    func(req *http.Request) (*http.Response, error)
	}{
		{
			name: "HTTP Timeout",
			f: func(req *http.Request) (*http.Response, error) {
				return nil, context.DeadlineExceeded
			},
		},
		{
			name: "HTTP 429 Rate Limit",
			f: func(req *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusTooManyRequests,
					Body:       io.NopCloser(strings.NewReader(`{"error": "rate limited"}`)),
				}, nil
			},
		},
		{
			name: "Malformed JSON Response",
			f: func(req *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(`{invalid_json}`)),
				}, nil
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := NewClassifier("dummy")
			c.client.Transport = &mockTransport{roundTripFunc: tt.f}

			class, err := c.Classify(context.Background(), ComplianceEvent{
				Action:     "DATA_ACCESS", // rule mapping: VIOLATION
				ConsentRef: "",
			})

			if err != nil {
				t.Fatalf("expected robust fallback without error, got %v", err)
			}
			if class.Verdict != "VIOLATION" {
				t.Fatalf("expected rule engine to map VIOLATION, got %s", class.Verdict)
			}
			if !strings.Contains(class.Reason, "Rule-based") {
				t.Fatalf("expected fallback reason, got: %s", class.Reason)
			}
		})
	}
}

// TestAgentPipelineStillWorks asserts the Agent configuration maps rules flawlessly out to AppendEvent via mock paths.
func TestAgentPipelineStillWorks(t *testing.T) {
	mockStore := newMockEvidenceStore()
	builder := chain.NewBuilder(hasher.NewHasher(), mockStore, mockStore, &mockTemporalClient{}, &mockProofVerifier{}, "test-agent")

	ag := New(builder, Config{
		GeminiAPIKey: "dummy",
		BufSize:      100,
		DemoMode:     false, // explicitly false to trigger AppendEvent
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ag.Start(ctx)

	// Will classify as COMPLIANT - avoids AppendEvent
	ag.Emit(ComplianceEvent{
		ID:        "EVT-COMPLIANT",
		Timestamp: time.Now(),
		Action:    "COMPLIANCE_CHECK",
		Principal: "user",
	})

	// Will classify as VIOLATION - triggers AppendEvent
	ag.Emit(ComplianceEvent{
		ID:         "EVT-VIOLATION",
		Timestamp:  time.Now(),
		Action:     "DATA_ACCESS",
		Principal:  "user",
		ConsentRef: "",
	})

	// Will classify as NEEDS_REVIEW - triggers AppendEvent
	ag.Emit(ComplianceEvent{
		ID:        "EVT-NEEDS-REVIEW",
		Timestamp: time.Now(),
		Action:    "DATA_ERASURE_REQUEST",
		Principal: "user",
	})

	time.Sleep(3 * time.Second) // await goroutine routing and Gemini timeout fallbacks
	ag.Stop()

	mockStore.mu.Lock()
	count := mockStore.inserted
	mockStore.mu.Unlock()

	// Violation + NeedsReview -> 2 database hits. Compliant -> 0 database hits.
	if count != 2 {
		t.Fatalf("expected 2 AppendEvent resolutions, got %d", count)
	}
}
