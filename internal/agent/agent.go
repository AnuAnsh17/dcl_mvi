package agent

import (
	"context"
	"log"

	"github.com/AnuAnsh17/dcl/internal/chain"
)

type Agent struct {
	Watcher    *Watcher
	classifier *Classifier
	handler    *Handler
}

type Config struct {
	GeminiAPIKey string
	BufSize      int
	DemoMode     bool
}

func New(builder *chain.Builder, cfg Config) *Agent {
	classifier := NewClassifier(cfg.GeminiAPIKey)
	handler := NewHandler(builder, classifier, cfg.DemoMode)
	watcher := NewWatcher(handler, cfg.BufSize)

	return &Agent{
		Watcher:    watcher,
		classifier: classifier,
		handler:    handler,
	}
}

func (a *Agent) Start(ctx context.Context) {
	a.Watcher.Start(ctx)
}

func (a *Agent) Emit(event ComplianceEvent) {
	if err := ValidateEvent(event); err != nil {
		log.Printf("[AGENT] Validation failed, gracefully rejecting event %s: %v", event.ID, err)
		return
	}
	a.Watcher.Emit(event)
}

func (a *Agent) Stop() {
	a.Watcher.Stop()
}
