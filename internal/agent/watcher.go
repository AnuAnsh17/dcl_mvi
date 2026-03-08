package agent

import (
	"context"
	"log"
	"time"
)

type Watcher struct {
	events  chan ComplianceEvent
	handler *Handler
	done    chan struct{}
}

func NewWatcher(handler *Handler, bufSize int) *Watcher {
	if bufSize <= 0 {
		bufSize = 100
	}
	return &Watcher{
		events:  make(chan ComplianceEvent, bufSize),
		handler: handler,
		done:    make(chan struct{}),
	}
}

func (w *Watcher) Start(ctx context.Context) {
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-w.done:
				return
			case ev := <-w.events:
				if err := w.handler.Handle(ctx, ev); err != nil {
					log.Printf("Watcher handler failed for event %s: %v", ev.ID, err)
				}
			}
		}
	}()
}

func (w *Watcher) Emit(event ComplianceEvent) {
	start := time.Now()

	w.events <- event // blocking send

	delay := time.Since(start)
	if delay > 5*time.Second {
		log.Printf("[WATCHER_BACKPRESSURE] delay=%s event=%s", delay, event.ID)
	}
}

func (w *Watcher) Stop() {
	close(w.done)
}
