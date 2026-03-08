package agent

import (
	"context"
	"log"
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
	select {
	case w.events <- event:
	default:
		log.Printf("Watcher events channel full, dropping event %s", event.ID)
	}
}

func (w *Watcher) Stop() {
	close(w.done)
}
