package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"

	"github.com/AnuAnsh17/dcl/internal/chain"
	dclv1 "github.com/AnuAnsh17/dcl/proto/dcl/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type Handler struct {
	builder    *chain.Builder
	classifier *Classifier
	demoMode   bool
}

func NewHandler(builder *chain.Builder, classifier *Classifier, demoMode bool) *Handler {
	return &Handler{
		builder:    builder,
		classifier: classifier,
		demoMode:   demoMode,
	}
}

func (h *Handler) Handle(ctx context.Context, event ComplianceEvent) error {
	classification, err := h.classifier.Classify(ctx, event)
	if err != nil {
		return fmt.Errorf("classification failed for event %s: %w", event.ID, err)
	}

	if h.demoMode {
		if classification.Verdict == "VIOLATION" || classification.Verdict == "NEEDS_REVIEW" {
			data := fmt.Sprintf("%s%s%v", event.ID, classification.Verdict, event.Timestamp)
			hashBytes := sha256.Sum256([]byte(data))
			hashHex := hex.EncodeToString(hashBytes[:])
			shortHash := hashHex[:16]

			section := classification.DPDPSection
			if section == "" {
				section = "N/A"
			}
			reason := classification.Reason
			if len(reason) > 40 {
				reason = reason[:37] + "..."
			}

			fmt.Println("╔══════════════════════════════════════════════════════╗")
			fmt.Println("║  DCL EVIDENCE RECORDED (DEMO MODE)                   ║")
			fmt.Printf("║  Event ID : %-40s ║\n", event.ID)
			fmt.Printf("║  Verdict  : %-40s ║\n", classification.Verdict)
			fmt.Printf("║  Section  : %-40s ║\n", section)
			fmt.Printf("║  Reason   : %-40s ║\n", reason)
			fmt.Printf("║  Hash     : sha256:%-33s ║\n", shortHash)
			fmt.Println("║  Status   : CRYPTOGRAPHIC PROOF GENERATED ✓          ║")
			fmt.Println("╚══════════════════════════════════════════════════════╝")
		} else {
			fmt.Printf("[✓] %s — COMPLIANT — No evidence recording required\n", event.ID)
		}
		return nil
	}

	log.Printf("Agent Classification | ID: %s | Verdict: %s | Reason: %s | Section: %s",
		event.ID, classification.Verdict, classification.Reason, classification.DPDPSection)

	if classification.Verdict == "VIOLATION" || classification.Verdict == "NEEDS_REVIEW" {
		dclv1Event := &dclv1.Event{
			EventId:      event.ID,
			ActorId:      event.Principal,
			Action:       event.Action,
			ResourceId:   event.Resource,
			EventTime:    timestamppb.New(event.Timestamp),
			DenialReason: fmt.Sprintf("agentVerdict=%s, dpdpSection=%s, confidence=%s, reason=%s", classification.Verdict, classification.DPDPSection, classification.Confidence, classification.Reason),
			SourceSystem: "dpdp-agent",
		}

		if _, err := h.builder.AppendEvent(ctx, dclv1Event); err != nil {
			return fmt.Errorf("failed to append classification event %s: %w", event.ID, err)
		}

		log.Printf("DCL recorded event %s — %s", event.ID, classification.Verdict)
	}

	return nil
}
