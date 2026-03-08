package agent

import (
	"errors"
	"fmt"
)

// ValidateEvent performs strict sanity checks on incoming events.
// It guards against missing IDs, empty timestamps, empty principals,
// and protects the pipeline from gigabyte-scale memory exhaustion attacks
// by enforcing a 4096 byte limit on Context strings.
func ValidateEvent(e ComplianceEvent) error {
	if e.ID == "" {
		return errors.New("event ID must not be empty")
	}
	if e.Timestamp.IsZero() {
		return errors.New("event Timestamp must not be zero")
	}
	if e.Action == "" {
		return errors.New("event Action must not be empty")
	}

	allowedActions := map[string]bool{
		"CONSENT_GRANT":        true,
		"DATA_ACCESS":          true,
		"DATA_PROCESSING":      true,
		"THIRD_PARTY_SHARE":    true,
		"DATA_ERASURE_REQUEST": true,
		"CONSENT_WITHDRAWAL":   true,
		"COMPLIANCE_CHECK":     true,
	}

	if !allowedActions[e.Action] {
		return fmt.Errorf("event Action invalid: %s", e.Action)
	}

	if e.Principal == "" {
		return errors.New("event Principal must not be empty")
	}

	// 4096 bytes mitigates malicious payload blooming, memory exhaustion,
	// and LLM token overrun attacks.
	if len(e.Context) > 4096 {
		return fmt.Errorf("event Context exceeds 4096 byte maximum (size: %d)", len(e.Context))
	}

	return nil
}
