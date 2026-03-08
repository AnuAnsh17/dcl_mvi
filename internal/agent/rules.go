package agent

import "strings"

// EvaluateRules deterministically evaluates an event against hardcoded DPDP policies
// producing a robust local base classification regardless of external APIs.
func EvaluateRules(e ComplianceEvent) Classification {
	action := strings.ToUpper(e.Action)

	if action == "DATA_ACCESS" && e.ConsentRef == "" {
		return Classification{Verdict: "VIOLATION", DPDPSection: "Section 7", Confidence: "HIGH"}
	}
	if action == "THIRD_PARTY_SHARE" && e.ConsentRef == "" {
		return Classification{Verdict: "VIOLATION", DPDPSection: "Section 7", Confidence: "HIGH"}
	}
	if action == "DATA_PROCESSING" && e.ConsentRef == "" {
		return Classification{Verdict: "VIOLATION", DPDPSection: "Section 7", Confidence: "HIGH"}
	}
	if action == "CONSENT_WITHDRAWAL" && strings.Contains(strings.ToLower(e.Context), "process") {
		return Classification{Verdict: "VIOLATION", DPDPSection: "Section 6", Confidence: "HIGH"}
	}
	if action == "DATA_ERASURE_REQUEST" {
		return Classification{Verdict: "NEEDS_REVIEW", DPDPSection: "Section 12", Confidence: "MEDIUM"}
	}

	return Classification{Verdict: "COMPLIANT", DPDPSection: "", Confidence: "HIGH"}
}
