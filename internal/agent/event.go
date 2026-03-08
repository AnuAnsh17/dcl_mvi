package agent

import "time"

type ComplianceEvent struct {
	ID         string
	Timestamp  time.Time
	Principal  string // who triggered the event e.g. "user_1234"
	Action     string // what they did e.g. "DATA_ACCESS", "CONSENT_GRANT", "THIRD_PARTY_SHARE"
	Resource   string // what data/resource was accessed e.g. "loan_application_data"
	Context    string // free text context e.g. "FastLoan India — credit scoring pipeline"
	ConsentRef string // consent ID if applicable, empty string if none
}

type Classification struct {
	Verdict     string // "COMPLIANT", "VIOLATION", "NEEDS_REVIEW"
	Reason      string // plain English explanation from LLM
	DPDPSection string // e.g. "Section 6", "Section 8(5)", empty if COMPLIANT
	Confidence  string // "HIGH", "MEDIUM", "LOW"
}
