package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"
)

type Classifier struct {
	apiKey string
	client *http.Client
}

func NewClassifier(apiKey string) *Classifier {
	return &Classifier{
		apiKey: apiKey,
		client: &http.Client{},
	}
}

type geminiRequest struct {
	Contents []geminiContent `json:"contents"`
}

type geminiContent struct {
	Parts []geminiPart `json:"parts"`
}

type geminiPart struct {
	Text string `json:"text"`
}

type geminiResponse struct {
	Candidates []geminiCandidate `json:"candidates"`
}

type geminiCandidate struct {
	Content geminiContent `json:"content"`
}

func (c *Classifier) Classify(ctx context.Context, event ComplianceEvent) (Classification, error) {
	baseClass := EvaluateRules(event)

	prompt := fmt.Sprintf(`You are a DPDP Act 2023 compliance classifier for Indian data fiduciaries.

Classify the following data processing event:
- Principal: %s
- Action: %s  
- Resource: %s
- Context: %s
- Consent Reference: %s (empty means no consent on record)

Respond with ONLY a JSON object, no markdown, no explanation outside the JSON:
{
  "verdict": "COMPLIANT" | "VIOLATION" | "NEEDS_REVIEW",
  "reason": "one sentence plain English explanation",
  "dpdp_section": "Section X" or "",
  "confidence": "HIGH" | "MEDIUM" | "LOW"
}`, event.Principal, event.Action, event.Resource, event.Context, event.ConsentRef)

	reqBody := geminiRequest{
		Contents: []geminiContent{
			{
				Parts: []geminiPart{
					{Text: prompt},
				},
			},
		},
	}
	bodyBytes, err := json.Marshal(reqBody)
	if err != nil {
		log.Printf("[AGENT] Gemini unavailable — using rule-based classification")
		baseClass.Reason = "Rule-based DPDP policy evaluation triggered " + strings.ToLower(baseClass.Verdict) + "."
		return baseClass, nil
	}

	url := fmt.Sprintf("https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key=%s", c.apiKey)

	llmCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(llmCtx, http.MethodPost, url, bytes.NewReader(bodyBytes))
	if err != nil {
		log.Printf("[AGENT] Gemini unavailable — using rule-based classification")
		baseClass.Reason = "Rule-based DPDP policy evaluation triggered " + strings.ToLower(baseClass.Verdict) + "."
		return baseClass, nil
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.client.Do(req)
	if err != nil {
		log.Printf("[AGENT] Gemini unavailable — using rule-based classification")
		baseClass.Reason = "Rule-based DPDP policy evaluation triggered " + strings.ToLower(baseClass.Verdict) + "."
		return baseClass, nil
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		log.Printf("[AGENT] Gemini unavailable — using rule-based classification")
		baseClass.Reason = "Rule-based DPDP policy evaluation triggered " + strings.ToLower(baseClass.Verdict) + "."
		return baseClass, nil
	}

	var gResp geminiResponse
	if err := json.NewDecoder(resp.Body).Decode(&gResp); err != nil {
		log.Printf("[AGENT] Gemini unavailable — using rule-based classification")
		baseClass.Reason = "Rule-based DPDP policy evaluation triggered " + strings.ToLower(baseClass.Verdict) + "."
		return baseClass, nil
	}

	if len(gResp.Candidates) == 0 || len(gResp.Candidates[0].Content.Parts) == 0 {
		log.Printf("[AGENT] Gemini unavailable — using rule-based classification")
		baseClass.Reason = "Rule-based DPDP policy evaluation triggered " + strings.ToLower(baseClass.Verdict) + "."
		return baseClass, nil
	}

	text := gResp.Candidates[0].Content.Parts[0].Text
	text = strings.TrimSpace(text)
	if strings.HasPrefix(text, "```json") {
		text = strings.TrimPrefix(text, "```json")
	} else if strings.HasPrefix(text, "```") {
		text = strings.TrimPrefix(text, "```")
	}
	text = strings.TrimSuffix(text, "```")
	text = strings.TrimSpace(text)

	var raw struct {
		Verdict     string `json:"verdict"`
		Reason      string `json:"reason"`
		DPDPSection string `json:"dpdp_section"`
		Confidence  string `json:"confidence"`
	}
	if err := json.Unmarshal([]byte(text), &raw); err != nil {
		log.Printf("[AGENT] Gemini unavailable — using rule-based classification")
		baseClass.Reason = "Rule-based DPDP policy evaluation triggered " + strings.ToLower(baseClass.Verdict) + "."
		return baseClass, nil
	}

	baseClass.Reason = raw.Reason
	if raw.DPDPSection != "" {
		baseClass.DPDPSection = raw.DPDPSection
	}
	if raw.Confidence != "" {
		baseClass.Confidence = raw.Confidence
	}

	return baseClass, nil
}
