# DCL — Deep Compliance Layer

Cryptographic compliance evidence infrastructure for India's DPDP Act 2023

![Go Version](https://img.shields.io/badge/Go-1.24+-00ADD8?logo=go)
![Build Status](https://img.shields.io/badge/build-passing-success)
![License](https://img.shields.io/badge/License-MIT-blue.svg)
![Release](https://img.shields.io/badge/tag-v0.6.1--hardened-blue)

## What is DCL

DCL is cryptographic compliance evidence infrastructure that provides organizations with a tamper-proof, court-admissible audit trail of every user consent and data processing decision. It solves the critical challenge of proving historical compliance under India's DPDP Act 2023 by cryptographically ensuring that past digital interactions cannot be stealthily altered or backdated. By strictly chaining events and binding them to verifiable timestamps, DCL produces forensic evidence bundles ready for independent legal or regulatory review. 

## The Five Invariants

1. **IMMUTABILITY** — Every event is SHA-256 hashed and chained. Tampering with any record breaks every subsequent hash in the chain.
2. **TEMPORAL INTEGRITY** — Every event is notarized with a Roughtime temporal proof binding it to a verifiable point in time. Cannot be backdated.
3. **DETERMINISTIC REPLAYABILITY** — Any event can be replayed against the exact policy version that was active at ingestion time (pinned). The verdict must be identical every time.
4. **MERKLE ANCHORING** — Events are batch-finalized into a Merkle tree. Each record gets an inclusion proof. Bundles without Merkle anchoring are rejected by the verifier.
5. **LEGAL EVIDENCE READINESS** — Every event can be exported as a portable forensic EvidenceBundle (protojson) that can be independently verified with `dcl verify`.

**Core Hash Formula:**
`H(eᵢ) = SHA256(canonical_event_bytes ∥ canonical_temporal_proof_bytes ∥ chain_position_bytes ∥ H(eᵢ₋₁))`

## Architecture Overview

The system operates across three core layers:
1. **Layer 1 — Cryptographic Core (DCL):** SHA-256 hash chaining, Merkle anchoring, Roughtime temporal notarization, deterministic replay, and evidence bundle export.
2. **Layer 2 — Deterministic Rule Engine:** Policy enforcement, chain validation, and verification operations.
3. **Layer 3 — Agentic Monitoring Interface:** A continuous watcher and LLM classifier (Gemini API) that perceives incoming events, reasons against DPDP Act 2023, and acts by triggering Layer 1 cryptographic recording exclusively upon detecting violations or review states.

Event ingestion triggers hash chaining to the preceding event, securing sequential integrity and building an append-only chronological record. These sequenced events undergo Merkle batch finalization, generating independent inclusion proofs and secure root anchoring. Simultaneously, temporal proof notarization binds each record to a verifiable time threshold. During disputes, the deterministic policy verdict system validates decisions, leading to a secure forensic export that enables completely independent verification. See `ARCHITECTURE.md` for the complete technical specification.

## Quick Start

### Prerequisites
- Go 1.21+
- PostgreSQL
- MinIO (for WORM object storage)
- Redpanda (Kafka-compatible event streaming)

### Installation
```bash
git clone https://github.com/AnuAnsh17/dcl.git
cd dcl
go build ./...
```

### Run migrations
```bash
make migrate-up
```

### Run tests
```bash
go test ./internal/... -count=1
go test -race ./internal/... -count=1
go test ./internal/verifier/... -count=1000  # determinism suite
```

## CLI Usage

### Run the Agentic Compliance Monitor
Run the DPDP live classification agent using the pre-built `FastLoan India` payload simulation. The `--demo` flag safely bypasses any PostgreSQL requirements, functioning purely in memory:
```bash
go run ./cmd/dcl agent --sandbox --demo --gemini-key=YOUR_API_KEY
```

### Replay an event
```bash
dcl replay <event_id>
dcl replay <event_id> --time 2026-01-15T10:00:00Z
```

### Export a forensic bundle
```bash
dcl export <event_id> > bundle.json
```

### Verify a forensic bundle
```bash
dcl verify bundle.json
```

### Export a chain segment
```bash
dcl export-chain --chain <chain_id> --from 1 --to 100
```

## Forensic Evidence Bundle

The Forensic Evidence Bundle is a cryptographically complete, standalone JSON export providing undeniable proof of a data processing event. It encapsulates the raw event data, the exact policy active at the time, the subject's active consent record, the system verdict, and validated anchoring material. Note that bundles exported with `dcl export` are directly verifiable with `dcl verify` without any database access.

```json
{
  "event": { ... },
  "consentRecord": { ... },
  "evidenceRecord": { ... },
  "policySnapshot": { ... },
  "replayVerdict": { ... }
}
```

## Test Results (from v0.6.1-hardened)

- 119 tests across 7 packages
- Race detector clean
- 10,000-iteration determinism suite: PASS
- Three independent model validation runs (Opus, GPT-5.4, Codex): PASS

## Validation

The codebase was independently reviewed by three AI models in adversarial mode — each tasked with finding bugs, logical gaps, and security vulnerabilities. 12 issues were identified and surgically fixed before the v0.6.1-hardened tag.

## DPDP Act 2023 Relevance

India's Digital Personal Data Protection (DPDP) Act 2023 mandates strict accountability regarding the processing of personal data, demanding that organizations prove they obtained and maintained valid consent. DCL secures this requirement by providing an immutable, cryptographically verifiable audit trail of all data decisions and consent states. Organizations unable to produce verifiable consent records face substantial regulatory penalties and legal liabilities under the Act's enforcement framework.

## Roadmap

- [ ] Real Roughtime authority integration (currently using deterministic stub for MVI; real Roughtime authority integration is on the roadmap)
- [ ] Retention window enforcement
- [ ] Merkle tree with SHA256 chaining (RFC 6962 domain separation is a post-MVI item)
- [ ] gRPC server for production ingestion
- [ ] Multi-chain support

## Contact

Built by Anurag Yadav — anurag@alyuca.in  
ALYUCA — [alyuca.in](https://alyuca.in)
