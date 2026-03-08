# DCL Architecture

The Deep Compliance Layer (DCL) is a cryptographic compliance evidence infrastructure built to satisfy the strict accountability requirements of India's DPDP Act 2023. It solves the problem of proving historical data processing compliance by generating a tamper-proof, court-admissible audit trail for every consent and data decision. The ultimate output of DCL is a portable, fully self-contained forensic `EvidenceBundle` that any external auditor, regulator, or legal counsel can independently verify. This document serves as the technical source of truth for senior engineers exploring the cryptographic guarantees and system architecture of the DCL implementation.

## 2. The Five Invariants

### Overview table

| # | Invariant | Guarantee |
|---|---|---|
| 1 | Immutability | Events are SHA-256 hashed and chained; altering one breaks the entire chain. |
| 2 | Temporal Integrity | Events are bound to a verifiable external timestamp via Roughtime notarization before hashing. |
| 3 | Deterministic Replayability | Past policy decisions are 100% reproducible by replaying identical inputs against pinned policy versions. |
| 4 | Merkle Anchoring | Events are batch-anchored into a Merkle tree allowing independent cryptographic inclusion verification. |
| 5 | Legal Evidence Readiness | Events export into self-contained protojson bundles that can be verified with absolutely no database access. |

### Invariant 1: Immutability
- **Mechanics:** Every ingested event is hashed using SHA-256 and chronologically chained to the previously ingested event hash. This creates an append-only verifiable log.
- **Violation consequence:** Modifying a single bit of a stored event breaks its hash, which recursively invalidates the hashes of all subsequent chained records. 
- **Enforcement:** Enforced at append-time by `internal/chain/builder.go` (`AppendEvent`) and `internal/hasher/hasher.go` (`HashEvent`).

### Invariant 2: Temporal Integrity
- **Mechanics:** Before hashing, the event is cryptographically notarized by a temporal authority to produce a `TemporalProof` containing a signed timestamp and nonce.
- **Binding:** The proof specifically binds the canonical event bytes (via nonce) to a verifiable point in time. This prevents retroactive backdating of consent records.
- **Limitation:** In the current MVI, DCL uses a deterministic stub (`internal/temporal/roughtime.go`) operating on a hardcoded seed rather than a real network Roughtime authority. 
- **Enforcement:** Enforced at verification by `internal/verifier/temporal.go` (`VerifyTemporalProof`).

### Invariant 3: Deterministic Replayability
- **Mechanics:** The system relies on pure stateless functions for policy evaluation. When an event is ingested, the specific version of the policy active at that moment is tracked.
- **Pinned versions:** The `pinned_policy_version` acts as a historical snapshot locator. During playback via `internal/replay/replayer.go` (`ReplayEvent`), this exact pinned policy forces the engine to behave identically to the historic evaluation despite any current policy changes.
- **Legacy Fallback:** If `pinned_policy_version` is missing, legacy records fall back to finding the active policy from the event timestamp. Missing pinned policies during bundle building returns explicit integrity panics.
- **Enforcement:** Enforced intrinsically by `internal/policy/engine.go` (`Evaluate`) and the strict isolation of the `Replayer`.

### Invariant 4: Merkle Anchoring
- **Mechanics:** Accumulated events are batch-processed via `FinalizeBatch`. A binary hash tree is constructed over the chain hashes resulting in a `MerkleRoot`. Corresponding sibling hashes form the `MerkleInclusionProof`.
- **Contents:** The proof and root are directly attached to the `EvidenceRecord`. Without them, the evidence bundle is considered unanchored and invalid.
- **Verification:** Verified by checking if hashing up from the leaf using the inclusion nodes matches the root.
- **IMPORTANT LIMITATION:** The implementation in `internal/merkle/merkle.go` uses standard `SHA256(left ∥ right)` chaining. It is **NOT RFC 6962 compliant** because it lacks the `0x00`/`0x01` leaf and internal node domain separation prefixes. Upgrading to full RFC 6962 compliance is a designated post-MVI hardening item.
- **Enforcement:** Enforced by `internal/verifier/verifier.go` (`VerifyBundle`), which explicitly rejects bundles without roots.

### Invariant 5: Legal Evidence Readiness
- **Contents:** The `EvidenceBundle` contains five comprehensive components: `Event`, `ConsentRecord`, `EvidenceRecord`, `PolicySnapshot`, and `ReplayVerdict`.
- **Export:** The `dcl export` command invokes `internal/replay/bundle.go` to construct this package and serialize it using deterministic `protojson`.
- **Verification:** Using `dcl verify`, the package is run entirely in memory against `internal/verifier/verifier.go` to autonomously validate every cryptographic aspect.
- **Roundtrip Guarantee:** An exported forensic bundle is verifiably identical to the ingested state without needing credentials, network access, or the source database.

## 3. The Hash Formula

The cryptographic core of the system is the formula binding events into the sequence.

### Event Hash

```
H(eᵢ) = SHA256(
    canonical_event_bytes        ∥
    canonical_temporal_proof_bytes ∥
    chain_position_bytes         ∥
    H(eᵢ₋₁)
)
```

- `canonical_event_bytes`: The protobuf serialization of the `Event` message achieved with `proto.MarshalOptions{Deterministic: true}`.
- `canonical_temporal_proof_bytes`: The deterministic protobuf serialization of the `TemporalProof` containing the authority signature and timestamp.
- `chain_position_bytes`: The 8-byte big-endian `uint64` numerical position of the event in its respective chain (index).
- `H(eᵢ₋₁)`: The 32-byte representation of the previous event hash. At genesis, this resolves to thirty-two zero bytes.

Deterministic serialization is crucial because JSON attributes or generic map serializations can sort fields differently. By forcing `Deterministic: true`, identical semantic payloads translate to identical byte arrays, securing a reproducible hash chain.

### VerdictHash

The `VerdictHash` ensures that the justification rules mapping to an access outcome are securely locked. Computed in `internal/policy/engine.go`, the hash follows a strict string pattern:
`verdict|rule0_name:rule0_passed:rule0_reason|rule1_name:...`

During forensic verification, `VerifyReplayVerdict` executes the deterministic logic again across the identical inputs to reproduce the string. It hashes this fresh string and checks it against the stored `VerdictHash`. This specifically guards against attack vectors where a malicious actor alters the `rule_results` (e.g., flipping a rule to "passed") while retaining the original hash.

## 4. System Components

### Event Ingestion (internal/chain)
`Builder.AppendEvent` handles the primary entry threshold for DCL events. It coordinates fetching the latest chain tip from storage, interacting with the temporal client for notarization, feeding the resulting components to the deterministic `Hasher`, and writing the final `EvidenceRecord` back into PostgreSQL.

### Storage Layer (internal/storage)
The PostgreSQL schema houses five vital data sets cleanly separated: `events`, `consent_records`, `policy_snapshots`, `evidence_records`, and `replay_verdicts`. Crucially, because Merkle hashes require batching, `UpdateEvidenceFinalization` exists to execute out-of-band updates, appending the `merkle_root` and `merkle_inclusion_proof` to an `evidence_record` seamlessly post-insertion.

### Temporal Notarization (internal/temporal)
The temporal components provide notarized boundaries declaring when events occurred cryptographically. The MVI utilizes a strictly deterministic local stub authority running off constant seeds to mimic external signing behaviors without unpredictable network or time elements. In production, this layer will be replaced with asynchronous network queries to Cloudflare or Google Roughtime protocols offering genuine external timestamps.

### Policy Engine (internal/policy)
The stateless policy engine evaluates 5 discrete DPDP rules against the provided `Event`, `ConsentRecord`, and injected logical time parameters. It cross-examines constraints like duration, category scope, and purpose limitations, packaging its logic trace alongside a holistic conclusion ("ACCESS_LAWFUL" / "ACCESS_UNLAWFUL" / "INSUFFICIENT_EVIDENCE") into the `ReplayVerdict`.

### Replay Engine (internal/replay)
Responsible for safely re-evaluating historic conclusions, the inner Replay Event orchestrates routing historic data. Determinism relies critically on pinning the correct policy version via `pinned_policy_version` attached to the `EvidenceRecord`. If a pinned policy suddenly vanishes, the replayer triggers a hard explicit integrity error to prevent producing degraded or falsified verdicts under modern, but fundamentally different, policy snapshots.

### Verifier (internal/verifier)
Operates the paramount independent defense evaluation sequence on forensic output arrays.
The verification executes exactly six strict serialized steps unconditionally:
1. `validateBundle`: Asserts the package isn't structurally malformed or lacking required sections.
2. `VerifyTemporalProof`: Validates signature authenticity on the temporal timestamp. Prevents forged occurrence origins.
3. `VerifyEventHash`: Reconfigures and compares the chain parameters against the event hash. Prevents modified event payloads.
4. `VerifyChainPosition`: Checks topological increment matching. Prevents sequence spoofing.
5. `VerifyMerkleInclusion`: Recursively traverses sibling hashes upward to validate the root. Validates batch stability.
6. `VerifyReplayVerdict`: Simulates policy calculation exactly via the stateless engine to ensure output strings haven't been decoupled from real constraints. Prevents verdict outcome manipulation.

### Merkle Tree (internal/merkle)
Organizes event hashes into binary derivation patterns. Generating an inclusion proof issues the localized arrays establishing the exact path elements required to climb directly from leaf entry to the centralized, generalized batch root. While effective for proof, `internal/merkle/merkle.go` deliberately avoids using RFC 6962 tree requirements, stripping internal node byte prefixes.

## 5. Data Flow Diagram

```text
Event → Builder.AppendEvent
           ↓
    TemporalClient.FetchProof (RoughTime Notarization)
           ↓
    [Hash Chain Computation] H(eᵢ) = SHA256(...)
           ↓
    InsertEvidence (PostgreSQL)
           ↓
    Builder.FinalizeBatch(records)
           ↓
    [Merkle Tree Computation & Inclusion Proofs]
           ↓
    UpdateEvidenceFinalization (PostgreSQL)
           ↓
    dcl export <event_id>
           ↓
    [EvidenceBundle (protojson)]
           ↓
    dcl verify <bundle.json>
           ↓
    [6-step cryptographic verification]
           ↓
    VERIFIED / REJECTED
```

## 6. Proto Schema

Key schemas governing data contracts across external boundaries. (Fields are abbreviated; see `proto/dcl/v1/` for exhaustive specifications).

- **Event** (`event.proto`)
  - `1. event_id` (string) - Critical for immutability anchoring.
  - `3. action` (string)
  - `8. data_category` (string)
  - `9. event_time` (Timestamp) - Event occurrence, distinct from Notarization time.
  - `11. consent_id` (string)

- **EvidenceRecord** (`evidence.proto`)
  - `1. event_id` (string)
  - `2. event_hash` (bytes) - Critical: H(eᵢ).
  - `3. previous_hash` (bytes) - Critical: H(eᵢ₋₁).
  - `5. chain_position` (uint64)
  - `6. merkle_root` (bytes)
  - `11. temporal_proof` (TemporalProof) - Critical: Invariant 2 input.
  - `12. pinned_policy_version` (uint64) - Critical: Invariant 3 identifier.

- **TemporalProof** (`evidence.proto`)
  - `5. proof_bytes` (bytes)
  - `6. nonce` (bytes)
  - `7. notarization_time` (Timestamp)

- **EvidenceBundle** (`replay.proto` / `bundle.proto` semantics)
  - `1. event` (Event)
  - `2. consent_record` (ConsentRecord)
  - `3. evidence_record` (EvidenceRecord)
  - `4. policy_snapshot` (PolicySnapshot)
  - `5. replay_verdict` (ReplayVerdict) - Contains the final output status and RuleResults.

- **PolicySnapshot** (`policy.proto`)
  - `1. policy_version` (uint64)
  - `2. policy_hash` (bytes) - Critical: Validates snapshot integrity.
  - `4. role_authorizations` (repeated RoleAuthorization)

- **ReplayVerdict** (`replay.proto`)
  - `1. verdict` (string)
  - `2. rule_results` (repeated RuleResult)
  - `5. verdict_hash` (bytes) - Critical: Guards the justification trace.

## 7. Security Properties

### What DCL guarantees
- Pure chronological irreversibility; no event can be stealthily deleted or inserted once chained.
- A legally comprehensive context scope; evaluations are performed deterministically offline mirroring historic rules identically.
- Verification isolation; bundles are verifiable strictly via the cryptography encapsulated within them via public utilities.
- Cryptographically robust auditability scaling down to specific localized DPDP sections and parameters.

### What DCL does NOT guarantee (MVI limitations)
- **Temporal stub:** The system currently utilizes a localized deterministic authority stub, not a genuine external Roughtime server clock mapping.
- **Merkle standards:** The batching trees are NOT compliant with RFC 6962 transparency systems (lacks `0x00`/`0x01` prefixes).
- **Retention enforcement:** Live retention window expiry cycles are not actively culled outside of policy evaluations. 
- **Chain isolation:** DCL only supports standard univariate chaining rather than independent siloed multi-chain ledgers.
- **Ingestion bounds:** Events lack a dedicated ingress gRPC controller; ingestion is facilitated exclusively via the direct Go standard API in the MVI.

### Known attack vectors and mitigations
- **Forged temporal proof →** Blocked by `VerifyTemporalProof` enforcing signature validation correctly binding the generated nonce across canonical data layouts.
- **Tampered RuleResults with rehashed VerdictHash →** Blocked by runtime recalculations. Verdict strings are regenerated intrinsically from the verdict label mappings rather than trusting cached `RuleResults` permutations.
- **Unanchored bundle (no Merkle root) →** Explicitly structurally rejected natively by verifying constraints guarding against pre-finalized or stranded batches.
- **Wrong policy in bundle →** `PinnedPolicyVersion` enforces lookup rigidity making substitution of adjacent variants trigger hard failure mismatch routines.
- **Missing pinned policy →** Rather than cascading ambiguously into default configurations generating `INSUFFICIENT_EVIDENCE`, missing pinned layers now trigger loud, hard integrity panics notifying authorities of deep inconsistencies.

## 8. The Three-Layer Architecture

The system now operates across three distinct operational layers:

### Layer 1 — Cryptographic Core (DCL)
SHA-256 hash chaining, Merkle anchoring, Roughtime temporal notarization, deterministic replay, and evidence bundle export.

### Layer 2 — Deterministic Rule Engine
Policy enforcement, chain validation, and verification routines.

### Layer 3 — Agentic Monitoring Interface
Sits above the cryptographic layers to autonomously ingest and classify operations. It consists of:
- **Watcher**: Monitors an in-process event stream via a continuous Go channel.
- **Classifier**: Interfaces with the Gemini API to perform DPDP policy classification.
- **Handler**: Routes `VIOLATION` or `NEEDS_REVIEW` events down into Layer 1 for cryptographic recording.
- **Demo mode**: Provides in-memory evidence simulation logging without requiring PostgreSQL.

### Agent Loop
- **PERCEIVE** → event arrives on channel
- **REASON** → Gemini classifies against DPDP Act 2023
- **ACT** → VIOLATION triggers `AppendEvent` in DCL core
- **REPEAT** → continuous, no human in the loop

### Demo Command
To observe the agent classifying FastLoan India events in real-time without database dependencies, run:
```bash
go run ./cmd/dcl agent --sandbox --demo --gemini-key=YOUR_API_KEY
```

### Classification Verdicts
- **COMPLIANT** — logged only, no DCL recording
- **VIOLATION** — DCL `AppendEvent` triggered, evidence generated
- **NEEDS_REVIEW** — DCL `AppendEvent` triggered, flagged for human review

### DPDP Context
The agent classifies events against India's Digital Personal Data Protection Act 2023. Violations trigger cryptographic evidence generation automatically.

## 9. Validation History

**v0.6-mvi**: Initial MVI complete. Achieved 119 tests across the repository passing simultaneously, race detector stability achieved, accompanied by flawless 10,000-iteration determinism suite metrics.

**Three-model adversarial validation**:
The repository was challenged across multiple LLM evaluations simulating aggressive hostile discovery architectures:
- **Opus**: Targeted architecture mappings exploring hashing formulas and cryptographic correctness.
- **GPT-5.4**: Concentrated on implementation-level correctness seeking logic traps, spoof mappings, and evaluation side-channel surfaces.
- **Codex**: Orchestrated dynamic execution, tracking compiler logic, build health stability, and package interfaces globally.

Altogether, 12 granular optimization issues were identified and surgically corrected. Tagged as successful `v0.6.1-hardened`.

## 10. Roadmap

| Item | Status |
|---|---|
| Real Roughtime authority integration | Post-MVI |
| RFC 6962 Merkle domain separation | Post-MVI |
| Retention window enforcement | Post-MVI |
| gRPC ingestion server | Post-MVI |
| Multi-chain support | Post-MVI |
| WORM storage (MinIO) production integration | Post-MVI |
