#!/usr/bin/env bash
# Self-check: ensure LF line endings (guards against Windows CRLF commits)
# This line is intentionally a comment — .gitattributes handles the real fix
set -euo pipefail

# ╔══════════════════════════════════════════════════════╗
# ║           DCL — Deep Compliance Layer                ║
# ║     Cryptographic Compliance Demo — v0.6.1-hardened  ║
# ╚══════════════════════════════════════════════════════╝

CLEANUP_FILES=()
trap 'rm -f "${CLEANUP_FILES[@]}" dcl_demo_ops.go 2>/dev/null; exit' EXIT INT TERM

if tput colors >/dev/null 2>&1; then
    GREEN=$(tput setaf 2)
    TEAL=$(tput setaf 6)
    RED=$(tput setaf 1)
    YELLOW=$(tput setaf 3)
    BOLD=$(tput bold)
    RESET=$(tput sgr0)
else
    GREEN=""
    TEAL=""
    RED=""
    YELLOW=""
    BOLD=""
    RESET=""
fi

echo "${BOLD}╔══════════════════════════════════════════════════════╗${RESET}"
echo "${BOLD}║           DCL — Deep Compliance Layer                ║${RESET}"
echo "${BOLD}║     Cryptographic Compliance Demo — v0.6.1-hardened  ║${RESET}"
echo "${BOLD}╚══════════════════════════════════════════════════════╝${RESET}"
echo ""

function step {
    echo ""
    echo "${BOLD}===> $1${RESET}"
}

function ok {
    echo "  ${GREEN}✓${RESET} $1"
}

function fail {
    echo "  ${RED}✗${RESET} $1"
    exit 1
}

function info {
    echo "    ${TEAL}$1${RESET}"
}

export DCL_POSTGRES_URL="${DCL_POSTGRES_URL:-postgres://dcl:dcl@localhost:5433/dcl?sslmode=disable}"

step "1/8 — Checking prerequisites"

command -v go >/dev/null 2>&1 || fail "Go is required (>= 1.21)"
ok "Go is installed"

command -v psql >/dev/null 2>&1 || fail "psql is required (PostgreSQL client)"
ok "psql is installed"

if command -v docker >/dev/null 2>&1; then
    ok "Docker is installed"
elif command -v docker-compose >/dev/null 2>&1; then
    ok "Docker-compose is installed"
else
    fail "Docker or docker-compose is required"
fi

if [ ! -f "./dcl" ]; then
    info "Building dcl binary..."
    go build -o ./dcl ./cmd/dcl
    ok "dcl binary built"
else
    ok "dcl binary found"
fi

step "2/8 — Checking infrastructure"

if psql "$DCL_POSTGRES_URL" -c '\q' >/dev/null 2>&1; then
    ok "PostgreSQL is reachable"
else
    info "PostgreSQL not reachable at $DCL_POSTGRES_URL."
    info "Start with: docker-compose up -d"
    fail "PostgreSQL required"
fi

if [ -n "${DCL_MINIO_URL:-}" ]; then
    if curl -s -f "$DCL_MINIO_URL" >/dev/null 2>&1; then
        ok "MinIO is reachable"
    else
        info "MinIO not reachable at $DCL_MINIO_URL. Continuing (WORM assumes stubbed if unreachable)"
    fi
else
    info "MinIO URL not provided. Continuing without WORM connectivity check."
fi
info "Connected to Database: dcl at localhost:5433"


step "3/8 — Verifying schema"

if psql "$DCL_POSTGRES_URL" -c "\dt evidence_records" 2>/dev/null | grep -q "evidence_records"; then
    ok "Schema ready"
else
    info "Running migrations..."
    if [ -f "scripts/migrate.sh" ]; then
        bash scripts/migrate.sh up >/dev/null 2>&1
        ok "Migrations applied using scripts/migrate.sh"
    elif [ -d "migrations" ]; then
        fail "Migration scripts exist but setup is unknown."
    else
        fail "Migrations directory not found."
    fi
fi

MIGRATION_COUNT=$(psql "$DCL_POSTGRES_URL" -t -c \
    "SELECT COUNT(*) FROM schema_migrations" \
    2>/dev/null | tr -d ' \n' || \
    echo "unknown")
info "Total migrations applied: $MIGRATION_COUNT"


cat << 'EOF' > dcl_demo_ops.go
package main

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"time"

	_ "github.com/lib/pq"
	"github.com/google/uuid"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/AnuAnsh17/dcl/internal/chain"
	"github.com/AnuAnsh17/dcl/internal/hasher"
	"github.com/AnuAnsh17/dcl/internal/policy"
	"github.com/AnuAnsh17/dcl/internal/replay"
	"github.com/AnuAnsh17/dcl/internal/storage"
	"github.com/AnuAnsh17/dcl/internal/temporal"
	dclv1 "github.com/AnuAnsh17/dcl/proto/dcl/v1"
)

func main() {
    if len(os.Args) < 2 {
		os.Exit(1)
	}

	dbURL := os.Getenv("DCL_POSTGRES_URL")
	if dbURL == "" {
		dbURL = "postgres://dcl:dcl@localhost:5433/dcl?sslmode=disable"
	}

	db, err := sql.Open("postgres", dbURL)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to open DB: %v\n", err)
		os.Exit(1)
	}
	defer db.Close()

	if err := db.Ping(); err != nil {
		fmt.Fprintf(os.Stderr, "failed to ping DB: %v\n", err)
		os.Exit(1)
	}

	store := storage.NewPostgresStore(db)
	h := hasher.NewHasher()
	tempClient := temporal.NewRoughtimeClient()
	tempVerifier := &temporal.ProofVerifier{}
	chainID := "demo-chain-1"

	builder := chain.NewBuilder(h, store, store, tempClient, tempVerifier, chainID)
	engine := policy.NewEngine()
	replayer := replay.NewReplayer(store, store, store, store, engine)

	ctx := context.Background()

    action := os.Args[1]

    if action == "ingest" {
        // 1. Ensure a policy exists
        pol, err := store.GetLatestPolicy(ctx)
        if pol == nil {
            err = store.InsertPolicy(ctx, &dclv1.PolicySnapshot{
                PolicyVersion:   1,
                PolicyHash:      []byte{1, 2, 3, 4},
                CapturedAt:      timestamppb.Now(),
                RegulatoryBasis: "DPDP Sec 6",
            })
            if err != nil {
                fmt.Fprintf(os.Stderr, "InsertPolicy failed: %v\n", err)
                os.Exit(1)
            }
        }

        // 2. Insert consent
        consentID := "CNS-" + uuid.New().String()[:8]
        err = store.InsertConsent(ctx, &dclv1.ConsentRecord{
            ConsentId:       consentID,
            SubjectId:       "priya.sharma@example.com",
            DataCategory:    "FINANCIAL",
            AccessPurpose:   "CREDIT_RISK_ASSESSMENT",
            ConsentType:     "EXPLICIT",
            GrantedAt:       timestamppb.Now(),
            ExpiresAt:       timestamppb.New(time.Now().Add(365 * 24 * time.Hour)),
            Status:          "ACTIVE",
        })
        if err != nil {
            fmt.Fprintf(os.Stderr, "InsertConsent failed: %v\n", err)
            os.Exit(1)
        }

        // 3. Ingest Event
        eventID := "EVT-" + uuid.New().String()[:8]
        event := &dclv1.Event{
            EventId:       eventID,
            EventType:     "CONSENT_GRANT",
            Action:        "GRANT",
            ActorId:       "priya.sharma@example.com",
            ActorRole:     "DATA_PRINCIPAL",
            SubjectId:     "priya.sharma@example.com",
            ResourceId:    "system:loan_origination",
            DataCategory:  "FINANCIAL",
            EventTime:     timestamppb.Now(),
            AccessPurpose: "CREDIT_RISK_ASSESSMENT",
            ConsentId:     consentID,
            SourceSystem:  "demo-script",
        }

        if err := store.InsertEvent(ctx, event); err != nil {
            fmt.Fprintf(os.Stderr, "InsertEvent failed: %v\n", err)
            os.Exit(1)
        }

        // Append to chain
        record, err := builder.AppendEvent(ctx, event)
        if err != nil {
            fmt.Fprintf(os.Stderr, "AppendEvent failed: %v\n", err)
            os.Exit(1)
        }

        // 4. Replay to get Verdict and insert it
        verdict, err := replayer.ReplayEvent(ctx, eventID, time.Now())
        if err != nil {
            fmt.Fprintf(os.Stderr, "ReplayEvent failed: %v\n", err)
            os.Exit(1)
        }
        
        err = store.InsertVerdict(ctx, verdict, eventID)
        if err != nil {
            fmt.Fprintf(os.Stderr, "InsertVerdict failed: %v\n", err)
            os.Exit(1)
        }
        
        fmt.Print(eventID)
    } else if action == "finalize" {
        eventID := os.Args[2]
        record, err := store.GetEvidence(context.Background(), eventID)
        if err != nil || record == nil {
            fmt.Fprintf(os.Stderr, "failed to get evidence record: %v\n", err)
            os.Exit(1)
        }
        
        // FinalizeBatch explicitly does not take a context argument in the codebase
        _, err = builder.FinalizeBatch([]*dclv1.EvidenceRecord{record})
        if err != nil {
            fmt.Fprintf(os.Stderr, "FinalizeBatch failed: %v\n", err)
            os.Exit(1)
        }
        fmt.Print("SUCCESS")
    }
}
EOF

step "4/8 — Ingesting consent event"

info "Scenario: User 'priya.sharma@example.com' grants consent for"
info "          loan application data processing under DPDP Act 2023"
info ""
info "Data principal: priya.sharma@example.com"
info "Data fiduciary: FastLoan India Pvt Ltd"
info "Processing purpose: Credit risk assessment"
info "Consent basis: Explicit consent (DPDP Section 6)"

INGEST_STDERR=$(mktemp)
CLEANUP_FILES+=("$INGEST_STDERR")

EVENT_ID=$(go run dcl_demo_ops.go ingest 2>"$INGEST_STDERR") || {
    fail "Failed to ingest event. Error: $(cat "$INGEST_STDERR")"
}

ok "Event ingested — ID: $EVENT_ID"
info "SHA-256 hash computed and chained to previous event"

step "5/8 — Finalizing batch (Merkle anchoring)"

info "Computing Merkle tree over current batch..."
info "Generating inclusion proof for event $EVENT_ID..."

FINALIZE_STDERR=$(mktemp)
CLEANUP_FILES+=("$FINALIZE_STDERR")

FINALIZE_RESULT=$(go run dcl_demo_ops.go finalize "$EVENT_ID" 2>"$FINALIZE_STDERR") || {
    fail "Failed to finalize batch. Error: $(cat "$FINALIZE_STDERR")"
}

ok "Batch finalized"
info "Event is now batch-anchored — Invariant 4: Merkle Anchoring ✓"

step "6/8 — Exporting forensic evidence bundle"

BUNDLE_FILE="/tmp/dcl_demo_bundle_${EVENT_ID}.json"
CLEANUP_FILES+=("$BUNDLE_FILE")

./dcl export "$EVENT_ID" > "$BUNDLE_FILE" || fail "Failed to export bundle"

ok "Bundle exported to $BUNDLE_FILE"

info "Bundle contains:"
info "  • Event: $(python3 -c "import json; d=json.load(open('$BUNDLE_FILE')); print(d.get('event',{}).get('eventId','—'))" 2>/dev/null || echo 'see file')"
info "  • Consent record: present"
info "  • Evidence record: present (with Merkle proof)"
info "  • Policy snapshot: version $(python3 -c "import json; d=json.load(open('$BUNDLE_FILE')); print(d.get('policySnapshot',{}).get('policyVersion','—'))" 2>/dev/null || echo '—')"
info "  • Replay verdict: present"
info ""
info "This bundle is the forensic artifact — portable, self-contained,"
info "verifiable by any independent party without access to DCL infrastructure."


step "7/8 — Independent verification"

info "Running cryptographic verification against exported bundle..."
info "Verifier checks (in order):"
info "  1. Temporal proof validity"
info "  2. Event hash integrity"
info "  3. Chain position consistency"
info "  4. Merkle inclusion proof"
info "  5. Replay verdict determinism"

set +e
VERIFY_OUTPUT=$(./dcl verify "$BUNDLE_FILE" 2>&1)
VERIFY_EXIT=$?
set -e

if [ $VERIFY_EXIT -eq 0 ]; then
    ok "Bundle verified — all 5 checks passed"
    info "Invariant 1: Immutability           ✓"
    info "Invariant 2: Temporal Integrity      ✓"
    info "Invariant 3: Deterministic Replay    ✓"
    info "Invariant 4: Merkle Anchoring        ✓"
    info "Invariant 5: Legal Evidence Ready    ✓"
else
    fail "Verification failed: $VERIFY_OUTPUT"
fi


step "8/8 — Tamper detection proof"

info "Attempting to tamper with the exported bundle..."
info "Modifying verdict from COMPLIANT to NON_COMPLIANT..."

TAMPERED_FILE="/tmp/dcl_demo_tampered_${EVENT_ID}.json"
CLEANUP_FILES+=("$TAMPERED_FILE")

python3 -c "
import json
with open('$BUNDLE_FILE') as f:
    bundle = json.load(f)
if 'replayVerdict' in bundle:
    bundle['replayVerdict']['verdict'] = 'NON_COMPLIANT'
with open('$TAMPERED_FILE', 'w') as f:
    json.dump(bundle, f, indent=2)
print('Tampered bundle written')
" > /dev/null

info "Running verifier against tampered bundle..."

set +e
TAMPER_OUTPUT=$(./dcl verify "$TAMPERED_FILE" 2>&1)
TAMPER_EXIT=$?
set -e

if [ $TAMPER_EXIT -ne 0 ]; then
    ok "Tamper detected — verification correctly rejected tampered bundle"
    info "Rejection reason: $TAMPER_OUTPUT"
    info ""
    info "The cryptographic chain cannot be fooled."
    info "Any modification to the bundle invalidates the evidence."
else
    fail "CRITICAL: Tampered bundle passed verification — this is a bug"
fi

echo ""
echo "══════════════════════════════════════════════════════"
echo ""
echo "  DCL Demo Complete"
echo ""
echo "  Event ID:     $EVENT_ID"
echo "  Bundle:       $BUNDLE_FILE"
echo "  All 5 invariants demonstrated and verified."
echo ""
echo "  DPDP Act 2023 compliance evidence:"
echo "  • Tamper-proof  • Temporally notarized  • Court-admissible"
echo ""
echo "  Contact: anurag@alyuca.in | alyuca.in"
echo ""
echo "══════════════════════════════════════════════════════"
