#!/bin/bash
# DCL MVI — Tamper Detection Demonstration
# Proves Invariant 1: Immutability
# Usage: bash scripts/tamper-test.sh
# No external dependencies required — uses in-memory mocks only
# Safe to run without docker-compose up
# Script exits immediately on any failure due to 'set -euo pipefail'

set -euo pipefail

echo "════════════════════════════════════════════════════"
echo " DCL MVI — Tamper Detection Demonstration"
echo " Invariant 1: Immutability"
echo "════════════════════════════════════════════════════"
echo ""

echo "[1/3] Running Scenario 1: Event content tamper detection..."
go test ./internal/chain/... -run TestTamperDetection_Scenario1_EventContentTamper -v -count=1
echo ""

echo "[2/3] Running Scenario 2: Direct hash tamper detection..."
go test ./internal/chain/... -run TestTamperDetection_Scenario2_DirectHashTamper -v -count=1
echo ""

echo "[3/3] Running Scenario 3: Merkle leaf tamper detection..."
go test ./internal/chain/... -run TestTamperDetection_Scenario3_MerkleLeafTamper -v -count=1
echo ""

echo "Running complete tamper detection suite..."
go test ./internal/chain/... -run TestTamperDetection -v -count=1
echo ""

echo "════════════════════════════════════════════════════"
echo " TAMPER DETECTION: ALL SCENARIOS VERIFIED"
echo " Invariant 1 (Immutability) — PROVEN"
echo "════════════════════════════════════════════════════"
