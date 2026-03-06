package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"time"

	_ "github.com/lib/pq"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/AnuAnsh17/dcl/internal/storage"
	dclv1 "github.com/AnuAnsh17/dcl/proto/dcl/v1"
)

// runExportChain implements `dcl export-chain --chain <chain_id> --from <pos> --to <pos>`.
// Exports a chain segment as JSON for forensic audit.
func runExportChain(args []string) {
	exportChainCmd := flag.NewFlagSet("export-chain", flag.ContinueOnError)
	exportChainCmd.SetOutput(os.Stderr)

	chainFlag := exportChainCmd.String("chain", "", "chain ID (required)")
	fromFlag := exportChainCmd.Int64("from", 0, "start chain position (inclusive)")
	toFlag := exportChainCmd.Int64("to", -1, "end chain position (inclusive, -1 = chain tip)")
	dbFlag := exportChainCmd.String("db", "", "DATABASE_URL (overrides env)")

	if err := exportChainCmd.Parse(args); err != nil {
		os.Exit(1)
	}

	if *chainFlag == "" {
		fmt.Fprintln(os.Stderr, "error: --chain is required")
		fmt.Fprintln(os.Stderr, "Usage: dcl export-chain --chain <chain_id> [--from <pos>] [--to <pos>] [--db DATABASE_URL]")
		os.Exit(1)
	}

	dsn := *dbFlag
	if dsn == "" {
		dsn = os.Getenv("DATABASE_URL")
	}
	if dsn == "" {
		fmt.Fprintln(os.Stderr, "error: DATABASE_URL is required (set via --db or DATABASE_URL env)")
		os.Exit(1)
	}

	db, err := sql.Open("postgres", dsn)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: failed to open database: %v\n", err)
		os.Exit(1)
	}
	defer db.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	store := storage.NewPostgresStore(db)

	// Resolve chain tip if --to is -1.
	toPos := *toFlag
	if toPos < 0 {
		_, tipPos, err := store.GetChainTip(ctx, *chainFlag)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: failed to get chain tip: %v\n", err)
			os.Exit(1)
		}
		if tipPos < 0 {
			fmt.Fprintf(os.Stderr, "error: chain %q is empty\n", *chainFlag)
			os.Exit(1)
		}
		toPos = tipPos
	}

	records, err := store.GetChainSegment(ctx, *chainFlag, *fromFlag, toPos)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: failed to fetch chain segment: %v\n", err)
		os.Exit(1)
	}

	if len(records) == 0 {
		fmt.Fprintf(os.Stderr, "error: no records found in chain %q from %d to %d\n", *chainFlag, *fromFlag, toPos)
		os.Exit(1)
	}

	// protobuf messages must be marshaled with protojson first.
	// embedding them directly in encoding/json can corrupt byte fields.
	var recordsJSON []json.RawMessage

	for _, r := range records {
		b, err := protojson.Marshal(r)
		if err != nil {
			log.Fatalf("failed to marshal evidence record: %v", err)
		}
		recordsJSON = append(recordsJSON, b)
	}

	// Build output envelope.
	type chainSegment struct {
		ChainID string            `json:"chain_id"`
		From    int64             `json:"from"`
		To      int64             `json:"to"`
		Count   int               `json:"count"`
		Records []json.RawMessage `json:"records"`
	}

	output := chainSegment{
		ChainID: *chainFlag,
		From:    *fromFlag,
		To:      toPos,
		Count:   len(records),
		Records: recordsJSON,
	}

	// Suppress HTML escaping for hex bytes.
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(output); err != nil {
		fmt.Fprintf(os.Stderr, "error: failed to encode output: %v\n", err)
		os.Exit(1)
	}

	// Validate chain linkage in the exported segment.
	for i := 1; i < len(records); i++ {
		prev := records[i-1]
		curr := records[i]
		_ = prev
		_ = curr
		// Chain linkage verification is left to the verifier.
		// The export command outputs raw data for offline forensic analysis.
	}

	// Suppress unused import warnings.
	_ = (*dclv1.EvidenceRecord)(nil)
}
