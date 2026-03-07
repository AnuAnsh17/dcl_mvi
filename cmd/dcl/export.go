package main

import (
	"context"
	"database/sql"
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

// runExport implements `dcl export <event_id>`.
// Exports a portable EvidenceBundle as JSON for forensic audit.
func runExport(args []string) {
	exportCmd := flag.NewFlagSet("export", flag.ContinueOnError)
	exportCmd.SetOutput(os.Stderr)

	dbFlag := exportCmd.String("db", "", "DATABASE_URL (overrides env)")

	if err := exportCmd.Parse(args); err != nil {
		os.Exit(1)
	}

	if exportCmd.NArg() < 1 {
		fmt.Fprintln(os.Stderr, "Usage: dcl export <event_id> [--db DATABASE_URL]")
		os.Exit(1)
	}
	eventID := exportCmd.Arg(0)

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

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	store := storage.NewPostgresStore(db)

	// Fetch event.
	event, err := store.GetEvent(ctx, eventID)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: failed to fetch event: %v\n", err)
		os.Exit(1)
	}
	if event == nil {
		log.Fatalf("export failed: event %s not found", eventID)
	}

	// Fetch evidence record.
	evidence, err := store.GetEvidence(ctx, eventID)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: failed to fetch evidence: %v\n", err)
		os.Exit(1)
	}
	if evidence == nil {
		log.Fatalf("export failed: evidence record missing for event %s", eventID)
	}

	// Fetch consent (may be nil).
	var consent *dclv1.ConsentRecord
	if event.ConsentId != "" {
		consent, err := store.GetConsent(ctx, event.ConsentId)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: failed to fetch consent: %v\n", err)
			os.Exit(1)
		}
		if consent != nil {
			// Do not marshal separately, keep as proto struct
		}
	}

	// Fetch policy snapshot.
	policy, err := store.GetLatestPolicy(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: failed to fetch policy: %v\n", err)
		os.Exit(1)
	}
	if evidence.PinnedPolicyVersion > 0 {
		policy, err = store.GetPolicyByVersion(ctx, evidence.PinnedPolicyVersion)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: failed to fetch pinned policy: %v\n", err)
			os.Exit(1)
		}
	}
	// Evidence bundles must be complete.
	// If any required component is missing the export must fail.
	if policy == nil {
		log.Fatalf("export failed: policy snapshot missing for event %s", eventID)
	}

	// Fetch verdict.
	verdict, err := store.GetVerdict(ctx, eventID)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: failed to fetch verdict: %v\n", err)
		os.Exit(1)
	}
	if verdict == nil {
		fmt.Fprintln(os.Stderr, "warning: no verdict found for event; bundle exported without ReplayVerdict")
	}

	bundle := &dclv1.EvidenceBundle{
		Event:          event,
		ConsentRecord:  consent,
		EvidenceRecord: evidence,
		PolicySnapshot: policy,
		ReplayVerdict:  verdict,
	}

	out, err := protojson.MarshalOptions{Indent: "  "}.Marshal(bundle)
	if err != nil {
		log.Fatalf("failed to marshal bundle: %v", err)
	}

	fmt.Println(string(out))
}
