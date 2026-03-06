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
	var consentJSON []byte
	if event.ConsentId != "" {
		consent, err := store.GetConsent(ctx, event.ConsentId)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: failed to fetch consent: %v\n", err)
			os.Exit(1)
		}
		if consent != nil {
			consentJSON, err = protojson.MarshalOptions{Indent: "  "}.Marshal(consent)
			if err != nil {
				fmt.Fprintf(os.Stderr, "error: failed to marshal consent: %v\n", err)
				os.Exit(1)
			}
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

	// Marshal components.
	opts := protojson.MarshalOptions{Indent: "  "}

	eventJSON, err := opts.Marshal(event)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: failed to marshal event: %v\n", err)
		os.Exit(1)
	}

	evidenceJSON, err := opts.Marshal(evidence)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: failed to marshal evidence: %v\n", err)
		os.Exit(1)
	}

	var policyJSON []byte
	if policy != nil {
		policyJSON, err = opts.Marshal(policy)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: failed to marshal policy: %v\n", err)
			os.Exit(1)
		}
	}

	// Output structured JSON bundle.
	fmt.Println("{")
	fmt.Printf("  \"event\": %s,\n", eventJSON)
	if consentJSON != nil {
		fmt.Printf("  \"consent\": %s,\n", consentJSON)
	} else {
		fmt.Println("  \"consent\": null,")
	}
	fmt.Printf("  \"evidence_record\": %s,\n", evidenceJSON)
	if policyJSON != nil {
		fmt.Printf("  \"policy_snapshot\": %s\n", policyJSON)
	} else {
		fmt.Println("  \"policy_snapshot\": null")
	}
	fmt.Println("}")
}
