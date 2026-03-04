package main

import (
	"fmt"
	"os"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/AnuAnsh17/dcl/internal/verifier"
	dclv1 "github.com/AnuAnsh17/dcl/proto/dcl/v1"
)

// runVerify implements the "dcl verify <bundle.json>" subcommand.
//
// It reads an EvidenceBundle from a JSON file, deserializes using protojson
// (NOT encoding/json — which silently drops proto fields), and runs the
// independent verifier against all four properties.
func runVerify(args []string) {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "Usage: dcl verify <bundle.json>")
		os.Exit(1)
	}

	bundlePath := args[0]

	// Read the bundle file.
	data, err := os.ReadFile(bundlePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "VERIFICATION FAILED: cannot read file %s: %v\n", bundlePath, err)
		os.Exit(1)
	}

	// Unmarshal using protojson — encoding/json silently drops proto fields.
	bundle := &dclv1.EvidenceBundle{}
	if err := protojson.Unmarshal(data, bundle); err != nil {
		fmt.Fprintf(os.Stderr, "VERIFICATION FAILED: cannot parse bundle JSON: %v\n", err)
		os.Exit(1)
	}

	// Run independent verification.
	v := verifier.NewVerifier()
	if err := v.VerifyBundle(bundle); err != nil {
		fmt.Printf("VERIFICATION FAILED: %v\n", err)
		os.Exit(1)
	}

	// All four properties verified.
	fmt.Println("Event hash:      VERIFIED")
	fmt.Println("Chain linkage:   VERIFIED")
	fmt.Println("Merkle inclusion: VERIFIED")
	fmt.Println("Replay verdict:  VERIFIED")
	fmt.Println()
	fmt.Println("VERIFICATION SUCCESSFUL")
}
