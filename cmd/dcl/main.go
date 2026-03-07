package main

import (
	"context"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/types/known/timestamppb"

	dclv1 "github.com/AnuAnsh17/dcl/proto/dcl/v1"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "Usage: dcl <command> [arguments]")
		fmt.Fprintln(os.Stderr, "Commands: replay, verify, export, export-chain")
		os.Exit(1)
	}

	switch os.Args[1] {
	case "verify":
		runVerify(os.Args[2:])
		return
	case "export":
		runExport(os.Args[2:])
		return
	case "export-chain":
		runExportChain(os.Args[2:])
		return
	case "replay":
		// fall through to existing replay logic below
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n", os.Args[1])
		fmt.Fprintln(os.Stderr, "Usage: dcl <command> [arguments]")
		fmt.Fprintln(os.Stderr, "Commands: replay, verify, export, export-chain")
		os.Exit(1)
	}

	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "Usage: dcl replay <event_id> --time <RFC3339 timestamp> [--addr host:port]")
		os.Exit(1)
	}

	replayCmd := flag.NewFlagSet("replay", flag.ContinueOnError)
	replayCmd.SetOutput(os.Stderr)

	timeFlag := replayCmd.String("time", "", "RFC3339 timestamp for replay (required)")
	addrFlag := replayCmd.String("addr", "localhost:50051", "gRPC replay engine address")

	if err := replayCmd.Parse(os.Args[3:]); err != nil {
		os.Exit(1)
	}

	eventID := os.Args[2]

	if *timeFlag == "" {
		fmt.Fprintln(os.Stderr, "error: --time is required")
		fmt.Fprintln(os.Stderr, "Usage: dcl replay <event_id> --time <RFC3339 timestamp> [--addr host:port]")
		os.Exit(1)
	}

	replayTime, err := time.Parse(time.RFC3339, *timeFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: invalid --time value (must be RFC3339): %v\n", err)
		os.Exit(1)
	}
	// replayTime is injected directly into the request.
	// The replay engine uses this time for policy evaluation - never time.Now().
	// This enforces deterministic replay.

	ctxDial, cancelDial := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelDial()

	conn, err := grpc.DialContext(
		ctxDial,
		*addrFlag,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithBlock(),
	)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: failed to connect to replay engine at %s: %v\n", *addrFlag, err)
		os.Exit(1)
	}

	defer conn.Close()
	// insecure credentials are acceptable for local development only.
	// Production deployments must replace this with mTLS.

	client := dclv1.NewReplayServiceClient(conn)

	req := &dclv1.ReplayRequest{
		EventId:    eventID,
		ReplayTime: timestamppb.New(replayTime),
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	resp, err := client.ReplayEvent(ctx, req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: replay failed: %v\n", err)
		os.Exit(1)
	}

	if resp == nil || resp.Bundle == nil {
		fmt.Fprintln(os.Stderr, "Error: replay returned nil bundle - replay engine error")
		os.Exit(1)
	}

	if resp.Bundle.ReplayVerdict == nil {
		fmt.Fprintln(os.Stderr, "Error: replay returned nil verdict - replay engine error")
		os.Exit(1)
	}

	if resp.Bundle.EvidenceRecord == nil {
		fmt.Fprintln(os.Stderr, "Error: replay returned nil evidence record - event may not have been hashed yet")
		os.Exit(1)
	}

	verdict := resp.Bundle.ReplayVerdict
	evidence := resp.Bundle.EvidenceRecord

	fmt.Printf("Replay verdict: %s\n", verdict.Verdict)
	fmt.Printf("Engine version: %s\n", verdict.EngineVersion)
	fmt.Printf("Event hash:     %s\n", hex.EncodeToString(evidence.EventHash))
	fmt.Printf("Merkle root:    %s\n", hex.EncodeToString(evidence.MerkleRoot))
	fmt.Printf("Chain ID:       %s\n", evidence.ChainId)
	fmt.Printf("Chain position: %d\n", evidence.ChainPosition)
	fmt.Printf("Evidence file:  %s\n", evidence.StorageLocation)
	// EventHash and MerkleRoot are hex-encoded for human-readable output.
	// Raw bytes remain stored in the evidence record.
	// Chain position proves where the event sits in the immutable chain.
}
