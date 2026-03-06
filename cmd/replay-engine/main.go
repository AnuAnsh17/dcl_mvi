package main

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"net"
	"os"

	"github.com/grpc-ecosystem/go-grpc-middleware/v2/interceptors/recovery"
	_ "github.com/lib/pq"
	"google.golang.org/grpc"

	"github.com/AnuAnsh17/dcl/internal/policy"
	"github.com/AnuAnsh17/dcl/internal/replay"
	"github.com/AnuAnsh17/dcl/internal/storage"

	dclv1 "github.com/AnuAnsh17/dcl/proto/dcl/v1"
)

type ReplayServer struct {
	dclv1.UnimplementedReplayServiceServer
	bundleBuilder *replay.BundleBuilder
}

func NewReplayServer(bundleBuilder *replay.BundleBuilder) *ReplayServer {
	return &ReplayServer{bundleBuilder: bundleBuilder}
}

func (s *ReplayServer) ReplayEvent(
	ctx context.Context,
	req *dclv1.ReplayRequest,
) (*dclv1.ReplayResponse, error) {
	if req == nil {
		return nil, fmt.Errorf("ReplayServer.ReplayEvent: request must not be nil")
	}
	if req.EventId == "" {
		return nil, fmt.Errorf("ReplayServer.ReplayEvent: event_id must not be empty")
	}
	if req.ReplayTime == nil {
		return nil, fmt.Errorf("ReplayServer.ReplayEvent: replay_time must not be nil")
	}

	replayTime := req.ReplayTime.AsTime()
	// replayTime is injected from request - NEVER time.Now().
	// Deterministic replay requires the caller to supply evaluation time.

	bundleData, err := s.bundleBuilder.BuildEvidenceBundle(
		ctx,
		req.EventId,
		replayTime,
	)
	if err != nil {
		return nil, fmt.Errorf("ReplayServer.ReplayEvent: %w", err)
	}

	bundle := &dclv1.EvidenceBundle{
		Event:          bundleData.Event,
		ConsentRecord:  bundleData.ConsentRecord,
		EvidenceRecord: bundleData.EvidenceRecord,
		PolicySnapshot: bundleData.PolicySnapshot,
		ReplayVerdict:  bundleData.ReplayVerdict,
	}

	resp := &dclv1.ReplayResponse{
		Bundle: bundle,
	}

	return resp, nil
}

func main() {
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		dsn = "postgres://dcl:dcl@localhost:5432/dcl?sslmode=disable"
	}
	// DATABASE_URL overrides the default local dev connection string.
	// Production MUST set DATABASE_URL with sslmode=require or verify-full.

	db, err := sql.Open("postgres", dsn)
	if err != nil {
		log.Fatalf("failed to open database: %v", err)
	}
	defer db.Close()

	if err := db.Ping(); err != nil {
		log.Fatalf("failed to ping database: %v", err)
	}

	store := storage.NewPostgresStore(db)
	// NewPostgresStore returns a single struct implementing all storage
	// interfaces: EventStore, ConsentStore, EvidenceStore,
	// PolicyStore, VerdictStore.

	engine := policy.NewEngine()

	replayer := replay.NewReplayer(store, store, store, store, engine)

	bundleBuilder := replay.NewBundleBuilder(store, store, store, store, replayer)

	grpcServer := grpc.NewServer(
		grpc.ChainUnaryInterceptor(
			recovery.UnaryServerInterceptor(),
		),
	)

	dclv1.RegisterReplayServiceServer(grpcServer, NewReplayServer(bundleBuilder))

	lis, err := net.Listen("tcp", ":50051")
	if err != nil {
		log.Fatalf("failed to listen: %v", err)
	}

	log.Printf("DCL replay-engine listening on :50051")
	if err := grpcServer.Serve(lis); err != nil {
		log.Fatalf("failed to serve: %v", err)
	}
}
