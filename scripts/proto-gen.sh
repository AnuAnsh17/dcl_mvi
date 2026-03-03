#!/bin/bash
set -euo pipefail

# DCL protobuf code generation script.
# Requires: protoc, protoc-gen-go, protoc-gen-go-grpc

echo "Generating Go code from proto files..."

# Get the exact transitively resolved protobuf module path, removing all CRLF
# google.golang.org/protobuf no longer ships timestamp.proto in src/ in newer versions.
# We use bufbuild's wellknownimports instead which is present in GOMODCACHE.
GOMOD_CACHE=$(go env GOMODCACHE | tr '\\' '/' | tr -d '\r' || true)
PROTOBUF_PKG_DIR=$(ls -d "$GOMOD_CACHE"/github.com/bufbuild/protocompile@*/wellknownimports 2>/dev/null | head -n 1 || true)

PROTOC_ARGS=(
  "--proto_path=proto"
)

if [ -n "$PROTOBUF_PKG_DIR" ]; then
  # Build native Windows path with backslashes
  WIN_DIR=${PROTOBUF_PKG_DIR//\//\\}
  PROTOC_ARGS+=("--proto_path=$WIN_DIR")
fi

PROTOC_ARGS+=(
  "--go_out=proto"
  "--go_opt=module=github.com/AnuAnsh17/dcl/proto"
  "--go-grpc_out=proto"
  "--go-grpc_opt=module=github.com/AnuAnsh17/dcl/proto"
  proto/dcl/v1/*.proto
)

protoc "${PROTOC_ARGS[@]}"

echo "Proto generation complete. Generated files in proto/dcl/v1/"
