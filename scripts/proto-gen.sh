#!/bin/bash
set -euo pipefail

# DCL protobuf code generation script.
# Requires: protoc, protoc-gen-go, protoc-gen-go-grpc
#
# Generates Go code from all .proto files in proto/dcl/v1/.
# Output is placed alongside the .proto files in proto/dcl/v1/.
#
# Flags explained:
#   --proto_path=proto          Base path for proto imports (so "dcl/v1/event.proto" resolves)
#   --go_out=proto              Output root for generated Go files
#   --go_opt=module=...         Strip the module prefix so files land in proto/dcl/v1/
#   --go-grpc_out=proto         Output root for generated gRPC Go files
#   --go-grpc_opt=module=...    Same module stripping for gRPC output
#
# Before first use: chmod +x scripts/proto-gen.sh

echo "Generating Go code from proto files..."

protoc \
  --proto_path=proto \
  --go_out=proto \
  --go_opt=module=github.com/AnuAnsh17/dcl/proto \
  --go-grpc_out=proto \
  --go-grpc_opt=module=github.com/AnuAnsh17/dcl/proto \
  proto/dcl/v1/*.proto

echo "Proto generation complete. Generated files in proto/dcl/v1/"
