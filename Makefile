# DCL MVI Development Makefile
# Usage: make <target>

.PHONY: all proto migrate-up migrate-down docker-up docker-down test clean

proto:
	@bash scripts/proto-gen.sh

migrate-up:
	@bash scripts/migrate.sh up

migrate-down:
	@bash scripts/migrate.sh down

docker-up:
	@docker compose up -d
	@docker compose wait minio-setup

docker-down:
	@docker compose down

test:
	@go test ./... -v -count=1

clean:
	@docker compose down -v
	@rm -f proto/dcl/v1/*.pb.go

all: proto test
