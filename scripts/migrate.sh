#!/bin/bash
set -euo pipefail

# DCL database migration script.
# Requires: golang-migrate CLI (https://github.com/golang-migrate/migrate)
#
# Usage:
#   ./scripts/migrate.sh up     # Apply all pending migrations
#   ./scripts/migrate.sh down   # Roll back all migrations
#
# NOTE: sslmode=disable is for LOCAL DEVELOPMENT ONLY.
# Production deployments MUST use sslmode=require or sslmode=verify-full.
#
# Before first use: chmod +x scripts/migrate.sh

DB_HOST=${DB_HOST:-localhost}
DB_PORT=${DB_PORT:-5432}
DB_USER=${DB_USER:-dcl}
DB_PASSWORD=${DB_PASSWORD:-dcl}
DB_NAME=${DB_NAME:-dcl}

DB_URL="postgres://${DB_USER}:${DB_PASSWORD}@${DB_HOST}:${DB_PORT}/${DB_NAME}?sslmode=disable"

MIGRATIONS_DIR="migrations"

if [ $# -ne 1 ]; then
    echo "Usage: $0 <up|down>"
    exit 1
fi

case "$1" in
    up)
        echo "Applying migrations..."
        migrate -path "${MIGRATIONS_DIR}" -database "${DB_URL}" up
        echo "Migrations applied successfully."
        ;;
    down)
        echo "Rolling back migrations..."
        migrate -path "${MIGRATIONS_DIR}" -database "${DB_URL}" down -all
        echo "Migrations rolled back successfully."
        ;;
    *)
        echo "Usage: $0 <up|down>"
        exit 1
        ;;
esac
