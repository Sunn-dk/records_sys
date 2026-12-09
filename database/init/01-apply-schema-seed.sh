#!/bin/sh
set -eu

: "${POSTGRES_DB:?POSTGRES_DB is required}"
: "${DB_MIGRATION_USER:?DB_MIGRATION_USER is required}"
: "${DB_MIGRATION_PASSWORD:?DB_MIGRATION_PASSWORD is required}"

export PGPASSWORD="$DB_MIGRATION_PASSWORD"
psql -v ON_ERROR_STOP=1 --username "$DB_MIGRATION_USER" --dbname "$POSTGRES_DB" -f /sql/schema.sql
psql -v ON_ERROR_STOP=1 --username "$DB_MIGRATION_USER" --dbname "$POSTGRES_DB" -f /sql/seed-data.sql
