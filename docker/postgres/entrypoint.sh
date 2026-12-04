#!/bin/sh
# Exit on command failure or unset variables.
set -eu

# Load the backup encryption passphrase from /run/secrets/backup_encryption_key so PostgreSQL archive_command and restore_command inherit it.
KEY_FILE="/run/secrets/backup_encryption_key"
if [ -r "$KEY_FILE" ]; then
    PGBACKREST_REPO1_CIPHER_PASS="$(tr -d '\r\n' < "$KEY_FILE")"
    PGBACKREST_REPO2_CIPHER_PASS="$PGBACKREST_REPO1_CIPHER_PASS"
    export PGBACKREST_REPO1_CIPHER_PASS PGBACKREST_REPO2_CIPHER_PASS
fi

# Replace this shell with the stock PostgreSQL Docker entrypoint so PostgreSQL receives signals directly.
exec /usr/local/bin/docker-entrypoint.sh "$@"
