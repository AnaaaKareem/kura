#!/bin/sh
# Path to the optional unseal key file mounted into the vault-unseal sidecar container.
KEY_FILE=/unseal/key
# Exit cleanly when Docker sends SIGTERM or SIGINT during container shutdown.
trap 'exit 0' TERM INT

# Poll Vault every 5 seconds and unseal it via stdin whenever KEY_FILE exists and Vault reports sealed (exit code 2).
while true; do
    if [ -f "$KEY_FILE" ]; then
        # Query Vault seal status over HTTPS; exit 0 means unsealed and exit 2 means sealed.
        vault status > /dev/null 2>&1
        if [ $? -eq 2 ]; then
            # Feed each unseal key share to vault write sys/unseal on stdin so keys never appear in process arguments.
            while IFS= read -r key || [ -n "$key" ]; do
                [ -n "$key" ] && printf '%s' "$key" | vault write sys/unseal key=- > /dev/null 2>&1
            done < "$KEY_FILE"
            key=""
            if vault status > /dev/null 2>&1; then
                echo "Vault unsealed"
            else
                echo "Vault is still sealed: check the key file"
            fi
        fi
    fi
    # Sleep in the background and wait so SIGTERM/SIGINT interrupts immediately.
    sleep 5 &
    wait $!
done
