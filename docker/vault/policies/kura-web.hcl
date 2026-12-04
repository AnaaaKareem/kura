# Encrypt an authenticator TOTP seed via Vault Transit before saving to User.mfa_secret.
path "transit/encrypt/kura-mfa" {
  capabilities = ["update"]
}

# Decrypt that seed again, in memory, when a 6-digit code must be checked.
path "transit/decrypt/kura-mfa" {
  capabilities = ["update"]
}

# Wrap per-file AES-256-GCM data keys with RSA-OAEP when saving uploaded files.
path "transit/encrypt/kura-files" {
  capabilities = ["update"]
}

# Unwrap per-file data keys in memory when serving authorized file downloads.
path "transit/decrypt/kura-files" {
  capabilities = ["update"]
}

# Sign submission receipts and grade decisions for non-repudiation (G05). Django never sees the private key.
path "transit/sign/kura-receipts" {
  capabilities = ["update"]
}

# Verify receipt and grade signatures via Vault Transit.
path "transit/verify/kura-receipts" {
  capabilities = ["update"]
}

# Read the public verification key so Kura can publish it at /.well-known/kura-receipts.pem.
path "transit/keys/kura-receipts" {
  capabilities = ["read"]
}

# Get a new temporary database login (username + password) for 15 minutes.
path "database/creds/kura-app" {
  capabilities = ["read"]
}

# Read the Gmail app password from Vault KV v2 (no Docker secret file on disk).
path "secret/data/gmail-app-password" {
  capabilities = ["read"]
}
