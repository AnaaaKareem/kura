# Allow ./setup.sh renew-certs to issue short-lived service certificates from the kura-service PKI role only.
path "pki_int/issue/kura-service" {
  capabilities = ["update"]
}
