# Add to an approver token only when `grants.py revoke --now` is needed.
# Prefix revocation is a privileged operation, so it is kept separate.
path "sys/leases/revoke-prefix/trinium-github/token/*" {
  capabilities = ["update", "sudo"]
}
