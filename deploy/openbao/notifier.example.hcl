# Policy trinium-notify, for scripts/notify.py on the notifier host.
# Load it with
#   bao policy write trinium-notify notifier.example.hcl
# and give it to a certificate role of its own, with no default policy and a
# short session, for example
#   bao write auth/cert/certs/trinium-notify certificate=@notify.pem \
#     token_policies=trinium-notify token_no_default_policy=true \
#     token_ttl=2m token_explicit_max_ttl=5m
# (add token_bound_cidrs=<notifier address>/32 to tie it to that host).
#
# A thief of the notifier's key and certificate CAN, for as long as the
# certificate role exists: list pending requests and read each one, which shows
# role names, repository hosts and paths, levels, durations and the requester's
# free-text reason, and learn when requests are filed.
# They CANNOT: approve, deny or delete a request; file a request; read or write
# the grant ledger, eligibility records or any policy; read a permission set;
# mint a GitHub token or read any stored Git credential; change OpenBao's
# configuration. Recovery is deleting the certificate role.
# The notifier does not show the stored scope of a permission set, so it has no
# read on trinium-github/permissionset.
path "trinium/metadata/requests/" {
  capabilities = ["list"]
}
path "trinium/metadata/requests/+/" {
  capabilities = ["list"]
}
path "trinium/data/requests/+/+" {
  capabilities = ["read"]
}
path "auth/token/revoke-self" {
  capabilities = ["update"]
}
