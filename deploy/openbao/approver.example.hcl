# Short-lived token for the person who approves access windows (grants.py
# pending, approve, deny, purge, grant, active, revoke, history). Whoever holds this can
# write any rule into a trinium-grant.* policy, and every machine role carries
# one, so treat it as an administrative credential: named human, short TTL.
path "trinium/metadata/requests/*" {
  capabilities = ["list", "delete"]
}
path "trinium/data/requests/*" {
  capabilities = ["read"]
}
path "trinium/data/eligible/*" {
  capabilities = ["read"]
}
path "trinium/data/grants/*" {
  capabilities = ["create", "update", "read"]
}
path "trinium/metadata/grants/*" {
  capabilities = ["list"]
}
# Write-once history of grants and revocations. No update: a record cannot be changed afterwards.
path "trinium/data/history/*" {
  capabilities = ["create", "read"]
}
path "trinium/metadata/history/*" {
  capabilities = ["list"]
}
path "sys/policies/acl/trinium-grant.*" {
  capabilities = ["create", "update", "read", "delete"]
}
path "trinium-github/permissionset/*" {
  capabilities = ["read"]
}
