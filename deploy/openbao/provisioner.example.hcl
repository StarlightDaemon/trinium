# Short-lived token for defining what can be granted (grants.py define).
# It fixes each permission set's repository and permissions and records which
# role is eligible for it. It cannot open a window or mint a token.
path "trinium-github/permissionset/*" {
  capabilities = ["create", "update", "read", "delete"]
}
path "trinium-github/installations" {
  capabilities = ["read"]
}
path "trinium/data/eligible/*" {
  capabilities = ["create", "update", "read"]
}
