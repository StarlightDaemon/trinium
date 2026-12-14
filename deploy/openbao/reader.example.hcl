# Standing policy for role build-linux, as printed by `triniumctl policy`
# for profile.example.json. Never widen a token path with a glob: the bare
# trinium-github/token path mints any scope the App holds.
path "trinium-github/token/example.project.git.read.05fd132a159b" {
  capabilities = ["read"]
}
path "trinium/data/git/forgejo/git.example.internal/example/tools.git/build-account/pat" {
  capabilities = ["read"]
}
path "trinium/data/requests/build-linux/+" {
  capabilities = ["create"]
}
path "sys/capabilities-self" {
  capabilities = ["update"]
}
path "auth/token/revoke-self" {
  capabilities = ["update"]
}
