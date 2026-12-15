ui = true
# Root-owned, read-only to the service. Holds only digest-pinned plugins.
plugin_directory = "/usr/local/lib/trinium/plugins"
api_addr = "https://bao.example.internal:8200"
cluster_addr = "https://bao.example.internal:8201"

storage "raft" {
  path = "/var/lib/openbao"
  node_id = "trinium-1"
}
listener "tcp" {
  # Replace TEST-NET address with the dedicated private interface.
  address = "192.0.2.10:8200"
  cluster_address = "192.0.2.10:8201"
  tls_cert_file = "/etc/trinium/server.pem"
  tls_key_file = "/run/credentials/trinium-openbao.service/tls-key"
  tls_client_ca_file = "/etc/trinium/client-ca.pem"
  tls_min_version = "tls13"
}
listener "tcp" {
  # Admin listener, reachable only from the server itself. OpenBao 2.5.3 and later
  # refuse root-token generation from recovery keys on a normal listener, so with
  # no standing administrator login this is the only way back in. Used by
  # scripts/admin-session.py. Never bind it to a LAN address.
  address = "127.0.0.1:8210"
  tls_cert_file = "/etc/trinium/server.pem"
  tls_key_file = "/run/credentials/trinium-openbao.service/tls-key"
  tls_min_version = "tls13"
  disable_unauthed_generate_root_endpoints = false
}
seal "static" {
  current_key_id = "generation-1"
  current_key = "file:///run/credentials/trinium-openbao.service/seal-key"
}

audit "file" "trinium" {
  options {
    file_path = "/var/log/openbao/audit.jsonl"
    mode = "0600"
    log_raw = "false"
  }
}
