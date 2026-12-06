# Bootstrap stays Shamir. hardening::render_transit_openbao_config appends the gated seal block.
# Transit tokens arrive through systemd LoadCredential and BAO_TOKEN, never this file or cloud-init.
# Server TLS keys arrive only over verified SSH.
ui = true
disable_mlock = true
api_addr = @@API_ADDR@@
cluster_addr = @@CLUSTER_ADDR@@

storage "raft" {
  path = "/var/lib/openbao/raft"
  node_id = @@NODE_ID@@
}

listener "tcp" {
  address = @@LISTEN_ADDR@@
  cluster_address = @@CLUSTER_LISTEN_ADDR@@
  tls_disable = false
  tls_min_version = "tls12"
  tls_cert_file = "/etc/openbao/tls/server.crt"
  tls_key_file = "/etc/openbao/tls/server.key"
}

telemetry {
  disable_hostname = true
}
