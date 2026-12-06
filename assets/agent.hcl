pid_file = "/run/xenkeep/agent.pid"
exit_after_auth = false
vault {
  address = @@BACKEND_ADDR@@
  ca_cert = "/etc/xenkeep/backend-ca.pem"
  tls_skip_verify = false
}
auto_auth {
  method "approle" {
    mount_path = "auth/approle"
    config = {
      role_id_file_path = "/var/lib/xenkeep/role-id"
      secret_id_file_path = "/var/lib/xenkeep/secret-id"
      remove_secret_id_file_after_reading = false
    }
  }
  sink "file" {
    config = {
      path = "/run/xenkeep/token"
      mode = 0600
    }
  }
}
template_config {
  static_secret_render_interval = "30s"
  exit_on_retry_failure = true
}
@@TEMPLATES@@
