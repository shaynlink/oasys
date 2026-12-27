# Every block `oasys.hcl` accepts, except `secret`, `router` and `tunnel` (see README.md).
# Same project as ../oasys.yaml.
project "disblock" {
  environment = "dev"
  engine      = "kubernetes"
  domain      = "disblock.oasys"
  tls         = true
}

network {
  # "strict", "inter-namespaces" or "local"
  mode   = "strict"
  egress = "dns-only"

  # Explicit exceptions, also honoured in strict mode.
  inter_namespaces = [
    { namespace = "oasys-platform", direction = "egress", ports = [5432, 6379] },
  ]

  local {
    enabled        = true
    vmnet_internal = true
    expose_ports = [
      { service = "api", host_port = 8443, target_port = 8080 },
    ]
  }
}

postgres "main" {
  enabled          = true
  connection_limit = 25
  extensions       = ["uuid-ossp", "pgcrypto"]
}

valkey "main" {
  enabled            = true
  read_only          = false
  allow_keys_command = false
}

nats "main" {
  enabled        = true
  subject_prefix = "disblock.dev"
}

kafka "main" {
  enabled      = true
  topic_prefix = "disblock.dev"
}

dapr "main" {
  enabled = true
}

openfeature "main" {
  enabled = true
}

cache {
  oci_registry = true
  ecosystems   = ["node", "rust", "python", "go"]
}

app "api" {
  image  = "127.0.0.1:5050/disblock/api:dev"
  port   = 8080
  routes = ["api.disblock.oasys"]

  # Only for an application that exposes Prometheus metrics.
  metrics {
    path     = "/metrics"
    profiles = true
  }
}

app "web" {
  image  = "127.0.0.1:5050/disblock/web:dev"
  port   = 3000
  routes = ["disblock.oasys"]
}

# Auto-scaled GitHub Actions runners. You create the `github-app` Secret in the project's
# namespace; Oasys only references it. On a public repository, require approval for workflows
# from forks (Settings > Actions). The native engine reads a `secret` block of that name instead,
# and only runs the linux-dind mode.
runner "oasys-linux" {
  github_url = "https://github.com/disblock/app"
  secret     = "github-app"
  mode       = "linux-dind"
  max        = 4
}

runner "oasys-macos" {
  github_url = "https://github.com/disblock/app"
  secret     = "github-app"
  mode       = "macos"
  image      = "ghcr.io/cirruslabs/macos-tahoe-base:latest"
  max        = 2
}
