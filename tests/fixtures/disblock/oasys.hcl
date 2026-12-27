# Full local Disblock stack. `oasys dev --file oasys.hcl` owns source sync,
# writable build caches, rebuilds, migrations, readiness and routing.
project "disblock" {
  environment = "dev"
  engine      = "kubernetes"
  domain      = "disblock.oasys"
  tls         = true
}

network {
  mode   = "local"
  egress = "allow-all"

  local {
    enabled         = true
    vmnet_internal  = true
    expose_ports = [
      { service = "api", host_port = 18080, target_port = 8080 },
      # Private admin API: Oasys binds this to 127.0.0.1 only.
      { service = "api", host_port = 18081, target_port = 8081 },
      { service = "web", host_port = 15173, target_port = 5173 },
    ]
  }
}

postgres "main" {
  enabled          = true
  connection_limit = 25
}

secret "app" {
  from_env_file = ".env"
  keys          = ["DISCORD_CLIENT_ID", "DISCORD_CLIENT_SECRET"]
  generate      = ["ENCRYPTION_KEY"]
}

app "api" {
  image    = "docker.io/library/rust:1.98-slim-bookworm"
  port     = 8080
  ports    = [8081]
  env_from = ["secret.app"]
  env = {
    PUBLIC_URL            = "https://disblock.oasys"
    WEBHOOK_URL           = "https://hooks.disblock.oasys"
    PORT                  = "8080"
    ADMIN_PORT            = "8081"
    RUST_LOG              = "info,disblock_server=debug"
    SSL_CERT_FILE         = "/etc/ssl/certs/ca-certificates.crt"
    CARGO_HOME            = "/cache/cargo"
    CARGO_TARGET_DIR      = "/cache/target"
    CARGO_PROFILE_DEV_DEBUG = "line-tables-only"
    RUST_BACKTRACE        = "1"
    SQLX_OFFLINE          = "true"
  }

  resources {
    requests {
      cpu    = "500m"
      memory = "1Gi"
    }
    limits {
      cpu    = "6"
      memory = "6Gi"
    }
  }

  # Discord must never have two simultaneous consumers for one interaction.
  strategy {
    max_surge       = 0
    max_unavailable = 1
  }

  readiness {
    path = "/api/health"
  }

  dev {
    sync  = "."
    watch = ["Cargo.toml", "Cargo.lock", "discord-capabilities.json", "crates", "migrations", ".sqlx"]
    caches = [
      { name = "build", mount_path = "/cache" },
    ]
    build = [
      "bash", "-lc",
      "host=\"$(rustc --print host-tuple)\"; cargo fetch --locked --target \"$host\" && cargo build --locked -p disblock-server && install -m 755 /cache/target/debug/disblock-server /cache/disblock-server",
    ]
    migrate = ["bash", "-lc", "MIGRATION_DATABASE_URL=\"$DATABASE_URL\" /cache/disblock-server migrate"]
    run     = ["/cache/disblock-server"]
  }
}

# These endpoints deliberately use hosts separate from the web UI. Oasys keeps
# their request bodies streaming end-to-end, so Discord signatures remain valid.
router "discord-webhooks" {
  kind    = "webhook"
  host    = "hooks.disblock.oasys"
  service = "api"
  path    = "/"
}

router "discord-interactions" {
  kind    = "interaction"
  host    = "interactions.disblock.oasys"
  service = "api"
  path    = "/interactions"
}

# Deliberately opt-in: this creates a temporary public trycloudflare.com URL
# only for Discord delivery endpoints, never the browser application or admin.
tunnel "discord" {
  provider = "cloudflare"
  routers  = ["discord-webhooks", "discord-interactions"]
}

app "web" {
  image  = "docker.io/library/node:26-bookworm-slim"
  port   = 5173
  route  = "disblock.oasys"
  env = {
    API_ORIGIN                            = "http://api:8080"
    CHOKIDAR_USEPOLLING                   = "1"
    __VITE_ADDITIONAL_SERVER_ALLOWED_HOSTS = "disblock.oasys"
    npm_config_store_dir                  = "/cache/pnpm-store"
  }

  resources {
    requests {
      cpu    = "250m"
      memory = "512Mi"
    }
    limits {
      cpu    = "4"
      memory = "3Gi"
    }
  }

  readiness {
    path = "/"
  }

  dev {
    sync  = "."
    watch = ["web"]
    caches = [
      { name = "packages", mount_path = "/workspace/web/node_modules" },
      { name = "pnpm", mount_path = "/cache" },
    ]
    install = [
      "bash", "-lc",
      "cd /workspace/web && npm install --global --no-fund --no-audit \"pnpm@$(node -p 'require(\"./package.json\").devEngines.packageManager.version')\" && pnpm install --frozen-lockfile",
    ]
    run = ["bash", "-lc", "cd /workspace/web && pnpm exec vp dev --host 0.0.0.0 --port 5173 --strictPort"]
  }
}
