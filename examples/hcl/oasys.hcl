project "disblock" {
  environment = "dev"
  domain      = "disblock.oasys"
}

network {
  mode   = "strict"
  egress = "dns-only"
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

app "api" {
  image  = "127.0.0.1:5050/disblock/api:dev"
  port   = 8080
  routes = ["api.disblock.oasys"]
}

app "web" {
  image  = "127.0.0.1:5050/disblock/web:dev"
  port   = 3000
  routes = ["disblock.oasys"]
}
