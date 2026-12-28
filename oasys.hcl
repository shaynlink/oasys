# The GitHub Actions runner of this repository, on the Mac that runs Oasys: `oasys apply`.
# `.env` holds the keys of the GitHub App, the private one on a single line with `\n`.
project "oasys" {
  environment = "ci"
  domain      = "ci.oasys"
  engine      = "native"
}

network {
  mode   = "local"
  egress = "allow-all"
}

secret "github" {
  from_env_file = ".env"
  keys = [
    "github_app_id",
    "github_app_installation_id",
    "github_app_private_key",
  ]
}

runner "oasys-ci" {
  github_url = "https://github.com/shaynlink/oasys"
  secret     = "github"
  mode       = "linux-dind"
  max        = 2
}
