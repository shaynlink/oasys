use super::*;
use crate::config::Manifest;

/// Translates a file of a directory that holds `files`, checks that the manifest is valid, and
/// returns what it says.
fn translated(compose: &str, files: &[(&str, &str)], profiles: &[&str]) -> (Draft, Report) {
    let home = tempfile::tempdir().unwrap();
    let root = home.path().join("Shop_App");
    std::fs::create_dir(&root).unwrap();
    for (name, contents) in files {
        let path = root.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, contents).unwrap();
    }
    let dotenv = root.join(".env");
    let variables = if dotenv.exists() {
        read_env_file(&dotenv).unwrap()
    } else {
        Variables::new()
    };
    let mut value: Value = serde_yaml_ng::from_str(compose).unwrap();
    value.apply_merge().unwrap();
    let profiles = profiles.iter().map(ToString::to_string).collect::<Vec<_>>();
    let request = Request {
        compose: &root,
        manifest: &root,
        project: None,
        tld: "test",
        profiles: &profiles,
    };
    let (draft, report) = translate(&value, &variables, &request).unwrap();
    let hcl = draft.to_hcl();
    Manifest::from_hcl(&hcl)
        .and_then(|manifest| Ok(manifest.validate()?))
        .unwrap_or_else(|error| panic!("{error:#}\n{hcl}"));
    (draft, report)
}

fn app<'a>(draft: &'a Draft, name: &str) -> &'a App {
    draft.apps.iter().find(|app| app.name == name).unwrap()
}

#[test]
fn a_service_becomes_an_application() {
    let (draft, report) = translated(
        r#"
services:
  web:
    image: example/web:1
    entrypoint: /start
    command: serve --port 8080
    ports: ["3000:8080", "443:8443", "3001:9000/udp"]
    volumes: ["files:/data"]
    depends_on: [cache]
    user: "1000"
    healthcheck: { test: curl -f http://localhost:8080/health || exit 1 }
    deploy: { resources: { limits: { memory: 1536M, cpus: "0.5" } } }
  cache:
    image: redis:7
    ports: ["3000:6379", "8001:8001"]
  counter:
    image: redis:7
    command: redis-cli -h cache monitor
"#,
        &[],
        &[],
    );
    assert_eq!(draft.project, "shop-app");
    let web = app(&draft, "web");
    assert_eq!((web.port, web.ports.as_slice()), (Some(8080), &[8443][..]));
    assert_eq!(web.route.as_deref(), Some("web.shop-app.test"));
    assert_eq!(web.command, ["/start"]);
    assert_eq!(web.args, ["serve", "--port", "8080"]);
    assert_eq!(web.data.as_deref(), Some("/data"));
    assert_eq!(web.readiness, Some((None, "/health".into())));
    assert_eq!(web.memory.as_deref(), Some("1536Mi"));
    assert_eq!(web.cpu.as_deref(), Some("0.5"));
    // The first one that asks for a port of the Mac gets it.
    assert_eq!(
        draft.exposed,
        [("web".into(), 3000, 8080), ("cache".into(), 8001, 8001)]
    );
    let cache = app(&draft, "cache");
    assert_eq!((cache.port, &cache.route), (Some(6379), &None));
    for (service, part) in [
        ("web", "port 443"),
        ("web", "UDP"),
        ("web", "user"),
        ("web", "depends_on"),
        ("web", "démarre vide"),
        ("cache", "port 3000"),
        ("cache", "valkey"),
    ] {
        assert!(report.has(Kind::Note, service, part), "{part}\n{report}");
    }
    assert!(!report.has(Kind::Note, "counter", ""), "{report}");
}

#[test]
fn values_of_the_env_file_never_reach_the_manifest() {
    let (draft, report) = translated(
        r#"
services:
  api:
    image: example/api
    command: run --token ${TOKEN}
    env_file: [.env, extra.env]
    environment:
      TOKEN: ${TOKEN}
      URL: https://u:${TOKEN}@example.com
      NEEDED: ${NEEDED:?set it}
      MODE: ${MODE:-dev}
      EMPTY: ${UNKNOWN}
"#,
        &[
            (".env", "TOKEN=hidden\nONLY_THERE=hidden\nBOTH=hidden\n"),
            ("extra.env", "BOTH=hidden\n"),
        ],
        &[],
    );
    assert!(!draft.to_hcl().contains("hidden"));
    assert!(!report.to_string().contains("hidden"));
    let api = app(&draft, "api");
    let plain = [("EMPTY", ""), ("MODE", "dev")].map(|(k, v)| (k.into(), v.into()));
    assert_eq!(api.env, BTreeMap::from(plain));
    let secrets = draft.secrets.iter();
    let secrets = secrets.map(|s| (s.file.as_str(), s.keys.join(" ")));
    assert_eq!(
        secrets.collect::<Vec<_>>(),
        [
            (".env", "NEEDED ONLY_THERE TOKEN".into()),
            ("extra.env", "BOTH".into()),
            (".env.api", "URL".into()),
        ]
    );
    assert!(api.args.is_empty());
    for part in ["command", "ajoute NEEDED à .env", ".env.api"] {
        assert!(report.has(Kind::Todo, "api", part), "{part}\n{report}");
    }
}

const POSTGRES: &str = r#"
services:
  postgres:
    image: docker.io/library/postgres:16-alpine
    environment: { POSTGRES_USER: postgres }
    volumes: ["data:/var/lib/postgresql/data"]
  api:
    image: example/api
    environment:
      DATABASE_URL: postgres://postgres:x@postgres:5432/shop
      DB_USER: postgres
"#;

#[test]
fn postgres_joins_the_shared_server_when_nothing_changes_for_the_applications() {
    let (draft, _) = translated(POSTGRES, &[], &[]);
    assert!(draft.postgres);
    assert_eq!(draft.apps.len(), 1);
    assert!(!app(&draft, "api").env.contains_key("DATABASE_URL"));
    assert!(app(&draft, "api").env.contains_key("DB_USER"));

    let other = POSTGRES.replace("DB_USER: postgres", "PG_HOST: postgres");
    let script = POSTGRES.replace("[\"data", "[\"./sql:/docker-entrypoint-initdb.d\", \"data");
    let newer = POSTGRES.replace(":16-", ":18-");
    for (compose, part) in [
        (other, "PG_HOST"),
        (script, "script"),
        (newer, "PostgreSQL 17"),
    ] {
        let (draft, report) = translated(&compose, &[], &[]);
        assert!(!draft.postgres);
        assert_eq!(app(&draft, "postgres").port, None);
        assert!(app(&draft, "api").env.contains_key("DATABASE_URL"));
        assert!(report.has(Kind::Note, "postgres", part), "{report}");
    }
}

#[test]
fn sources_mounted_where_the_service_works_become_a_dev_block() {
    let (draft, report) = translated(
        r#"
services:
  web:
    image: node:24
    working_dir: /app
    command: node /app/server.js --root /application
    environment: { ROOT: /app }
    volumes: [".:/app", "/app/node_modules", "store:/root/.store"]
"#,
        &[("package.json", "{}"), ("packages/ui/package.json", "{}")],
        &[],
    );
    let web = app(&draft, "web");
    let dev = web.dev.as_ref().unwrap();
    assert_eq!(dev.sync, ".");
    assert_eq!(
        dev.run,
        ["node", "/workspace/server.js", "--root", "/application"]
    );
    assert_eq!(web.env["ROOT"], "/workspace");
    let caches = dev
        .caches
        .iter()
        .map(|(name, path)| (name.as_str(), path.as_str()));
    assert_eq!(
        caches.collect::<Vec<_>>(),
        [
            ("node-modules", "/workspace/node_modules"),
            ("root-store", "/root/.store"),
            (
                "packages-ui-node-modules",
                "/workspace/packages/ui/node_modules"
            ),
        ]
    );
    assert!(web.args.is_empty() && web.data.is_none());
    assert!(report.has(Kind::Note, "web", "oasys dev"));
}

#[test]
fn what_cannot_run_is_left_out_with_a_reason() {
    let (draft, report) = translated(
        r#"
services:
  my_api:
    build: { context: ., dockerfile: api/Dockerfile, args: { MODE: a b } }
    volumes: ["shared:/data", "./conf:/etc/api:ro"]
  web:
    image: example/web
    environment: { API: "http://my_api:80" }
    volumes: ["shared:/data"]
    depends_on: { seed: { condition: service_completed_successfully } }
  seed: { image: example/seed }
  once: { image: example/once, restart: "no" }
  none: { image: example/none, deploy: { replicas: 0 } }
  agent: { image: example/agent, volumes: ["/var/run/docker.sock:/var/run/docker.sock"] }
  host: { image: example/host, network_mode: host }
  admin: { image: example/admin, profiles: [tools] }
  debug: { image: example/debug, profiles: [debug] }
"#,
        &[],
        &["tools"],
    );
    let names = draft.apps.iter().map(|app| app.name.as_str());
    assert_eq!(names.collect::<Vec<_>>(), ["my-api", "web", "admin"]);
    assert_eq!(
        app(&draft, "my-api").image,
        "127.0.0.1:5050/shop-app/my-api:dev"
    );
    for service in ["seed", "once", "none", "agent", "host", "debug"] {
        assert!(
            report.has(Kind::Skipped, service, ""),
            "{service}\n{report}"
        );
    }
    for (service, part) in [
        ("my_api", "-f api/Dockerfile --build-arg 'MODE=a b' ."),
        ("my_api", "/etc/api"),
        ("my_api", "partagé avec web"),
        ("web", "remplace l'adresse my_api par my-api dans API"),
    ] {
        assert!(report.has(Kind::Todo, service, part), "{part}\n{report}");
    }
}

#[test]
fn an_address_is_told_from_a_name() {
    for (key, value) in [
        ("URL", "postgres://u:p@db:5432/x"),
        ("URL", "postgres://u:p@db/x"),
        ("URL", "http://db"),
        ("BROKERS", "one:1,db:9092"),
        ("DB_HOST", "db"),
        ("", "--redis.addr=db:6379"),
    ] {
        assert!(mentions(key, value, "db"), "{key}={value}");
    }
    for (key, value) in [
        ("USER", "db"),
        ("URL", "db://user@host/db"),
        ("URL", "http://my-db:80"),
        ("URL", "http://db.example.com/"),
        ("PATH", "/var/db:/x"),
    ] {
        assert!(!mentions(key, value, "db"), "{key}={value}");
    }
}

#[test]
fn small_conversions() {
    assert_eq!(identifier("My_App.2", 30), "my-app-2");
    assert_eq!(identifier("7", 30), "app-7");
    assert_eq!(identifier("abc-def", 4), "abc");
    for (raw, size) in [
        ("512m", "512Mi"),
        ("2G", "2Gi"),
        ("1.5gb", "1536Mi"),
        ("1048577", "2Mi"),
    ] {
        assert_eq!(memory(raw).unwrap(), size);
    }
    assert!(memory("lots").is_err());
    let page = |text: &str| local_page(text);
    assert_eq!(page("curl http://localhost"), Some((80, "/".into())));
    assert_eq!(
        page("fetch('http://127.0.0.1:87/a').then()"),
        Some((87, "/a".into()))
    );
    assert_eq!(page("pg_isready"), None);
    assert_eq!(
        repository("docker.io/library/postgres:17@sha256:0"),
        "postgres"
    );
    assert_eq!(
        repository("localhost:5000/postgres"),
        "localhost:5000/postgres"
    );
}
