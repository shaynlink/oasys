//! The manifest being written, as a person would lay it out.

use std::collections::BTreeMap;
use std::fmt::Write;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Draft {
    pub project: String,
    pub domain: String,
    /// Opened on the loopback of the Mac: application, port of the Mac, port of the application.
    pub exposed: Vec<(String, u16, u16)>,
    /// Uses the PostgreSQL server that Oasys shares between projects.
    pub postgres: bool,
    pub secrets: Vec<Secret>,
    pub apps: Vec<App>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Secret {
    pub name: String,
    /// Relative to the manifest.
    pub file: String,
    pub keys: Vec<String>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct App {
    pub name: String,
    pub image: String,
    pub port: Option<u16>,
    pub ports: Vec<u16>,
    pub replicas: Option<u32>,
    pub route: Option<String>,
    pub command: Vec<String>,
    pub args: Vec<String>,
    pub data: Option<String>,
    pub env_from: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub cpu: Option<String>,
    pub memory: Option<String>,
    /// Port and path of the page that says when the application can be used.
    pub readiness: Option<(Option<u16>, String)>,
    pub dev: Option<Dev>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Dev {
    pub sync: String,
    /// Directory of the machine by name.
    pub caches: Vec<(String, String)>,
    pub run: Vec<String>,
}

/// One block: its attributes, aligned, then the blocks inside it.
#[derive(Default)]
struct Block {
    attributes: Vec<(&'static str, String)>,
    blocks: Vec<(String, Block)>,
}

impl Block {
    fn set(&mut self, name: &'static str, value: impl Into<String>) {
        self.attributes.push((name, value.into()));
    }

    fn set_text(&mut self, name: &'static str, value: Option<&String>) {
        if let Some(value) = value {
            self.set(name, quoted(value));
        }
    }

    fn set_list(&mut self, name: &'static str, values: &[String]) {
        if !values.is_empty() {
            self.set(name, list(values.iter().map(|value| quoted(value))));
        }
    }

    fn write(&self, header: &str, indent: usize, out: &mut String) {
        let margin = " ".repeat(indent);
        let _ = writeln!(out, "{margin}{header} {{");
        // As `terraform fmt`: only attributes that follow each other on one line are aligned.
        for group in self
            .attributes
            .chunk_by(|a, b| !a.1.contains('\n') && !b.1.contains('\n'))
        {
            let width = group.iter().map(|(name, _)| name.len()).max().unwrap_or(0);
            for (name, value) in group {
                let value = value.replace('\n', &format!("\n{margin}  "));
                let _ = writeln!(out, "{margin}  {name:width$} = {value}");
            }
        }
        for (index, (header, block)) in self.blocks.iter().enumerate() {
            if index > 0 || !self.attributes.is_empty() {
                out.push('\n');
            }
            block.write(header, indent + 2, out);
        }
        let _ = writeln!(out, "{margin}}}");
    }
}

/// Longest list kept on one line.
const LINE: usize = 72;

fn list(values: impl Iterator<Item = String>) -> String {
    let values = values.collect::<Vec<_>>();
    let line = format!("[{}]", values.join(", "));
    if line.len() <= LINE {
        return line;
    }
    let lines = values.iter().map(|value| format!("  {value},\n"));
    format!("[\n{}]", lines.collect::<String>())
}

/// An HCL string that means `value` itself: neither its quotes nor its `${` are interpreted.
fn quoted(value: &str) -> String {
    let mut out = String::from("\"");
    let mut characters = value.chars().peekable();
    while let Some(c) = characters.next() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '$' | '%' if characters.peek() == Some(&'{') => {
                out.push(c);
                out.push(c);
            }
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn is_plain_key(key: &str) -> bool {
    key.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

impl Draft {
    pub fn to_hcl(&self) -> String {
        let mut blocks = Vec::new();

        let mut project = Block::default();
        project.set("environment", quoted("dev"));
        project.set("engine", quoted("native"));
        project.set("domain", quoted(&self.domain));
        blocks.push((format!("project {}", quoted(&self.project)), project));

        // Compose opens the Internet to everyone.
        let mut network = Block::default();
        network.set("mode", quoted("local"));
        network.set("egress", quoted("allow-all"));
        if !self.exposed.is_empty() {
            let mut local = Block::default();
            local.set("enabled", "true");
            let ports = self.exposed.iter().map(|(app, host, target)| {
                let app = quoted(app);
                format!("  {{ service = {app}, host_port = {host}, target_port = {target} }},\n")
            });
            local.set("expose_ports", format!("[\n{}]", ports.collect::<String>()));
            network.blocks.push(("local".into(), local));
        }
        blocks.push(("network".into(), network));

        if self.postgres {
            let mut postgres = Block::default();
            postgres.set("enabled", "true");
            blocks.push(("postgres \"main\"".into(), postgres));
        }
        for secret in &self.secrets {
            let mut block = Block::default();
            block.set("from_env_file", quoted(&secret.file));
            block.set_list("keys", &secret.keys);
            blocks.push((format!("secret {}", quoted(&secret.name)), block));
        }
        for app in &self.apps {
            blocks.push((format!("app {}", quoted(&app.name)), app.block()));
        }

        let mut out = String::new();
        for (index, (header, block)) in blocks.iter().enumerate() {
            if index > 0 {
                out.push('\n');
            }
            block.write(header, 0, &mut out);
        }
        out
    }
}

impl App {
    fn block(&self) -> Block {
        let mut block = Block::default();
        block.set("image", quoted(&self.image));
        if let Some(port) = self.port {
            block.set("port", port.to_string());
        }
        if !self.ports.is_empty() {
            block.set("ports", list(self.ports.iter().map(u16::to_string)));
        }
        if let Some(replicas) = self.replicas {
            block.set("replicas", replicas.to_string());
        }
        block.set_text("route", self.route.as_ref());
        block.set_list("command", &self.command);
        block.set_list("args", &self.args);
        block.set_text("data", self.data.as_ref());
        block.set_list("env_from", &self.env_from);
        if !self.env.is_empty() {
            let names = self.env.keys().map(|key| {
                if is_plain_key(key) {
                    key.clone()
                } else {
                    quoted(key)
                }
            });
            let names = names.collect::<Vec<_>>();
            let width = names.iter().map(String::len).max().unwrap_or(0);
            let lines = names
                .iter()
                .zip(self.env.values())
                .map(|(name, value)| format!("  {name:width$} = {}\n", quoted(value)));
            block.set("env", format!("{{\n{}}}", lines.collect::<String>()));
        }
        if self.cpu.is_some() || self.memory.is_some() {
            let mut resources = Block::default();
            resources.set_text("cpu", self.cpu.as_ref());
            resources.set_text("memory", self.memory.as_ref());
            block.blocks.push(("resources".into(), resources));
        }
        if let Some((port, path)) = &self.readiness {
            let mut readiness = Block::default();
            readiness.set("path", quoted(path));
            if let Some(port) = port {
                readiness.set("port", port.to_string());
            }
            block.blocks.push(("readiness".into(), readiness));
        }
        if let Some(dev) = &self.dev {
            let mut section = Block::default();
            section.set("sync", quoted(&dev.sync));
            if !dev.caches.is_empty() {
                let caches = dev.caches.iter().map(|(name, path)| {
                    let (name, path) = (quoted(name), quoted(path));
                    format!("  {{ name = {name}, mount_path = {path} }},\n")
                });
                section.set("caches", format!("[\n{}]", caches.collect::<String>()));
            }
            section.set_list("run", &dev.run);
            block.blocks.push(("dev".into(), section));
        }
        block
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Manifest;

    #[test]
    fn values_survive_the_trip_through_hcl() {
        let values = [
            "plain",
            "\"quotes\" and \\ backslash",
            "${NOT_HCL} $${NEITHER} %{ if } $x 100%",
            "two\nlines\tand a tab\r",
            "é\u{1}",
            "",
        ];
        let app = App {
            name: "web".into(),
            image: "nginx".into(),
            args: values.map(String::from).to_vec(),
            env: BTreeMap::from([
                ("PLAIN".into(), values[2].into()),
                ("with.dot".into(), values[1].into()),
            ]),
            ..App::default()
        };
        let draft = Draft {
            project: "demo".into(),
            domain: "demo.test".into(),
            apps: vec![app],
            ..Draft::default()
        };
        let hcl = draft.to_hcl();
        let manifest = Manifest::from_hcl(&hcl).unwrap();
        manifest.validate().unwrap();
        assert_eq!(manifest.workloads[0].args, values, "{hcl}");
        assert_eq!(manifest.workloads[0].env, draft.apps[0].env, "{hcl}");
        assert_eq!(manifest.workloads[0].port, 0);
    }
}
