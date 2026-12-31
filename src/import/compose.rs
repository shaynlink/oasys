//! Reads the services of a Compose file, whichever of its many notations they use.

use super::variables::{Expanded, Variables, expand};
use anyhow::{Context, Result, bail};
use serde_yaml_ng::{Mapping, Value};
use std::collections::BTreeMap;

/// A mapping of the file, whose texts still have their variables.
#[derive(Clone, Copy)]
pub struct Section<'a> {
    mapping: Option<&'a Mapping>,
    variables: &'a Variables,
}

/// A port of a service, and the one of the Mac that leads to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Port {
    pub target: u16,
    pub published: Option<u16>,
    pub udp: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// A disk that Docker manages, by name.
    Named(String),
    /// A disk without a name, lost with its container.
    Anonymous,
    /// A file or a directory of the Mac.
    Path(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Volume {
    pub source: Source,
    pub target: String,
}

/// `!reset` and `!override` only make sense between several files.
fn untagged(value: &Value) -> &Value {
    match value {
        Value::Tagged(tagged) => untagged(&tagged.value),
        value => value,
    }
}

fn scalar(value: &Value) -> Option<String> {
    match untagged(value) {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        Value::Bool(flag) => Some(flag.to_string()),
        _ => None,
    }
}

impl<'a> Section<'a> {
    pub fn new(value: &'a Value, variables: &'a Variables) -> Self {
        Self {
            mapping: untagged(value).as_mapping(),
            variables,
        }
    }

    pub fn get(&self, key: &str) -> Option<&'a Value> {
        let value = untagged(self.mapping?.get(key)?);
        (!value.is_null()).then_some(value)
    }

    pub fn section(&self, key: &str) -> Self {
        Self {
            mapping: self.get(key).and_then(Value::as_mapping),
            variables: self.variables,
        }
    }

    pub fn entries(&self) -> impl Iterator<Item = (String, &'a Value)> + use<'a> {
        self.mapping
            .into_iter()
            .flatten()
            .filter_map(|(key, value)| Some((scalar(key)?, untagged(value))))
    }

    pub fn expanded(&self, value: &Value) -> Option<Expanded> {
        Some(expand(&scalar(value)?, self.variables))
    }

    pub fn text(&self, key: &str) -> Option<String> {
        Some(self.expanded(self.get(key)?)?.text)
    }

    pub fn flag(&self, key: &str) -> bool {
        self.text(key).is_some_and(|text| text == "true")
    }

    /// A list, or the only element it would have.
    pub fn list(&self, key: &str) -> Vec<&'a Value> {
        match self.get(key) {
            Some(Value::Sequence(values)) => values.iter().map(untagged).collect(),
            Some(value) => vec![value],
            None => Vec::new(),
        }
    }

    pub fn texts(&self, key: &str) -> Vec<String> {
        let values = self.list(key).into_iter();
        values
            .filter_map(|value| Some(self.expanded(value)?.text))
            .collect()
    }

    /// Names given as a list or as the keys of a mapping, with what the mapping says of each.
    pub fn names(&self, key: &str) -> Vec<(String, Self)> {
        match self.get(key) {
            Some(Value::Mapping(_)) => self
                .section(key)
                .entries()
                .map(|(name, value)| (name, Self::new(value, self.variables)))
                .collect(),
            _ => {
                let nothing = Self {
                    mapping: None,
                    variables: self.variables,
                };
                let names = self.texts(key).into_iter();
                names.map(|name| (name, nothing)).collect()
            }
        }
    }

    /// Variables as written, given as `KEY=value` or as a mapping. One without a value takes that of
    /// `.env`.
    pub fn assignments(&self, name: &str) -> BTreeMap<String, String> {
        let itself = |key: &str| format!("${{{key}}}");
        match self.get(name) {
            Some(Value::Mapping(_)) => self
                .section(name)
                .entries()
                .map(|(key, value)| {
                    let value = scalar(value).unwrap_or_else(|| itself(&key));
                    (key, value)
                })
                .collect(),
            _ => self
                .list(name)
                .into_iter()
                .filter_map(scalar)
                .map(|entry| match entry.split_once('=') {
                    Some((key, value)) => (key.to_string(), value.to_string()),
                    None => (entry.clone(), itself(&entry)),
                })
                .collect(),
        }
    }

    /// A command, given as a list or as one line whose quotes group words.
    pub fn command(&self, key: &str) -> Result<Vec<Expanded>> {
        match self.get(key) {
            Some(Value::Sequence(values)) => Ok(values
                .iter()
                .filter_map(|value| self.expanded(value))
                .collect()),
            Some(value) => {
                let line = scalar(value).with_context(|| format!("{key} illisible"))?;
                let words = words(&line).with_context(|| format!("{key} illisible"))?;
                Ok(words
                    .iter()
                    .map(|word| expand(word, self.variables))
                    .collect())
            }
            None => Ok(Vec::new()),
        }
    }

    pub fn ports(&self) -> Result<Vec<Port>> {
        let mut ports = Vec::new();
        for value in self.list("ports") {
            if value.is_mapping() {
                let port = Self::new(value, self.variables);
                let target = port.text("target").context("port sans target")?;
                let udp = port.text("protocol").is_some_and(|p| p == "udp");
                add_ports(&mut ports, port.text("published").as_deref(), &target, udp)?;
                continue;
            }
            let text = self.expanded(value).context("port illisible")?.text;
            let (text, udp) = match text.split_once('/') {
                Some((ports, protocol)) => (ports, protocol == "udp"),
                None => (text.as_str(), false),
            };
            let mut parts = text.rsplitn(3, ':');
            let target = parts.next().unwrap_or_default();
            add_ports(&mut ports, parts.next(), target, udp)?;
        }
        for exposed in self.texts("expose") {
            let (target, protocol) = exposed.split_once('/').unwrap_or((&exposed, "tcp"));
            add_ports(&mut ports, None, target, protocol == "udp")?;
        }
        Ok(ports)
    }

    pub fn volumes(&self) -> Result<Vec<Volume>> {
        let mut volumes = Vec::new();
        for value in self.list("volumes") {
            let (kind, source, target) = if value.is_mapping() {
                let volume = Self::new(value, self.variables);
                (
                    volume.text("type"),
                    volume.text("source"),
                    volume.text("target").context("volume sans target")?,
                )
            } else {
                let text = self.expanded(value).context("volume illisible")?.text;
                match text.split_once(':') {
                    Some((source, rest)) => {
                        let target = rest.split(':').next().unwrap_or_default();
                        (None, Some(source.to_string()), target.to_string())
                    }
                    None => (None, None, text),
                }
            };
            if kind.as_deref() == Some("tmpfs") {
                continue;
            }
            let source = match source.filter(|source| !source.is_empty()) {
                None => Source::Anonymous,
                Some(path) if path.starts_with(['.', '/', '~']) => Source::Path(path),
                Some(path) if kind.as_deref() == Some("bind") => Source::Path(path),
                Some(name) => Source::Named(name),
            };
            volumes.push(Volume { source, target });
        }
        Ok(volumes)
    }
}

/// One port, or as many as `3000-3005` counts.
fn add_ports(
    ports: &mut Vec<Port>,
    published: Option<&str>,
    target: &str,
    udp: bool,
) -> Result<()> {
    let range = |text: &str| -> Result<std::ops::RangeInclusive<u16>> {
        let (first, last) = text.split_once('-').unwrap_or((text, text));
        let number = |text: &str| {
            text.trim()
                .parse::<u16>()
                .ok()
                .filter(|port| *port > 0)
                .with_context(|| format!("port invalide : {text:?}"))
        };
        Ok(number(first)?..=number(last)?)
    };
    let targets = range(target)?;
    let published = match published.filter(|published| !published.is_empty()) {
        Some(published) => {
            let published = range(published)?;
            // `8000-8010:80` takes the first free one.
            if targets.len() > 1 && published.len() != targets.len() {
                bail!("plages de ports de tailles différentes : {published:?} et {targets:?}");
            }
            Some(published)
        }
        None => None,
    };
    for (index, target) in targets.enumerate() {
        let port = Port {
            target,
            published: published.clone().and_then(|mut range| range.nth(index)),
            udp,
        };
        match ports
            .iter_mut()
            .find(|known| known.target == target && known.udp == udp)
        {
            Some(known) if known.published.is_none() => known.published = port.published,
            Some(known) if port.published.is_none() || known.published == port.published => {}
            _ => ports.push(port),
        }
    }
    Ok(())
}

/// Splits a line as a shell would, without running anything.
fn words(line: &str) -> Result<Vec<String>> {
    let mut words = Vec::new();
    let mut word: Option<String> = None;
    let mut quote = None;
    let mut characters = line.chars().peekable();
    while let Some(c) = characters.next() {
        match (quote, c) {
            (Some(open), c) if c == open => quote = None,
            (Some('"'), '\\') if matches!(characters.peek(), Some('"' | '\\')) => {
                word.get_or_insert_default().extend(characters.next());
            }
            (Some(_), c) => word.get_or_insert_default().push(c),
            (None, '\'' | '"') => {
                quote = Some(c);
                word.get_or_insert_default();
            }
            (None, '\\') => word.get_or_insert_default().extend(characters.next()),
            (None, c) if c.is_whitespace() => words.extend(word.take()),
            (None, c) => word.get_or_insert_default().push(c),
        }
    }
    if quote.is_some() {
        bail!("guillemet non fermé");
    }
    words.extend(word);
    Ok(words)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with<T>(yaml: &str, read: impl FnOnce(Section) -> T) -> T {
        let value = serde_yaml_ng::from_str(yaml).unwrap();
        let variables = Variables::from([("PORT".to_string(), "4000".to_string())]);
        read(Section::new(&value, &variables))
    }

    #[test]
    fn ports_have_many_notations() {
        let yaml = r#"
ports:
  - 3000
  - "8001:80"
  - "127.0.0.1:${PORT}:4000"
  - "[::1]:5001:5000"
  - "6831:6831/udp"
  - "7000-7001:8000-8001"
  - { target: 9000, published: "9001" }
expose: ["3000", 9100]
"#;
        let ports = with(yaml, |section| section.ports().unwrap());
        let ports = ports.iter().map(|p| (p.target, p.published, p.udp));
        assert_eq!(
            ports.collect::<Vec<_>>(),
            [
                (3000, None, false),
                (80, Some(8001), false),
                (4000, Some(4000), false),
                (5000, Some(5001), false),
                (6831, Some(6831), true),
                (8000, Some(7000), false),
                (8001, Some(7001), false),
                (9000, Some(9001), false),
                (9100, None, false),
            ]
        );
        for wrong in [
            "ports: [\"x:80\"]",
            "ports: [\"1-3:1-2\"]",
            "ports: [\"0\"]",
        ] {
            assert!(with(wrong, |section| section.ports()).is_err(), "{wrong}");
        }
    }

    #[test]
    fn volumes_tell_disks_from_paths() {
        let yaml = r#"
volumes:
  - data:/var/lib/data
  - ./src:/app:ro
  - ~/x:/x
  - /app/node_modules
  - { type: bind, source: src, target: /src }
  - { type: tmpfs, target: /tmp }
"#;
        let volumes = with(yaml, |section| section.volumes().unwrap());
        let path = |path: &str| Source::Path(path.into());
        let found = volumes
            .iter()
            .map(|v| (v.source.clone(), v.target.as_str()));
        assert_eq!(
            found.collect::<Vec<_>>(),
            [
                (Source::Named("data".into()), "/var/lib/data"),
                (path("./src"), "/app"),
                (path("~/x"), "/x"),
                (Source::Anonymous, "/app/node_modules"),
                (path("src"), "/src"),
            ]
        );
    }

    #[test]
    fn commands_are_split_like_a_shell_would() {
        assert_eq!(
            words(r#"sh -c "a && \"b\" 'c'"  'd "e"' f\ g ''"#).unwrap(),
            ["sh", "-c", "a && \"b\" 'c'", "d \"e\"", "f g", ""]
        );
        assert!(words("sh -c 'open").is_err());
        let command = with("command: run --port ${PORT} $$HOME", |section| {
            section.command("command").unwrap()
        });
        let texts = command.iter().map(|word| word.text.as_str());
        assert_eq!(
            texts.collect::<Vec<_>>(),
            ["run", "--port", "4000", "$HOME"]
        );
    }

    #[test]
    fn environments_have_two_notations() {
        let expected = BTreeMap::from(
            [("A", "1"), ("B", "x=y"), ("C", "${C}")].map(|(k, v)| (k.into(), v.into())),
        );
        for yaml in [
            "environment: [\"A=1\", \"B=x=y\", C]",
            "environment: { A: 1, B: x=y, C: }",
        ] {
            assert_eq!(
                with(yaml, |section| section.assignments("environment")),
                expected
            );
        }
    }
}
