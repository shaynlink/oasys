//! Turns what a manifest says of a machine into what it means on the Mac: its directories, its ports
//! and the addresses of the other applications. The same manifest then runs on both.

use std::collections::BTreeMap;

/// Names of the application itself in an address.
const ITSELF: [&str; 3] = ["localhost", "127.0.0.1", "0.0.0.0"];

pub struct Wording {
    /// Directories and `host:port` addresses, the longest first.
    names: Vec<(String, String)>,
    /// Ports of the application.
    ports: BTreeMap<u16, u16>,
}

fn in_word(character: char) -> bool {
    character.is_alphanumeric() || matches!(character, '_' | '-' | '.')
}

/// Whether a word ends where this text starts. A dot only goes on with a word that follows it.
fn ends_before(after: &str) -> bool {
    let mut characters = after.chars();
    match characters.next() {
        Some('.') => !characters.next().is_some_and(char::is_alphanumeric),
        Some(next) => !in_word(next),
        None => true,
    }
}

/// Whether a path that starts after this text is an absolute one.
fn starts_path(before: &str) -> bool {
    before
        .chars()
        .next_back()
        .is_none_or(|last| last.is_whitespace() || "\"'`=:,;(<>|&[{!".contains(last))
}

/// Whether a number that starts after this text may be a port of the application, rather than the
/// one of another host.
fn starts_port(before: &str) -> bool {
    let Some(host) = before.strip_suffix(':') else {
        return !before.ends_with(|last| in_word(last) || last == '/');
    };
    let host = &host[host.trim_end_matches(in_word).len()..];
    before.ends_with("]:") || host.is_empty() || ITSELF.contains(&host)
}

impl Wording {
    pub fn new(
        names: impl IntoIterator<Item = (String, String)>,
        ports: BTreeMap<u16, u16>,
    ) -> Self {
        let mut names = names.into_iter().collect::<Vec<_>>();
        names.sort_by_key(|(name, _)| std::cmp::Reverse(name.len()));
        Self { names, ports }
    }

    pub fn translate(&self, text: &str) -> String {
        let mut translated = String::with_capacity(text.len());
        let mut start = 0;
        while let Some(first) = text[start..].chars().next() {
            let (before, rest) = text.split_at(start);
            if let Some((length, word)) = self.word(before, rest) {
                translated.push_str(&word);
                start += length;
            } else {
                translated.push(first);
                start += first.len_utf8();
            }
        }
        translated
    }

    /// What replaces the start of `rest`, and the length of what it replaces.
    fn word(&self, before: &str, rest: &str) -> Option<(usize, String)> {
        let name = self.names.iter().find(|(name, _)| {
            let starts = if name.starts_with('/') {
                starts_path(before)
            } else {
                !before.ends_with(in_word)
            };
            starts && rest.strip_prefix(name.as_str()).is_some_and(ends_before)
        });
        if let Some((name, word)) = name {
            return Some((name.len(), word.clone()));
        }
        let length = rest
            .find(|character: char| !character.is_ascii_digit())
            .unwrap_or(rest.len());
        let port = self.ports.get(&rest[..length].parse().ok()?)?;
        (starts_port(before) && ends_before(&rest[length..])).then(|| (length, port.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wording() -> Wording {
        let names = [
            ("/cache", "/mac/cache"),
            ("/workspace", "/mac/sources"),
            ("/workspace/web/node_modules", "/mac/modules"),
            ("web:5173", "127.0.0.1:50001"),
            ("db.shared.svc:5432", "127.0.0.1:50002"),
        ];
        Wording::new(
            names.map(|(name, word)| (name.to_string(), word.to_string())),
            BTreeMap::from([(8080, 50080), (8081, 50081)]),
        )
    }

    #[test]
    fn directories_addresses_and_ports_are_translated() {
        for (text, expected) in [
            ("/cache/target", "/mac/cache/target"),
            ("cd /workspace && ls", "cd /mac/sources && ls"),
            ("PATH=/cache/bin:/bin", "PATH=/mac/cache/bin:/bin"),
            ("'/workspace/web/node_modules'", "'/mac/modules'"),
            (
                "/workspace/web/node_modules2",
                "/mac/sources/web/node_modules2",
            ),
            ("http://web:5173/a", "http://127.0.0.1:50001/a"),
            (
                "postgres://me:pw@db.shared.svc:5432/me?x=1",
                "postgres://me:pw@127.0.0.1:50002/me?x=1",
            ),
            ("8080", "50080"),
            ("--port 8080 --admin=8081", "--port 50080 --admin=50081"),
            ("0.0.0.0:8080", "0.0.0.0:50080"),
            ("[::]:8080 :8081", "[::]:50080 :50081"),
            ("http://localhost:8080.", "http://localhost:50080."),
        ] {
            assert_eq!(wording().translate(text), expected);
        }
    }

    #[test]
    fn what_only_looks_alike_is_left_alone() {
        for text in [
            "/var/cache",
            "$HOME/cache ${X}/cache ./cache",
            "/cache-old /cached /cache.d",
            "https://workspace/a",
            "18080 8080x 8080.5 v8080 1-8080",
            "https://example.com:8080/",
            "other-web:5173 web:51730",
            "été/cache",
        ] {
            assert_eq!(wording().translate(text), text);
        }
    }
}
