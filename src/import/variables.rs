//! Variables of a Compose file, replaced as Compose does, but for the environment of the shell: the
//! same files always give the same manifest.

use std::collections::BTreeMap;

/// Values of the `.env` file next to the Compose file.
pub type Variables = BTreeMap<String, String>;

/// A text once its variables are replaced, and where their values come from.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Expanded {
    pub text: String,
    /// Those read in `.env`: their values must not leave it.
    pub private: Vec<String>,
    /// Those that Compose refuses to do without, and that nothing sets.
    pub missing: Vec<String>,
    /// Those that nothing sets, which Compose replaces with nothing.
    pub empty: Vec<String>,
}

impl Expanded {
    /// Whether the text can be copied anywhere.
    pub fn is_public(&self) -> bool {
        self.private.is_empty() && self.missing.is_empty()
    }

    fn append(&mut self, other: Self) {
        self.text.push_str(&other.text);
        self.private.extend(other.private);
        self.missing.extend(other.missing);
        self.empty.extend(other.empty);
    }
}

/// The only variable a text is made of, if it is: `${NAME}`, `$NAME` or `${NAME:-default}`.
pub fn sole_variable(raw: &str) -> Option<&str> {
    let after = raw.strip_prefix('$')?;
    let inside = match after.strip_prefix('{') {
        Some(rest) => {
            let end = closing_brace(rest)?;
            if end + 1 != rest.len() {
                return None;
            }
            &rest[..end]
        }
        None => after,
    };
    let (name, rest) = split_name(inside);
    let whole = !name.is_empty() && (rest.is_empty() || after.starts_with('{'));
    whole.then_some(name)
}

pub fn expand(raw: &str, variables: &Variables) -> Expanded {
    let mut expanded = Expanded::default();
    let mut rest = raw;
    while let Some(dollar) = rest.find('$') {
        expanded.text.push_str(&rest[..dollar]);
        let after = &rest[dollar + 1..];
        rest = if let Some(after) = after.strip_prefix('$') {
            expanded.text.push('$');
            after
        } else if let Some(inside) = after.strip_prefix('{')
            && let Some(end) = closing_brace(inside)
        {
            let (name, operation) = split_name(&inside[..end]);
            expanded.append(replace(name, operation, variables));
            &inside[end + 1..]
        } else {
            let (name, after) = split_name(after);
            if name.is_empty() {
                expanded.text.push('$');
            } else {
                expanded.append(replace(name, "", variables));
            }
            after
        };
    }
    expanded.text.push_str(rest);
    expanded
}

/// `operation` is what follows the name between braces: `:-default`, `?error`, `:+replacement`…
fn replace(name: &str, operation: &str, variables: &Variables) -> Expanded {
    let (needs_text, operation) = match operation.strip_prefix(':') {
        Some(operation) => (true, operation),
        None => (false, operation),
    };
    let value = variables
        .get(name)
        .filter(|value| !(needs_text && value.is_empty()));
    let known = |value: &String| Expanded {
        text: value.clone(),
        private: vec![name.into()],
        ..Expanded::default()
    };
    if let Some(replacement) = operation.strip_prefix('+') {
        return value.map_or_else(Expanded::default, |_| expand(replacement, variables));
    }
    if let Some(value) = value {
        return known(value);
    }
    if let Some(default) = operation.strip_prefix('-') {
        return expand(default, variables);
    }
    let name = vec![name.to_string()];
    if operation.starts_with('?') {
        Expanded {
            missing: name,
            ..Expanded::default()
        }
    } else {
        Expanded {
            empty: name,
            ..Expanded::default()
        }
    }
}

fn split_name(text: &str) -> (&str, &str) {
    let end = text
        .char_indices()
        .find(|(index, c)| {
            !(c.is_ascii_alphabetic() || *c == '_' || *index > 0 && c.is_ascii_digit())
        })
        .map_or(text.len(), |(index, _)| index);
    text.split_at(end)
}

/// Where the brace opened just before `text` closes; a default may itself contain variables.
fn closing_brace(text: &str) -> Option<usize> {
    let mut depth = 0;
    let mut previous = ' ';
    for (index, c) in text.char_indices() {
        match c {
            '{' if previous == '$' => depth += 1,
            '}' if depth == 0 => return Some(index),
            '}' => depth -= 1,
            _ => {}
        }
        previous = c;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn expanded(raw: &str) -> Expanded {
        let variables = [("SET", "value"), ("BLANK", "")];
        let variables = variables.map(|(name, value)| (name.to_string(), value.to_string()));
        expand(raw, &Variables::from(variables))
    }

    #[test]
    fn variables_are_replaced_as_compose_does() {
        for (raw, text) in [
            ("a ${SET} b $SET.", "a value b value."),
            ("${NONE:-x}${NONE-y}", "xy"),
            ("${BLANK:-x}|${BLANK-y}", "x|"),
            ("${NONE:-a${SET}b}c", "avaluebc"),
            ("${SET:+yes}${NONE:+no}", "yes"),
            ("$$SET $${SET} $1 100$", "$SET ${SET} $1 100$"),
            ("${UNCLOSED", "${UNCLOSED"),
        ] {
            assert_eq!(expanded(raw).text, text, "{raw}");
        }
    }

    #[test]
    fn the_origin_of_each_value_is_known() {
        assert!(expanded("${NONE:-x}").is_public());
        assert!(expanded("${SET:+yes}").is_public());
        assert_eq!(expanded("${NONE:-${SET}}").private, ["SET"]);
        assert_eq!(expanded("${NONE:?needed}").missing, ["NONE"]);
        assert_eq!(expanded("a$NONE").empty, ["NONE"]);
    }

    #[test]
    fn a_variable_alone_is_recognized() {
        assert_eq!(sole_variable("${KEY:-a${B}}"), Some("KEY"));
        assert_eq!(sole_variable("$KEY"), Some("KEY"));
        for raw in [
            "${KEY}/a", "x${KEY}", "$KEY/a", "${A}${B}", "$$KEY", "KEY", "$",
        ] {
            assert_eq!(sole_variable(raw), None, "{raw}");
        }
    }
}
