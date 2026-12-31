//! What the person has to know once the manifest is written.

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    /// The application does not work until someone does something.
    Todo,
    /// The service is not in the manifest.
    Skipped,
    /// Something differs from Compose, without preventing the application from running.
    Note,
}

#[derive(Debug)]
struct Remark {
    kind: Kind,
    services: Vec<String>,
    text: String,
}

/// Remarks in order of appearance. The same one about several services appears once.
#[derive(Debug, Default)]
pub struct Report(Vec<Remark>);

impl Report {
    pub fn add(&mut self, kind: Kind, service: &str, text: impl Into<String>) {
        let text = text.into();
        match self
            .0
            .iter_mut()
            .find(|remark| remark.kind == kind && remark.text == text)
        {
            Some(remark) if remark.services.iter().any(|known| known == service) => {}
            Some(remark) => remark.services.push(service.into()),
            None => self.0.push(Remark {
                kind,
                services: vec![service.into()],
                text,
            }),
        }
    }

    #[cfg(test)]
    pub fn has(&self, kind: Kind, service: &str, part: &str) -> bool {
        self.0.iter().any(|remark| {
            remark.kind == kind
                && remark.services.iter().any(|known| known == service)
                && remark.text.contains(part)
        })
    }
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (kind, title) in [
            (Kind::Todo, "À faire avant `oasys apply` :"),
            (Kind::Skipped, "Laissés de côté :"),
            (Kind::Note, "À savoir :"),
        ] {
            let mut remarks = self
                .0
                .iter()
                .filter(|remark| remark.kind == kind)
                .peekable();
            if remarks.peek().is_some() {
                writeln!(f, "\n{title}")?;
            }
            for remark in remarks {
                writeln!(f, "  - {} : {}", remark.services.join(", "), remark.text)?;
            }
        }
        Ok(())
    }
}
