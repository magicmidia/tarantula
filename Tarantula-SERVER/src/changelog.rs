//! `GET /api/v1/changelog` (01R-T10): the release notes of THIS build. The text is
//! `Tarantula-SERVER/CHANGELOG.md`, embedded by `include_str!` when the executable is compiled, and
//! the version is the one Cargo gives the package, so what a person reads is always what is running:
//! nothing is fetched, no update is looked up anywhere (P-06). Any signed-in account may read it
//! (the notes describe the product, not an organization), but it passes the password-change gate
//! like every route that is not on the short exempt list.

use std::sync::OnceLock;

use axum::{Json, Router, extract::State, http::HeaderMap, routing::get};
use serde_json::{Value, json};

use crate::{
    auth::{authenticate, bearer_hash, refresh_session, set_context},
    http::{AppState, Problem},
};

const NOTES: &str = include_str!("../CHANGELOG.md");

pub fn routes() -> Router<AppState> {
    Router::new().route("/changelog", get(read_changelog))
}

#[derive(Debug, PartialEq)]
struct Section {
    title: String,
    items: Vec<String>,
}

#[derive(Debug, PartialEq)]
struct Release {
    version: String,
    date: Option<String>,
    sections: Vec<Section>,
}

/// `## <version> - <date>` starts a release, `### <title>` a section, `- <text>` an item (a line
/// indented by two spaces continues the previous item). Anything before the first release, and any
/// other line, is prose for the file's reader and is not served.
fn parse(text: &str) -> Vec<Release> {
    let mut releases: Vec<Release> = Vec::new();
    for line in text.lines() {
        if let Some(heading) = line.strip_prefix("## ") {
            let (version, date) = match heading.split_once(" - ") {
                Some((version, date)) => (version.trim(), Some(date.trim().to_owned())),
                None => (heading.trim(), None),
            };
            releases.push(Release {
                version: version.to_owned(),
                date,
                sections: Vec::new(),
            });
        } else if let Some(title) = line.strip_prefix("### ") {
            if let Some(release) = releases.last_mut() {
                release.sections.push(Section {
                    title: title.trim().to_owned(),
                    items: Vec::new(),
                });
            }
        } else if let Some(item) = line.strip_prefix("- ") {
            if let Some(section) = releases.last_mut().and_then(|r| r.sections.last_mut()) {
                section.items.push(item.trim().to_owned());
            }
        } else if let Some(more) = line.strip_prefix("  ")
            && let Some(last) = releases
                .last_mut()
                .and_then(|r| r.sections.last_mut())
                .and_then(|s| s.items.last_mut())
        {
            last.push(' ');
            last.push_str(more.trim());
        }
    }
    releases
}

fn body() -> &'static Value {
    static BODY: OnceLock<Value> = OnceLock::new();
    BODY.get_or_init(|| {
        let releases: Vec<Value> = parse(NOTES)
            .into_iter()
            .map(|release| {
                json!({
                    "version": release.version,
                    "date": release.date,
                    "sections": release.sections.into_iter().map(|section| json!({
                        "title": section.title,
                        "items": section.items,
                    })).collect::<Vec<_>>(),
                })
            })
            .collect();
        json!({"version": env!("CARGO_PKG_VERSION"), "releases": releases})
    })
}

async fn read_changelog(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let token_hash = bearer_hash(&headers)?;
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_context(&mut transaction, &identity.id, identity.global, &token_hash).await?;
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok(Json(body().clone()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headings_sections_items_and_continuations() {
        let releases = parse(
            "# Title\n\nprose that is not served\n\n## 2.0.0 - 2026-01-02\n### Added\n- one\n- two\n  continues here\n### Fixed\n- three\n\n## 1.0.0\n### Added\n- old\n- not a section: ### x\n",
        );
        assert_eq!(
            releases,
            vec![
                Release {
                    version: "2.0.0".into(),
                    date: Some("2026-01-02".into()),
                    sections: vec![
                        Section {
                            title: "Added".into(),
                            items: vec!["one".into(), "two continues here".into()],
                        },
                        Section {
                            title: "Fixed".into(),
                            items: vec!["three".into()],
                        },
                    ],
                },
                Release {
                    version: "1.0.0".into(),
                    date: None,
                    sections: vec![Section {
                        title: "Added".into(),
                        items: vec!["old".into(), "not a section: ### x".into()],
                    }],
                },
            ]
        );
        // CRLF files (a Windows checkout) parse the same, and lines outside a release are ignored.
        assert_eq!(parse("## 1.0.0 - d\r\n### S\r\n- a\r\n").len(), 1);
        assert!(parse("### S\n- orphan\n").is_empty());
    }

    #[test]
    fn the_embedded_notes_describe_this_build() {
        let releases = parse(NOTES);
        let first = releases.first().expect("CHANGELOG.md has a release");
        assert_eq!(
            first.version,
            env!("CARGO_PKG_VERSION"),
            "bump the package version and the notes together"
        );
        for release in &releases {
            assert!(release.date.is_some(), "{} has no date", release.version);
            assert!(!release.sections.is_empty(), "{}", release.version);
            for section in &release.sections {
                assert!(!section.title.is_empty() && !section.items.is_empty());
            }
        }
        assert_eq!(body()["version"], env!("CARGO_PKG_VERSION"));
    }
}
