//! Removes credentials from everything a report shows. Any rule can point at a line that also
//! holds a secret (a minified `.mcp.json` is a single line), and reports end up in CI logs.

use super::mcp::{KNOWN_SECRET_PREFIXES, looks_like_hardcoded_secret, mask_value};
use regex::{Captures, Regex};
use std::borrow::Cow;
use std::sync::OnceLock;

pub(crate) fn mask_secrets(text: &str) -> Cow<'_, str> {
    static ASSIGNED: OnceLock<Regex> = OnceLock::new();
    static KNOWN: OnceLock<Regex> = OnceLock::new();
    static URL_PASSWORD: OnceLock<Regex> = OnceLock::new();
    static BEARER: OnceLock<Regex> = OnceLock::new();

    // `"API_KEY": "value"`, `api_key = 'value'`, `TOKEN="value"`. The value may be cut off.
    let assigned = ASSIGNED.get_or_init(|| {
        Regex::new(
            r#"(?P<head>(?P<key>[A-Za-z0-9_.-]+)["']?\s*[:=]\s*)(?:"(?P<d>(?:[^"\\]|\\.)*)|'(?P<s>[^']*))"#,
        )
        .expect("assigned secret regex")
    });
    let known = KNOWN.get_or_init(|| {
        let prefixes: Vec<String> = KNOWN_SECRET_PREFIXES
            .iter()
            .map(|p| regex::escape(p))
            .collect();
        Regex::new(&format!(
            r"\b(?:{})[A-Za-z0-9_-]{{16,}}",
            prefixes.join("|")
        ))
        .expect("known secret regex")
    });
    let url_password = URL_PASSWORD.get_or_init(|| {
        Regex::new(r#"(?P<head>://[^/\s:@"']*:)(?P<password>[^/\s@"'$]{3,})@"#)
            .expect("url password regex")
    });

    let bearer = BEARER.get_or_init(|| {
        Regex::new(r"(?i)\b(?P<head>bearer\s+)(?P<token>[A-Za-z0-9._~+/=-]{16,})")
            .expect("bearer token regex")
    });

    let masked = assigned.replace_all(text, |c: &Captures| {
        let (quote, value) = match (c.name("d"), c.name("s")) {
            (Some(v), _) => ('"', v.as_str()),
            (_, Some(v)) => ('\'', v.as_str()),
            _ => return c[0].to_string(),
        };
        if looks_like_hardcoded_secret(&c["key"], value) {
            format!("{}{quote}{}", &c["head"], mask_value(value))
        } else {
            c[0].to_string()
        }
    });
    let masked = known
        .replace_all(&masked, |c: &Captures| {
            // `npm_config_registry` and the like are names, not tokens.
            if c[0].contains(|ch: char| ch.is_ascii_digit()) {
                mask_value(&c[0])
            } else {
                c[0].to_string()
            }
        })
        .into_owned();
    let masked = bearer
        .replace_all(&masked, |c: &Captures| {
            format!("{}{}", &c["head"], mask_value(&c["token"]))
        })
        .into_owned();
    let masked = url_password
        .replace_all(&masked, "${head}[REDACTED]@")
        .into_owned();
    if masked == text {
        Cow::Borrowed(text)
    } else {
        Cow::Owned(masked)
    }
}
