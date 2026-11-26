//! The app switcher's list, as the provider gives it, and the cache in front of it.

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::Error;

/// How long a list is used as it is: how long a change at the provider takes to show.
const FRESH: Duration = Duration::from_secs(60);
/// How long the last good list still serves while the provider cannot answer.
const STALE: Duration = Duration::from_secs(15 * 60);
/// After a failed attempt, how long the provider is left alone.
const RETRY: Duration = Duration::from_secs(15);
/// Subjects remembered; beyond this the least recently used goes.
const MAX_SUBJECTS: usize = 10_000;

/// Limits for what the provider sends: it is rendered as links.
const MAX_APPS: usize = 100;
const MAX_TEXT: usize = 200;
const MAX_URL: usize = 2048;
/// A glyph's limits, as kutup-home-account keeps them.
const MAX_PATHS: usize = 32;
const MAX_PATH_LEN: usize = 4096;

/// One entry of the app switcher.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct App {
    /// Stable: a client id, or the provider's id for something that is no client.
    pub id: String,
    pub name: String,
    /// Absolute http(s) URL.
    pub url: String,
    /// `oidc`, `gate` or `account` at kutup-home-account.
    pub kind: String,
    /// The name of a glyph, never an address.
    pub icon: Option<String>,
    /// The glyph itself, for the app to draw (kutup-home-account sends it since `drive` came).
    #[serde(default, deserialize_with = "glyph_or_none")]
    pub glyph: Option<Glyph>,
}

/// A glyph that is not one leaves the entry without a glyph (its name and letter still show).
fn glyph_or_none<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Glyph>, D::Error> {
    Ok(serde_json::from_value(serde_json::Value::deserialize(d)?).ok())
}

/// A glyph of the app switcher: SVG path data on a 24x24 grid, drawn with a 2px round stroke in
/// the text colour; `fill` paths are filled too. Only path data passes [`parse`], so what an app
/// draws from it is shapes and nothing else.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Glyph {
    #[serde(default)]
    pub stroke: Vec<String>,
    #[serde(default)]
    pub fill: Vec<String>,
}

impl Glyph {
    fn is_safe(&self) -> bool {
        let count = self.stroke.len() + self.fill.len();
        let path = |d: &String| {
            !d.trim().is_empty() && d.len() <= MAX_PATH_LEN && d.chars().all(|c| c.is_ascii_digit() || "MmLlHhVvCcSsQqTtAaZz .,eE+-".contains(c))
        };
        (1..=MAX_PATHS).contains(&count) && self.stroke.iter().chain(&self.fill).all(path)
    }
}

/// What an app serves to its own frontend as `GET /api/apps`. The default is "no menu".
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Apps {
    /// The [`App::id`] of the app that asks: its client id.
    pub current: String,
    pub apps: Vec<App>,
}

/// Reads the provider's answer. An entry that cannot be shown safely is left out.
pub(crate) fn parse(body: &[u8]) -> Option<Vec<App>> {
    #[derive(Deserialize)]
    struct Answer {
        apps: Vec<serde_json::Value>,
    }
    let answer: Answer = serde_json::from_slice(body).ok()?;
    let text = |s: &str| !s.trim().is_empty() && s.len() <= MAX_TEXT && !s.chars().any(char::is_control);
    let name_of = |s: &str| s.len() <= 32 && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    let list = answer
        .apps
        .into_iter()
        .filter_map(|v| serde_json::from_value::<App>(v).ok())
        .filter(|a| text(&a.id) && text(&a.name) && name_of(&a.kind) && a.url.len() <= MAX_URL)
        .filter(|a| url::Url::parse(&a.url).is_ok_and(|u| matches!(u.scheme(), "https" | "http")))
        .map(|mut a| {
            a.icon = a.icon.filter(|i| name_of(i));
            a.glyph = a.glyph.filter(Glyph::is_safe);
            a
        })
        .take(MAX_APPS)
        .collect();
    Some(list)
}

#[derive(Default)]
struct Entry {
    good: Option<(Vec<App>, Instant)>,
    failed: Option<(String, Instant)>,
}

struct Slot {
    used: Instant,
    /// Held while the provider is asked, so concurrent page loads make one request.
    entry: Arc<tokio::sync::Mutex<Entry>>,
}

/// The lists, by subject.
#[derive(Default)]
pub(crate) struct Cache {
    slots: Mutex<HashMap<String, Slot>>,
}

impl Cache {
    fn slot(&self, subject: &str, now: Instant) -> Arc<tokio::sync::Mutex<Entry>> {
        let mut slots = self.slots.lock().unwrap_or_else(|e| e.into_inner());
        if !slots.contains_key(subject)
            && slots.len() >= MAX_SUBJECTS
            && let Some(oldest) = slots.iter().min_by_key(|(_, s)| s.used).map(|(k, _)| k.clone())
        {
            slots.remove(&oldest);
        }
        let slot = slots.entry(subject.to_string()).or_insert_with(|| Slot { used: now, entry: Arc::default() });
        slot.used = now;
        slot.entry.clone()
    }

    pub(crate) fn forget(&self, subject: &str) {
        self.slots.lock().unwrap_or_else(|e| e.into_inner()).remove(subject);
    }

    /// The list for `subject`; `fetch` is polled only when the provider has to be asked.
    pub(crate) async fn get(&self, subject: &str, now: Instant, fetch: impl Future<Output = Result<Vec<App>, Error>>) -> Result<Vec<App>, Error> {
        let slot = self.slot(subject, now);
        let mut entry = slot.lock().await;
        let age = |at: Instant| now.saturating_duration_since(at);
        if let Some((list, at)) = &entry.good
            && age(*at) < FRESH
        {
            return Ok(list.clone());
        }
        if entry.failed.as_ref().is_none_or(|(_, at)| age(*at) >= RETRY) {
            match fetch.await {
                Ok(list) => {
                    *entry = Entry { good: Some((list.clone(), now)), failed: None };
                    return Ok(list);
                }
                Err(Error::Provider(why)) => entry.failed = Some((why, now)),
                Err(other) => return Err(other),
            }
        }
        match (&entry.good, &entry.failed) {
            (Some((list, at)), _) if age(*at) < STALE => Ok(list.clone()),
            (_, Some((why, _))) => Err(Error::Provider(why.clone())),
            _ => Err(Error::Provider("apps: no answer".into())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(id: &str) -> App {
        App { id: id.into(), name: id.into(), url: format!("https://{id}.example.com/"), kind: "oidc".into(), icon: None, glyph: None }
    }

    async fn good(id: &str) -> Result<Vec<App>, Error> {
        Ok(vec![app(id)])
    }

    async fn down() -> Result<Vec<App>, Error> {
        Err(Error::Provider("down".into()))
    }

    async fn not_asked() -> Result<Vec<App>, Error> {
        panic!("the provider was asked")
    }

    #[tokio::test]
    async fn fresh_stale_and_retry() {
        let (cache, t0) = (Cache::default(), Instant::now());
        let at = |secs: u64| t0 + Duration::from_secs(secs);
        assert_eq!(cache.get("s", t0, good("a")).await.unwrap(), [app("a")]);
        assert_eq!(cache.get("s", at(59), not_asked()).await.unwrap(), [app("a")]);
        assert_eq!(cache.get("s", at(60), good("b")).await.unwrap(), [app("b")], "a change shows after a minute");

        assert_eq!(cache.get("s", at(120), down()).await.unwrap(), [app("b")], "the last good list");
        assert_eq!(cache.get("s", at(134), not_asked()).await.unwrap(), [app("b")], "left alone for a while");
        assert_eq!(cache.get("s", at(135), good("c")).await.unwrap(), [app("c")], "and back");

        assert!(cache.get("s", at(135 + 15 * 60), down()).await.is_err(), "too old to show");
        assert!(cache.get("s", at(136 + 15 * 60), not_asked()).await.is_err());
        assert!(cache.get("other", t0, down()).await.is_err(), "nothing to fall back on");

        cache.forget("s");
        assert_eq!(cache.get("s", at(1), good("d")).await.unwrap(), [app("d")]);
    }

    #[tokio::test]
    async fn concurrent_requests_ask_once() {
        let (cache, now) = (Cache::default(), Instant::now());
        let slow = async {
            tokio::task::yield_now().await;
            Ok(vec![app("a")])
        };
        let (one, two) = tokio::join!(cache.get("s", now, slow), cache.get("s", now, not_asked()));
        assert_eq!((one.unwrap(), two.unwrap()), (vec![app("a")], vec![app("a")]));
    }

    #[test]
    fn the_cache_is_bounded() {
        let (cache, t0) = (Cache::default(), Instant::now());
        for i in 0..MAX_SUBJECTS + 3 {
            cache.slot(&i.to_string(), t0 + Duration::from_millis(i as u64));
        }
        let slots = cache.slots.lock().unwrap();
        assert_eq!(slots.len(), MAX_SUBJECTS);
        assert!(!slots.contains_key("0"), "the least recently used went");
    }

    #[test]
    fn parse_keeps_only_what_is_safe_to_show() {
        let long = "x".repeat(MAX_TEXT + 1);
        let body = serde_json::json!({"apps": [
            app("ok"),
            {"id": "js", "name": "X", "url": "javascript:alert(1)", "kind": "oidc"},
            {"id": "relative", "name": "X", "url": "/x", "kind": "oidc"},
            {"id": "long", "name": long, "url": "https://x.example.com/", "kind": "oidc"},
            {"id": "broken"},
            {"id": "icon", "name": "I", "url": "https://i.example.com/", "kind": "gate", "icon": "https://evil.example/i.png"},
        ]});
        let list = parse(body.to_string().as_bytes()).unwrap();
        assert_eq!(list.iter().map(|a| a.id.as_str()).collect::<Vec<_>>(), ["ok", "icon"]);
        assert_eq!(list[1].icon, None);
        assert_eq!(parse(b"<html>"), None);

        let with = |glyph: serde_json::Value| {
            let body = serde_json::json!({"apps": [{"id": "d", "name": "D", "url": "https://d.example.com/", "kind": "oidc", "icon": "drive", "glyph": glyph}]});
            parse(body.to_string().as_bytes()).unwrap().remove(0).glyph
        };
        let drive = serde_json::json!({"stroke": ["M10 16h.01", "M2.2 11.5a2 2 0 0 0-.2.9V18"], "fill": ["M1e-3 2E+2l.5-.5z"]});
        assert_eq!(with(drive.clone()), serde_json::from_value(drive).ok(), "path data passes");
        assert_eq!(with(serde_json::json!({"stroke": ["\"/><script>"]})), None, "markup does not");
        assert_eq!(with(serde_json::json!({"stroke": ["M1 1"], "fill": ["url(#x)"]})), None);
        assert_eq!(with(serde_json::json!({"stroke": []})), None, "an empty glyph");
        assert_eq!(with(serde_json::json!({"stroke": vec!["M1 1"; MAX_PATHS + 1]})), None);
        assert_eq!(with(serde_json::json!({"stroke": ["M1 1".repeat(MAX_PATH_LEN)]})), None);
        assert_eq!(with(serde_json::json!("https://evil.example/i.svg")), None, "not a glyph: the entry keeps its name, no glyph");
        assert_eq!(parse(b"<html>"), None);
        let many: Vec<App> = (0..MAX_APPS + 5).map(|i| app(&i.to_string())).collect();
        assert_eq!(parse(serde_json::json!({"apps": many}).to_string().as_bytes()).unwrap().len(), MAX_APPS);
    }
}
