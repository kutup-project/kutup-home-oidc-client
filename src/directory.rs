//! The provider's list of the people and groups who may use an app.

use serde::{Deserialize, Serialize};

const MAX_PEOPLE: usize = 100_000;
const MAX_TEXT: usize = 200;
const MAX_GROUPS: usize = 1_000;

/// One person, as the provider describes them now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Person {
    pub sub: String,
    pub username: String,
    pub name: String,
    #[serde(default)]
    pub groups: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Directory {
    pub users: Vec<Person>,
    pub groups: Vec<String>,
}

fn text(s: &str) -> bool {
    !s.trim().is_empty() && s.len() <= MAX_TEXT && !s.chars().any(char::is_control)
}

/// Reads the provider's answer; entries that are not as described are left out.
pub(crate) fn parse(body: &[u8]) -> Option<Directory> {
    #[derive(Deserialize)]
    struct Answer {
        users: Vec<serde_json::Value>,
        #[serde(default)]
        groups: Vec<serde_json::Value>,
    }
    let a: Answer = serde_json::from_slice(body).ok()?;
    let users = a
        .users
        .into_iter()
        .filter_map(|v| serde_json::from_value::<Person>(v).ok())
        .filter(|p| text(&p.sub) && text(&p.username) && text(&p.name) && p.groups.len() <= MAX_GROUPS && p.groups.iter().all(|g| text(g)))
        .take(MAX_PEOPLE)
        .collect();
    let groups = a.groups.into_iter().filter_map(|g| g.as_str().map(str::to_string)).filter(|g| text(g)).take(MAX_GROUPS).collect();
    Some(Directory { users, groups })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_keeps_what_is_valid() {
        let body = serde_json::json!({
            "users": [
                {"sub": "s1", "username": "ali", "name": "Ali", "groups": ["family"]},
                {"sub": "", "username": "x", "name": "X"},
                {"sub": "s3", "username": "bad\u{7}", "name": "B"},
                {"username": "nosub", "name": "N"},
            ],
            "groups": ["family", 7, ""],
        });
        let d = parse(body.to_string().as_bytes()).unwrap();
        assert_eq!(d.users.len(), 1);
        assert_eq!(d.users[0].groups, ["family"]);
        assert_eq!(d.groups, ["family"]);
        assert_eq!(parse(b"[]"), None);
    }
}
