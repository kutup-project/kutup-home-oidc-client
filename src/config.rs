use std::path::PathBuf;

use serde::Deserialize;

fn yes() -> bool {
    true
}
fn default_label() -> String {
    "Kutup Home".into()
}
fn default_admin_group() -> String {
    "admins".into()
}
fn default_session_hours() -> u32 {
    24
}

/// `[oidc]` in an app's configuration file.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcConfig {
    /// The provider, e.g. "https://accounts.example.com".
    pub issuer: String,
    pub client_id: String,
    /// File holding the client secret (a systemd credential is a good place).
    pub client_secret_file: PathBuf,
    /// Name of the provider on the sign-in button.
    #[serde(default = "default_label")]
    pub label: String,
    /// Keep the username + passphrase form as well.
    #[serde(default = "yes")]
    pub password_login: bool,
    /// Create a local user at the first sign-in of an account that is not linked to one. When
    /// off, only accounts linked beforehand can sign in. An existing local user is never linked
    /// by its name.
    #[serde(default = "yes")]
    pub auto_create: bool,
    /// Members of this group are admins in the app, everyone else is not; applied at every
    /// sign-in. "" leaves admin rights as the app has them.
    #[serde(default = "default_admin_group")]
    pub admin_group: String,
    /// Only members of one of these groups may sign in (empty: everyone the provider lets
    /// through).
    #[serde(default)]
    pub allowed_groups: Vec<String>,
    /// A session that began with this sign-in ends after so many hours, however active it is,
    /// so that changes at the provider (groups, a disabled account) reach the app.
    #[serde(default = "default_session_hours")]
    pub session_hours: u32,
    /// PEM file with the CA certificate(s) of a provider whose certificate comes from a private
    /// CA (a reverse proxy's internal CA, for example). They are trusted in addition to the
    /// public CAs that are built in; the system's certificate store is not read.
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
}

impl OidcConfig {
    /// The issuer as it appears in the discovery document and in ID tokens.
    pub(crate) fn issuer(&self) -> &str {
        self.issuer.trim_end_matches('/')
    }

    /// Longest life of a session that began with this sign-in, in seconds.
    pub fn session_secs(&self) -> i64 {
        i64::from(self.session_hours) * 3_600
    }

    /// What must hold besides the types: called by [`crate::Oidc::new`].
    pub(crate) fn check(&self) -> Result<(), String> {
        let issuer = url::Url::parse(&self.issuer).map_err(|e| format!("issuer {:?}: {e}", self.issuer))?;
        if !matches!(issuer.scheme(), "https" | "http") || issuer.host_str().is_none() {
            return Err(format!("issuer {:?} must be an http(s) URL", self.issuer));
        }
        if self.client_id.is_empty() {
            return Err("client_id is empty".into());
        }
        if self.session_hours == 0 {
            return Err("session_hours must be > 0".into());
        }
        Ok(())
    }
}
