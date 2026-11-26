use std::collections::HashMap;
use std::fmt;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use p256::ecdsa::signature::Verifier as _;
use p256::ecdsa::{Signature, VerifyingKey};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::sync::RwLock;

use crate::directory::Directory;
use crate::apps::{self, App, Apps};
use crate::{Identity, OidcConfig};

/// Path of the app's callback route; `<public url>/auth/kutup/callback` is the redirect URI to
/// register at the provider.
pub const CALLBACK_PATH: &str = "/auth/kutup/callback";
/// Cookie that ties a sign-in to the browser that started it.
pub const STATE_COOKIE: &str = "kutup_oidc_state";
/// The state cookie is sent to the callback only.
const STATE_COOKIE_PATH: &str = "/auth/kutup";

/// How long a started sign-in stays valid.
const PENDING: Duration = Duration::from_secs(600);
/// Sign-ins in progress per client; the oldest of that client is dropped beyond this.
const MAX_PENDING_PER_CLIENT: usize = 20;
/// The app switcher never holds up a page for longer than this.
const APPS_TIMEOUT: Duration = Duration::from_secs(3);
/// Largest answer accepted from the apps endpoint.
const APPS_MAX_BYTES: usize = 128 * 1024;
const DIRECTORY_TIMEOUT: Duration = Duration::from_secs(10);
const DIRECTORY_MAX_BYTES: usize = 8 * 1024 * 1024;
/// Sign-ins in progress in total; the oldest is dropped beyond this.
const MAX_PENDING: usize = 10_000;
/// Discovery document and keys are fetched again after this (earlier when a token names a key
/// that is not among them).
const METADATA_TTL: Duration = Duration::from_secs(3600);
/// Seconds an ID token may be past its `exp` (clock difference between the two servers).
const EXP_LEEWAY_SECS: i64 = 60;

/// Why a sign-in could not be started or completed.
#[derive(Debug)]
pub enum Error {
    /// `[oidc]` cannot be used as it is (reported by [`Oidc::new`]).
    Config(String),
    /// The provider did not answer, or not with what the protocol needs.
    Provider(String),
    /// The callback did not carry the state cookie of the sign-in it names: it was not started
    /// in this browser. The sign-in itself stays valid for the browser that did start it.
    NotThisBrowser,
    /// The state is unknown: never issued, used already, or older than ten minutes.
    UnknownState,
    /// The token endpoint refused the code.
    Exchange(String),
    /// The ID token is not acceptable.
    Token(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Config(e) => write!(f, "configuration: {e}"),
            Error::Provider(e) => write!(f, "sign-in provider: {e}"),
            Error::NotThisBrowser => f.write_str("the sign-in was not started in this browser (state cookie missing or different)"),
            Error::UnknownState => f.write_str("unknown or expired sign-in (state)"),
            Error::Exchange(e) => write!(f, "token endpoint: {e}"),
            Error::Token(e) => write!(f, "ID token: {e}"),
        }
    }
}

impl std::error::Error for Error {}

/// `Set-Cookie` value for the state of a sign-in that just started. `SameSite=Lax`: the callback
/// is a top-level navigation that comes from the provider's site.
pub fn state_cookie(state: &str, secure: bool) -> String {
    let secure = if secure { "; Secure" } else { "" };
    format!("{STATE_COOKIE}={state}; Path={STATE_COOKIE_PATH}; HttpOnly; SameSite=Lax; Max-Age={}{secure}", PENDING.as_secs())
}

/// `Set-Cookie` value that removes the state cookie; goes out with every callback response.
pub fn clear_state_cookie(secure: bool) -> String {
    let secure = if secure { "; Secure" } else { "" };
    format!("{STATE_COOKIE}=; Path={STATE_COOKIE_PATH}; HttpOnly; SameSite=Lax; Max-Age=0{secure}")
}

/// The state cookie's value, out of the request's `Cookie` header values.
pub fn state_from_cookies<'a>(cookie_headers: impl IntoIterator<Item = &'a str>) -> Option<String> {
    cookie_headers
        .into_iter()
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, v)| *k == STATE_COOKIE && !v.is_empty())
        .map(|(_, v)| v.to_string())
}

/// The place to land after sign-in must be a local path: one leading `/` (`//host` is another
/// site), no backslash (browsers read `\` as `/`), no control character (browsers drop tabs and
/// newlines inside a URL, so `/<TAB>/host` is `//host`, and a newline is no header value), and
/// shorter than 2048 bytes. Anything else, or nothing, is `/`.
pub fn safe_next(next: Option<&str>) -> &str {
    match next {
        Some(n) if n.len() < 2048 && n.starts_with('/') && !n.starts_with("//") && !n.chars().any(|c| c == '\\' || c.is_control()) => n,
        _ => "/",
    }
}

/// Compares without stopping at the first difference.
fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

/// An error with what caused it. `reqwest` says only "error sending request" on its own; the
/// reason (a refused connection, a certificate from an unknown CA) is in the chain behind it.
fn with_causes(e: &dyn std::error::Error) -> String {
    let mut out = e.to_string();
    let mut cause = e.source();
    while let Some(c) = cause {
        let text = c.to_string();
        if !out.contains(&text) {
            out.push_str(": ");
            out.push_str(&text);
        }
        cause = c.source();
    }
    out
}

fn random_b64(n: usize) -> String {
    let mut b = vec![0u8; n];
    getrandom::fill(&mut b).expect("the system's random number generator");
    URL_SAFE_NO_PAD.encode(b)
}

fn unix_now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or_default()
}

/// A request to link the account that signs in to a local user, instead of signing in. Only a
/// signed-in session of that user may ask ([`Oidc::start`]); it comes back in [`Finished`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    /// The local user.
    pub user_id: i64,
    /// What identifies the session that asked (the apps store a hash of the session token). The
    /// app links only if that session is still valid and still this user's at the callback.
    pub session: String,
}

/// A sign-in that was started.
#[derive(Debug, Clone)]
pub struct Started {
    /// Where to send the browser: the provider's authorization endpoint.
    pub url: String,
    /// Value for [`state_cookie`].
    pub state: String,
}

/// A sign-in that was completed: the ID token is verified.
#[derive(Debug, Clone)]
pub struct Finished {
    pub identity: Identity,
    /// The ID token as issued. Kept with the app's session, it lets [`Oidc::end_session_url`]
    /// end the provider's session without a question when the user signs out.
    pub id_token: String,
    /// Where to land: the local path given to [`Oidc::start`].
    pub next: String,
    /// Set when the sign-in was started to link a local user; then no session is started.
    pub link: Option<Link>,
}

#[derive(Debug, Clone, Deserialize)]
struct Discovery {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    end_session_endpoint: Option<String>,
    /// kutup-home-account' own: where clients ask for the app switcher's list.
    kutup_apps_endpoint: Option<String>,
    /// kutup-home-account's own: the people and groups who may use the client.
    kutup_directory_endpoint: Option<String>,
}

struct Metadata {
    d: Discovery,
    keys: HashMap<String, VerifyingKey>,
    fetched: Instant,
}

struct Pending {
    verifier: String,
    nonce: String,
    next: String,
    client: Option<String>,
    link: Option<Link>,
    created: Instant,
}

/// The client for one provider and one app. Cheap to share behind an `Arc`.
pub struct Oidc {
    cfg: OidcConfig,
    secret: String,
    redirect_uri: String,
    post_logout_redirect_uri: String,
    http: reqwest::Client,
    metadata: RwLock<Option<Metadata>>,
    pending: Mutex<HashMap<String, Pending>>,
    apps: apps::Cache,
}

impl Oidc {
    /// `public_url` is the app's address as browsers see it, e.g. "https://books.example.com".
    /// Reads the client secret; no request is made before the first sign-in.
    pub fn new(cfg: OidcConfig, public_url: &str) -> Result<Oidc, Error> {
        cfg.check().map_err(Error::Config)?;
        let secret = std::fs::read_to_string(&cfg.client_secret_file)
            .map_err(|e| Error::Config(format!("reading the client secret {}: {e}", cfg.client_secret_file.display())))?
            .trim()
            .to_string();
        if secret.is_empty() {
            return Err(Error::Config(format!("the client secret file {} is empty", cfg.client_secret_file.display())));
        }
        let mut http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!(env!("CARGO_PKG_NAME"), "/", env!("CARGO_PKG_VERSION")));
        // a provider behind a private CA: its certificates are trusted besides the built-in ones
        if let Some(path) = &cfg.ca_file {
            let pem = std::fs::read(path).map_err(|e| Error::Config(format!("reading ca_file {}: {e}", path.display())))?;
            let certs = reqwest::Certificate::from_pem_bundle(&pem).map_err(|e| Error::Config(format!("ca_file {}: {}", path.display(), with_causes(&e))))?;
            if certs.is_empty() {
                return Err(Error::Config(format!("ca_file {} contains no PEM certificate", path.display())));
            }
            for c in certs {
                http = http.add_root_certificate(c);
            }
        }
        let http = http.build().map_err(|e| Error::Config(format!("HTTP client: {}", with_causes(&e))))?;
        let public_url = public_url.trim_end_matches('/');
        Ok(Oidc {
            redirect_uri: format!("{public_url}{CALLBACK_PATH}"),
            post_logout_redirect_uri: format!("{public_url}/"),
            cfg,
            secret,
            http,
            metadata: RwLock::new(None),
            pending: Mutex::new(HashMap::new()),
            apps: apps::Cache::default(),
        })
    }

    pub fn config(&self) -> &OidcConfig {
        &self.cfg
    }

    /// The redirect URI to register at the provider: `<public url>/auth/kutup/callback`.
    pub fn redirect_uri(&self) -> &str {
        &self.redirect_uri
    }

    /// The post-logout redirect URI to register at the provider: `<public url>/`.
    pub fn post_logout_redirect_uri(&self) -> &str {
        &self.post_logout_redirect_uri
    }

    async fn fetch_metadata(&self) -> Result<Metadata, Error> {
        let get = async |url: &str, what: &str| -> Result<reqwest::Response, Error> {
            let r = self.http.get(url).send().await.map_err(|e| Error::Provider(format!("{what}: {}", with_causes(&e))))?;
            r.error_for_status().map_err(|e| Error::Provider(format!("{what}: {}", with_causes(&e))))
        };
        let url = format!("{}/.well-known/openid-configuration", self.cfg.issuer());
        let d: Discovery = get(&url, "discovery document").await?.json().await.map_err(|e| Error::Provider(format!("discovery document: {e}")))?;
        if d.issuer != self.cfg.issuer() {
            return Err(Error::Provider(format!("issuer mismatch: the discovery document says {}", d.issuer)));
        }
        let jwks: serde_json::Value = get(&d.jwks_uri, "JWKS").await?.json().await.map_err(|e| Error::Provider(format!("JWKS: {e}")))?;
        let mut keys = HashMap::new();
        for k in jwks["keys"].as_array().into_iter().flatten() {
            if k["kty"] != "EC" || k["crv"] != "P-256" {
                continue;
            }
            let (Some(kid), Some(x), Some(y)) = (k["kid"].as_str(), k["x"].as_str(), k["y"].as_str()) else { continue };
            let (Ok(x), Ok(y)) = (URL_SAFE_NO_PAD.decode(x), URL_SAFE_NO_PAD.decode(y)) else { continue };
            if x.len() != 32 || y.len() != 32 {
                continue;
            }
            // SEC1, uncompressed point
            let point = [&[0x04], x.as_slice(), y.as_slice()].concat();
            if let Ok(key) = VerifyingKey::from_sec1_bytes(&point) {
                keys.insert(kid.to_string(), key);
            }
        }
        Ok(Metadata { d, keys, fetched: Instant::now() })
    }

    /// Discovery document and keys, cached.
    async fn metadata(&self, refresh: bool) -> Result<(Discovery, HashMap<String, VerifyingKey>), Error> {
        if !refresh
            && let Some(m) = self.metadata.read().await.as_ref()
            && m.fetched.elapsed() < METADATA_TTL
        {
            return Ok((m.d.clone(), m.keys.clone()));
        }
        let m = self.fetch_metadata().await?;
        let out = (m.d.clone(), m.keys.clone());
        *self.metadata.write().await = Some(m);
        Ok(out)
    }

    /// Starts a sign-in that lands on `next` afterwards (made safe with [`safe_next`]).
    ///
    /// `client` names who asked, when the app knows (an address or a network): sign-ins in
    /// progress are then bounded per client as well as in total. `link` is set when a signed-in
    /// session asks to link the account to its local user instead of signing in.
    ///
    /// The app redirects the browser to [`Started::url`] and sets [`state_cookie`].
    pub async fn start(&self, next: &str, client: Option<&str>, link: Option<Link>) -> Result<Started, Error> {
        let (d, _) = self.metadata(false).await?;
        let mut url = url::Url::parse(&d.authorization_endpoint).map_err(|e| Error::Provider(format!("authorization endpoint: {e}")))?;
        let state = random_b64(24);
        let nonce = random_b64(24);
        let verifier = random_b64(48);
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &self.cfg.client_id)
            .append_pair("redirect_uri", &self.redirect_uri)
            .append_pair("scope", "openid profile email groups")
            .append_pair("state", &state)
            .append_pair("nonce", &nonce)
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256");
        self.remember(
            state.clone(),
            Pending { verifier, nonce, next: safe_next(Some(next)).to_string(), client: client.map(str::to_string), link, created: Instant::now() },
        );
        Ok(Started { url: url.into(), state })
    }

    /// Keeps a started sign-in. Anyone can start one, so the map is bounded: what expired goes
    /// first, then the oldest of the same client, then the oldest of all. A flood ages out
    /// sign-ins in progress; it neither grows memory nor blocks new sign-ins.
    fn remember(&self, state: String, pending: Pending) {
        let mut p = self.pending.lock().unwrap();
        p.retain(|_, x| x.created.elapsed() < PENDING);
        let oldest = |p: &HashMap<String, Pending>, of: Option<&str>| {
            p.iter().filter(|(_, x)| of.is_none_or(|c| x.client.as_deref() == Some(c))).min_by_key(|(_, x)| x.created).map(|(k, _)| k.clone())
        };
        if let Some(client) = pending.client.as_deref() {
            while p.values().filter(|x| x.client.as_deref() == Some(client)).count() >= MAX_PENDING_PER_CLIENT {
                let Some(k) = oldest(&p, Some(client)) else { break };
                p.remove(&k);
            }
        }
        while p.len() >= MAX_PENDING {
            let Some(k) = oldest(&p, None) else { break };
            p.remove(&k);
        }
        p.insert(state, pending);
    }

    /// Takes the sign-in `state` names. The cookie is checked first: a callback from a browser
    /// that did not start the sign-in must not use it up.
    fn take(&self, state: &str, cookie_state: Option<&str>) -> Result<Pending, Error> {
        if !cookie_state.is_some_and(|c| same(c, state)) {
            return Err(Error::NotThisBrowser);
        }
        let p = self.pending.lock().unwrap().remove(state).ok_or(Error::UnknownState)?;
        if p.created.elapsed() >= PENDING {
            return Err(Error::UnknownState);
        }
        Ok(p)
    }

    /// Completes a sign-in with what the provider sent to the callback (`code`, `state`) and the
    /// request's state cookie ([`state_from_cookies`]).
    pub async fn finish(&self, code: &str, state: &str, cookie_state: Option<&str>) -> Result<Finished, Error> {
        let p = self.take(state, cookie_state)?;
        let (d, _) = self.metadata(false).await?;
        let resp = self
            .http
            .post(&d.token_endpoint)
            .header(reqwest::header::AUTHORIZATION, self.client_authorization())
            .form(&[("grant_type", "authorization_code"), ("code", code), ("redirect_uri", &self.redirect_uri), ("code_verifier", &p.verifier)])
            .send()
            .await
            .map_err(|e| Error::Provider(format!("token endpoint: {}", with_causes(&e))))?;
        let status = resp.status();
        let body: serde_json::Value = resp.json().await.unwrap_or_default();
        if !status.is_success() {
            let why = body["error_description"].as_str().or(body["error"].as_str()).unwrap_or("");
            return Err(Error::Exchange(format!("{status} {why}").trim().to_string()));
        }
        let id_token = body["id_token"].as_str().ok_or(Error::Exchange("the answer has no id_token".into()))?;
        let identity = self.verify(id_token, &p.nonce).await?;
        // the provider knows more about this account now: do not show an older list
        self.apps.forget(&identity.subject);
        Ok(Finished { identity, id_token: id_token.to_string(), next: p.next, link: p.link })
    }

    /// Verifies an ID token: ES256 signature by one of the provider's keys, issued by the
    /// provider, for this client, not expired, and answering the sign-in with this nonce.
    async fn verify(&self, jwt: &str, nonce: &str) -> Result<Identity, Error> {
        let mut parts = jwt.split('.');
        let (Some(h), Some(c), Some(s), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
            return Err(Error::Token("not a signed JWT"));
        };
        let json = |part: &str| -> Option<serde_json::Value> { serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).ok()?).ok() };
        let header = json(h).ok_or(Error::Token("unreadable header"))?;
        if header["alg"] != "ES256" {
            return Err(Error::Token("not signed with ES256"));
        }
        let kid = header["kid"].as_str().unwrap_or("");
        let (_, mut keys) = self.metadata(false).await?;
        if !keys.contains_key(kid) {
            keys = self.metadata(true).await?.1;
        }
        let key = keys.get(kid).ok_or(Error::Token("signed with an unknown key"))?;
        let sig = URL_SAFE_NO_PAD.decode(s).ok().and_then(|b| Signature::from_slice(&b).ok()).ok_or(Error::Token("unreadable signature"))?;
        key.verify(format!("{h}.{c}").as_bytes(), &sig).map_err(|_| Error::Token("the signature is invalid"))?;

        let v = json(c).ok_or(Error::Token("unreadable claims"))?;
        if v["iss"] != self.cfg.issuer() {
            return Err(Error::Token("issued by someone else"));
        }
        let aud_ok = v["aud"] == self.cfg.client_id.as_str() || v["aud"].as_array().is_some_and(|a| a.iter().any(|x| x == self.cfg.client_id.as_str()));
        if !aud_ok {
            return Err(Error::Token("issued for another client"));
        }
        if v["exp"].as_i64().unwrap_or(0) < unix_now() - EXP_LEEWAY_SECS {
            return Err(Error::Token("expired"));
        }
        if v["nonce"].as_str().is_none_or(|n| !same(n, nonce)) {
            return Err(Error::Token("the nonce is not this sign-in's"));
        }
        let subject = v["sub"].as_str().filter(|s| !s.is_empty()).ok_or(Error::Token("no subject"))?.to_string();
        let text = |name: &str| v[name].as_str().map(str::to_string);
        Ok(Identity {
            subject,
            username: text("preferred_username").unwrap_or_default(),
            name: text("name"),
            email: text("email"),
            email_verified: v["email_verified"].as_bool().unwrap_or(false),
            groups: v["groups"].as_array().map(|a| a.iter().filter_map(|g| g.as_str().map(str::to_string)).collect()).unwrap_or_default(),
        })
    }

    /// `client_secret_basic` (RFC 6749 §2.3.1).
    fn client_authorization(&self) -> String {
        let form_encoded = |s: &str| url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>();
        format!("Basic {}", STANDARD.encode(format!("{}:{}", form_encoded(&self.cfg.client_id), form_encoded(&self.secret))))
    }

    /// The apps the account `subject` may open, for the app switcher: [`Apps`] is the body of an
    /// app's `GET /api/apps`. The provider is asked with the app's client credentials, so this
    /// works for as long as the app's own session lives.
    ///
    /// A list is cached for a minute; while the provider cannot answer, the last one serves for
    /// up to 15 minutes. The list is empty when the provider has no such endpoint, and for an
    /// account that has never signed in to this client. An error means: show no menu, and log it.
    pub async fn apps(&self, subject: &str) -> Result<Apps, Error> {
        let fetch = async {
            tokio::time::timeout(APPS_TIMEOUT, self.fetch_apps(subject))
                .await
                .unwrap_or_else(|_| Err(Error::Provider(format!("apps: no answer within {} s", APPS_TIMEOUT.as_secs()))))
        };
        let apps = self.apps.get(subject, Instant::now(), fetch).await?;
        Ok(Apps { current: self.cfg.client_id.clone(), apps })
    }

    async fn fetch_apps(&self, subject: &str) -> Result<Vec<App>, Error> {
        let failed = |why: String| Error::Provider(format!("apps: {why}"));
        let mut d = self.metadata(false).await?.0;
        if d.kutup_apps_endpoint.is_none() {
            // it may have been upgraded since its metadata was cached
            d = self.metadata(true).await?.0;
        }
        let Some(endpoint) = d.kutup_apps_endpoint else { return Ok(Vec::new()) };
        // the request carries the client secret: only to the provider itself
        let origin = |u: &str| url::Url::parse(u).ok().map(|u| u.origin());
        if origin(&endpoint) != origin(self.cfg.issuer()) {
            return Err(failed(format!("the endpoint {endpoint} is not on the issuer's origin")));
        }
        let mut resp = self
            .http
            .post(&endpoint)
            .header(reqwest::header::AUTHORIZATION, self.client_authorization())
            .form(&[("sub", subject)])
            .send()
            .await
            .map_err(|e| failed(with_causes(&e)))?;
        if !resp.status().is_success() {
            return Err(failed(format!("the provider answered {}", resp.status())));
        }
        let mut body = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|e| failed(with_causes(&e)))? {
            if body.len() + chunk.len() > APPS_MAX_BYTES {
                return Err(failed("the answer is too large".into()));
            }
            body.extend_from_slice(&chunk);
        }
        apps::parse(&body).ok_or_else(|| failed("the answer is not a list of apps".into()))
    }

    /// The people who may use this app, and their groups, as the provider lists them for it
    /// (`kutup_directory_endpoint`, which the provider enables per client). For sharing with
    /// someone who has not signed in yet, and for noticing who was disabled or removed: a
    /// subject that is no longer listed has lost access.
    ///
    /// `Ok(None)`: the provider has no directory, or not for this client (403). Not cached: an
    /// app asks every few minutes. An entry that is not as described is left out.
    pub async fn directory(&self) -> Result<Option<Directory>, Error> {
        let failed = |why: String| Error::Provider(format!("directory: {why}"));
        let mut d = self.metadata(false).await?.0;
        if d.kutup_directory_endpoint.is_none() {
            d = self.metadata(true).await?.0;
        }
        let Some(endpoint) = d.kutup_directory_endpoint else { return Ok(None) };
        let origin = |u: &str| url::Url::parse(u).ok().map(|u| u.origin());
        if origin(&endpoint) != origin(self.cfg.issuer()) {
            return Err(failed(format!("the endpoint {endpoint} is not on the issuer's origin")));
        }
        let request = self.http.post(&endpoint).header(reqwest::header::AUTHORIZATION, self.client_authorization()).form::<[(&str, &str)]>(&[]).send();
        let mut resp = tokio::time::timeout(DIRECTORY_TIMEOUT, request).await.map_err(|_| failed("no answer".into()))?.map_err(|e| failed(with_causes(&e)))?;
        if resp.status() == reqwest::StatusCode::FORBIDDEN {
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Err(failed(format!("the provider answered {}", resp.status())));
        }
        let mut body = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|e| failed(with_causes(&e)))? {
            if body.len() + chunk.len() > DIRECTORY_MAX_BYTES {
                return Err(failed("the answer is too large".into()));
            }
            body.extend_from_slice(&chunk);
        }
        crate::directory::parse(&body).map(Some).ok_or_else(|| failed("the answer is not a directory".into()))
    }

    /// Where to send the browser when a user signs out of a session that began with this
    /// sign-in, so that the provider's session ends too (RP-initiated logout). `id_token` is
    /// [`Finished::id_token`] of that session: the provider takes it as `id_token_hint`, the
    /// proof that the request comes from the app, and then signs out without asking and returns
    /// to `<public url>/` (if that is registered as a post-logout redirect URI of the client).
    ///
    /// `None` when the provider has no end-session endpoint or cannot be reached: the app's own
    /// session ends either way.
    pub async fn end_session_url(&self, id_token: &str) -> Option<String> {
        let (d, _) = self.metadata(false).await.ok()?;
        let mut u = url::Url::parse(d.end_session_endpoint.as_deref()?).ok()?;
        u.query_pairs_mut()
            .append_pair("id_token_hint", id_token)
            .append_pair("client_id", &self.cfg.client_id)
            .append_pair("post_logout_redirect_uri", &self.post_logout_redirect_uri);
        Some(u.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::SigningKey;
    use p256::ecdsa::signature::Signer as _;

    fn sign(key: &SigningKey, kid: &str, claims: serde_json::Value) -> String {
        let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&serde_json::json!({"alg":"ES256","kid":kid})).unwrap());
        let c = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
        let sig: Signature = key.sign(format!("{h}.{c}").as_bytes());
        format!("{h}.{c}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()))
    }

    fn key(byte: u8) -> SigningKey {
        SigningKey::from_slice(&[byte; 32]).unwrap()
    }

    /// A client whose provider metadata is already there (no network).
    async fn client(tag: &str, end_session: Option<&str>) -> Oidc {
        let dir = std::env::temp_dir().join(format!("kutup-oidc-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("s"), "secret\n").unwrap();
        let cfg = OidcConfig {
            issuer: "https://account.example.com/".into(),
            client_id: "books".into(),
            client_secret_file: dir.join("s"),
            label: "Kutup".into(),
            password_login: true,
            auto_create: true,
            admin_group: "admins".into(),
            allowed_groups: vec![],
            session_hours: 24,
            ca_file: None,
        };
        let o = Oidc::new(cfg, "https://books.example.com/").unwrap();
        std::fs::remove_dir_all(&dir).ok();
        let d = Discovery {
            issuer: "https://account.example.com".into(),
            authorization_endpoint: "https://account.example.com/oauth2/authorize".into(),
            token_endpoint: "http://127.0.0.1:9/token".into(),
            jwks_uri: "http://127.0.0.1:9/jwks".into(),
            end_session_endpoint: end_session.map(str::to_string),
            kutup_apps_endpoint: None,
            kutup_directory_endpoint: None,
        };
        *o.metadata.write().await = Some(Metadata { d, keys: HashMap::from([("k1".to_string(), *key(7).verifying_key())]), fetched: Instant::now() });
        o
    }

    fn pending(created: Instant, client: Option<&str>) -> Pending {
        Pending { verifier: "v".into(), nonce: "n".into(), next: "/".into(), client: client.map(str::to_string), link: None, created }
    }

    fn good_claims() -> serde_json::Value {
        serde_json::json!({
            "iss": "https://account.example.com", "aud": "books", "exp": unix_now() + 60, "nonce": "n", "sub": "u1",
            "preferred_username": "alice", "name": "Alice A.", "email": "alice@example.com", "email_verified": true, "groups": ["admins", "family"],
        })
    }

    #[test]
    fn new_checks_the_configuration() {
        let dir = std::env::temp_dir().join(format!("kutup-oidc-new-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("empty"), " \n").unwrap();
        std::fs::write(dir.join("s"), "secret\n").unwrap();
        let cfg = |issuer: &str, file: &str, hours: u32| OidcConfig {
            issuer: issuer.into(),
            client_id: "books".into(),
            client_secret_file: dir.join(file),
            label: "Kutup".into(),
            password_login: true,
            auto_create: true,
            admin_group: "admins".into(),
            allowed_groups: vec![],
            session_hours: hours,
            ca_file: None,
        };
        let err = |c: OidcConfig| Oidc::new(c, "https://books.example.com").err().map(|e| e.to_string()).expect("refused");
        assert!(err(cfg("https://account.example.com", "missing", 24)).contains("client secret"));
        assert!(err(cfg("https://account.example.com", "empty", 24)).contains("empty"));
        assert!(err(cfg("account.example.com", "s", 24)).contains("issuer"));
        assert!(err(cfg("https://account.example.com", "s", 0)).contains("session_hours"));
        let o = Oidc::new(cfg("https://account.example.com", "s", 12), "https://books.example.com/").unwrap();
        assert_eq!(o.redirect_uri(), "https://books.example.com/auth/kutup/callback");
        assert_eq!(o.post_logout_redirect_uri(), "https://books.example.com/");
        assert_eq!(o.config().session_secs(), 12 * 3600);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn verifies_tokens() {
        let o = client("verify", None).await;
        let k = key(7);
        let good = good_claims();
        let who = o.verify(&sign(&k, "k1", good.clone()), "n").await.unwrap();
        assert_eq!((who.subject.as_str(), who.username.as_str()), ("u1", "alice"));
        assert_eq!((who.name.as_deref(), who.email.as_deref(), who.email_verified), (Some("Alice A."), Some("alice@example.com"), true));
        assert_eq!(who.groups, ["admins", "family"]);
        assert_eq!(who.admin(o.config()), Some(true));

        let refused = async |token: String, nonce: &str| o.verify(&token, nonce).await.expect_err("refused").to_string();
        assert!(refused(sign(&k, "k1", good.clone()), "other").await.contains("nonce"));
        let with = |name: &str, value: serde_json::Value| {
            let mut c = good.clone();
            c[name] = value;
            c
        };
        assert!(refused(sign(&k, "k1", with("nonce", serde_json::Value::Null)), "").await.contains("nonce"), "a token without nonce");
        assert!(refused(sign(&k, "k1", with("aud", "chat".into())), "n").await.contains("another client"));
        assert!(refused(sign(&k, "k1", with("aud", serde_json::json!(["chat", "drive"]))), "n").await.contains("another client"));
        assert!(o.verify(&sign(&k, "k1", with("aud", serde_json::json!(["chat", "books"]))), "n").await.is_ok());
        assert!(refused(sign(&k, "k1", with("iss", "https://evil.example".into())), "n").await.contains("someone else"));
        assert!(refused(sign(&k, "k1", with("exp", (unix_now() - 3600).into())), "n").await.contains("expired"));
        assert!(o.verify(&sign(&k, "k1", with("exp", (unix_now() - 30).into())), "n").await.is_ok(), "clock leeway");
        assert!(refused(sign(&k, "k1", with("exp", serde_json::Value::Null)), "n").await.contains("expired"), "a token without exp");
        assert!(refused(sign(&k, "k1", with("sub", "".into())), "n").await.contains("subject"));
        assert!(refused(sign(&key(8), "k1", good.clone()), "n").await.contains("signature"));
        // a token without claims the app does not need still identifies the account
        let bare = serde_json::json!({"iss":"https://account.example.com","aud":"books","exp":unix_now()+60,"nonce":"n","sub":"u2"});
        let who = o.verify(&sign(&k, "k1", bare), "n").await.unwrap();
        assert_eq!(who, Identity { subject: "u2".into(), ..Default::default() });

        // other algorithms and shapes
        let t = sign(&k, "k1", good.clone());
        let (h, rest) = t.split_once('.').unwrap();
        for alg in ["none", "HS256", "RS256"] {
            let forged = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&serde_json::json!({"alg": alg, "kid": "k1"})).unwrap());
            assert!(refused(format!("{forged}.{rest}"), "n").await.contains("ES256"), "{alg}");
        }
        assert!(refused(format!("{h}.{}", rest.split_once('.').unwrap().0), "n").await.contains("JWT"));
        assert!(refused(format!("{t}.x"), "n").await.contains("JWT"));
        assert!(refused("..".into(), "n").await.contains("header"));
        let (c, _) = rest.split_once('.').unwrap();
        assert!(refused(format!("{h}.{c}."), "n").await.contains("signature"));
    }

    #[tokio::test]
    async fn start_builds_the_authorize_url() {
        let o = client("start", None).await;
        let s = o.start("/books/3", Some("192.0.2.1"), None).await.unwrap();
        let u = url::Url::parse(&s.url).unwrap();
        assert!(s.url.starts_with("https://account.example.com/oauth2/authorize?"));
        let q: HashMap<_, _> = u.query_pairs().into_owned().collect();
        assert_eq!(q["response_type"], "code");
        assert_eq!(q["client_id"], "books");
        assert_eq!(q["redirect_uri"], "https://books.example.com/auth/kutup/callback");
        assert_eq!(q["scope"], "openid profile email groups");
        assert_eq!(q["code_challenge_method"], "S256");
        assert_eq!(q["state"], s.state);
        let p = o.take(&s.state, Some(&s.state)).unwrap();
        assert_eq!(q["code_challenge"], URL_SAFE_NO_PAD.encode(Sha256::digest(p.verifier.as_bytes())), "PKCE S256");
        assert_eq!(q["nonce"], p.nonce);
        assert_eq!((p.next.as_str(), p.link, p.client.as_deref()), ("/books/3", None, Some("192.0.2.1")));
        assert!(p.verifier.len() >= 43 && s.state.len() >= 32 && p.nonce.len() >= 32);

        // a hostile `next` lands on /; a link request comes back as it went in
        let link = Link { user_id: 7, session: "hash".into() };
        let s = o.start("//evil.example", None, Some(link.clone())).await.unwrap();
        let p = o.take(&s.state, Some(&s.state)).unwrap();
        assert_eq!((p.next.as_str(), p.link, p.client), ("/", Some(link), None));
        let other = o.start("/", None, None).await.unwrap();
        assert_ne!(other.state, s.state);
    }

    #[tokio::test]
    async fn callback_needs_the_browsers_state_cookie() {
        let o = client("state", None).await;
        o.remember("s1".into(), pending(Instant::now(), None));
        for cookie in [None, Some("s2"), Some(""), Some("s1x")] {
            assert!(matches!(o.take("s1", cookie), Err(Error::NotThisBrowser)), "{cookie:?}");
        }
        assert!(o.take("s1", Some("s1")).is_ok(), "a foreign callback does not use up the sign-in");
        assert!(matches!(o.take("s1", Some("s1")), Err(Error::UnknownState)), "single use");
        assert!(matches!(o.take("nope", Some("nope")), Err(Error::UnknownState)));
        // through the public function, before any request goes out
        let s = o.start("/", None, None).await.unwrap();
        let e = o.finish("code", &s.state, Some("another")).await.unwrap_err();
        assert!(matches!(e, Error::NotThisBrowser) && e.to_string().contains("state cookie"));
        assert!(o.pending.lock().unwrap().contains_key(&s.state));
        assert!(matches!(o.finish("code", "unknown", Some("unknown")).await, Err(Error::UnknownState)));
    }

    #[tokio::test]
    async fn a_sign_in_expires() {
        let o = client("expiry", None).await;
        let Some(long_ago) = Instant::now().checked_sub(PENDING + Duration::from_secs(1)) else { return };
        o.pending.lock().unwrap().insert("old".into(), pending(long_ago, None));
        assert!(matches!(o.take("old", Some("old")), Err(Error::UnknownState)));
        o.pending.lock().unwrap().insert("old".into(), pending(long_ago, None));
        o.remember("new".into(), pending(Instant::now(), None));
        assert_eq!(o.pending.lock().unwrap().len(), 1, "expired entries are dropped when a sign-in starts");
    }

    #[tokio::test]
    async fn pending_sign_ins_are_bounded() {
        let o = client("bound", None).await;
        let t0 = Instant::now();
        let ms = Duration::from_millis;
        // per client: the oldest of that client goes, other clients are not affected
        o.remember("mine".into(), pending(t0, Some("192.0.2.1")));
        o.remember("anonymous".into(), pending(t0, None));
        for i in 0..MAX_PENDING_PER_CLIENT + 5 {
            o.remember(format!("flood{i}"), pending(t0 + ms(1 + i as u64), Some("198.51.100.7")));
        }
        {
            let p = o.pending.lock().unwrap();
            assert_eq!(p.values().filter(|x| x.client.as_deref() == Some("198.51.100.7")).count(), MAX_PENDING_PER_CLIENT);
            assert!(p.contains_key("mine") && p.contains_key("anonymous"));
            assert!(!p.contains_key("flood0") && p.contains_key(&format!("flood{}", MAX_PENDING_PER_CLIENT + 4)), "the newest stay");
        }
        // in total: the oldest of all goes
        o.pending.lock().unwrap().clear();
        o.remember("oldest".into(), pending(t0, None));
        for i in 0..MAX_PENDING - 1 {
            o.pending.lock().unwrap().insert(format!("s{i}"), pending(t0 + ms(1), None));
        }
        o.remember("newest".into(), pending(t0 + ms(2), None));
        let p = o.pending.lock().unwrap();
        assert_eq!(p.len(), MAX_PENDING);
        assert!(!p.contains_key("oldest") && p.contains_key("s0") && p.contains_key("newest"));
    }

    #[test]
    fn next_must_be_a_local_path() {
        for ok in ["/", "/books/3", "/a?b=c&d=e#f", "/a/b//c", "/%2f%2fevil.example", "/books?q=a%20b&sort=title#top", "/ü", "/kitap/çöl"] {
            assert_eq!(safe_next(Some(ok)), ok, "{ok:?}");
        }
        let long = format!("/{}", "a".repeat(2047));
        for bad in [
            "",
            "books",
            " /a",
            "https://evil.example",
            "//evil.example",
            "/\\evil.example",
            "/\t/evil.example",
            "/\n/evil.example",
            "/\r\n/evil.example",
            "/a\\b",
            "/a\nSet-Cookie: x=y",
            "/\r\nSet-Cookie: a=b",
            "/a\rb",
            "/a\0b",
            "/a\u{7f}b",
            "/a\u{85}b",
            long.as_str(),
        ] {
            assert_eq!(safe_next(Some(bad)), "/", "{bad:?}");
        }
        assert_eq!(safe_next(Some(&long[..2047])).len(), 2047);
        assert_eq!(safe_next(None), "/");
        // whatever comes out is a valid Location header value
        for s in ["/a\nb", "/\t/x", "/ok", "/\u{0}", "/ü"] {
            assert!(reqwest::header::HeaderValue::from_str(safe_next(Some(s))).is_ok());
        }
    }

    #[test]
    fn state_cookie_shape() {
        assert_eq!(state_cookie("abc", true), "kutup_oidc_state=abc; Path=/auth/kutup; HttpOnly; SameSite=Lax; Max-Age=600; Secure");
        assert_eq!(state_cookie("abc", false), "kutup_oidc_state=abc; Path=/auth/kutup; HttpOnly; SameSite=Lax; Max-Age=600");
        assert_eq!(clear_state_cookie(true), "kutup_oidc_state=; Path=/auth/kutup; HttpOnly; SameSite=Lax; Max-Age=0; Secure");
        assert!(!clear_state_cookie(false).contains("Secure"));
        assert!(CALLBACK_PATH.starts_with(STATE_COOKIE_PATH), "the cookie reaches the callback");
        assert_eq!(state_from_cookies(["a=1; kutup_oidc_state=abc; b=2"]).as_deref(), Some("abc"));
        assert_eq!(state_from_cookies(["a=1", "kutup_oidc_state=xyz"]).as_deref(), Some("xyz"));
        assert_eq!(state_from_cookies(["a=1; kutup_oidc_state=abc", "b=2"]).as_deref(), Some("abc"));
        assert_eq!(state_from_cookies(["kutup_oidc_state="]), None);
        assert_eq!(state_from_cookies(["kutup_oidc_state=; x_kutup_oidc_state=no"]), None);
        assert_eq!(state_from_cookies(["other=abc"]), None);
        assert_eq!(state_from_cookies(Vec::<&str>::new()), None);
        assert!(same("abc", "abc") && !same("abc", "abd") && !same("abc", "abcd") && !same("abc", "ab"));
    }

    #[tokio::test]
    async fn end_session_url_carries_the_hint() {
        let o = client("logout", Some("https://account.example.com/oauth2/logout")).await;
        let u = url::Url::parse(&o.end_session_url("h.c.s").await.unwrap()).unwrap();
        assert_eq!(&u[..url::Position::AfterPath], "https://account.example.com/oauth2/logout");
        let q: Vec<_> = u.query_pairs().into_owned().collect();
        let expected = [("id_token_hint", "h.c.s"), ("client_id", "books"), ("post_logout_redirect_uri", "https://books.example.com/")];
        assert_eq!(q, expected.map(|(k, v)| (k.to_string(), v.to_string())));
        assert_eq!(client("nologout", None).await.end_session_url("h.c.s").await, None, "a provider without the endpoint");
    }
}
