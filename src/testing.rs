//! A provider that runs inside the test process (feature `test-util`): discovery document, JWKS
//! a token endpoint that checks the client's secret, the redirect URI and PKCE and signs a real
//! ES256 ID token, and the apps endpoint. For the tests of this crate and of the apps; not for anything else.
//!
//! ```no_run
//! # async fn demo() -> Result<(), kutup_home_oidc_client::Error> {
//! use kutup_home_oidc_client::{Oidc, testing::FakeProvider};
//! let provider = FakeProvider::start().await;
//! let oidc = Oidc::new(provider.config("books"), "https://books.example.com")?;
//! let started = oidc.start("/", None, None).await?;
//! let back = provider.authorize(&started.url); // the user signs in at the provider
//! let done = oidc.finish(&back.code, &back.state, Some(&started.state)).await?;
//! assert_eq!(done.identity.username, "alice");
//! # Ok(()) }
//! ```

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{Signature, SigningKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::OidcConfig;

/// The secret of every client of the fake provider.
pub const CLIENT_SECRET: &str = "fake-provider-client-secret";

/// What the provider sends to the app's callback after the user signed in.
#[derive(Debug, Clone)]
pub struct Callback {
    pub code: String,
    pub state: String,
}

struct Grant {
    client_id: String,
    redirect_uri: String,
    challenge: String,
    nonce: String,
}

struct State {
    user: Value,
    overrides: serde_json::Map<String, Value>,
    grants: HashMap<String, Grant>,
    key: SigningKey,
    kid: String,
    keys_served: Vec<(String, SigningKey)>,
    /// `None`: no apps endpoint.
    apps: Option<HashMap<String, Value>>,
    apps_requests: usize,
    /// `None`: no directory endpoint.
    directory: Option<Value>,
}

struct Inner {
    issuer: String,
    state: Mutex<State>,
}

pub struct FakeProvider {
    inner: Arc<Inner>,
    dir: PathBuf,
    server: tokio::task::JoinHandle<()>,
}

fn random_key() -> SigningKey {
    loop {
        let mut b = [0u8; 32];
        getrandom::fill(&mut b).expect("random");
        if let Ok(k) = SigningKey::from_slice(&b) {
            return k;
        }
    }
}

fn random_name() -> String {
    let mut b = [0u8; 12];
    getrandom::fill(&mut b).expect("random");
    URL_SAFE_NO_PAD.encode(b)
}

impl FakeProvider {
    /// Listens on a free port of 127.0.0.1. The user who "is signed in at the provider" is
    /// `alice` (subject `sub-alice`, group `admins`) until [`FakeProvider::sign_in_as`].
    pub async fn start() -> FakeProvider {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let issuer = format!("http://{}", listener.local_addr().expect("address"));
        let dir = std::env::temp_dir().join(format!("kutup-oidc-fake-{}-{}", std::process::id(), random_name()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        std::fs::write(dir.join("client-secret"), format!("{CLIENT_SECRET}\n")).expect("secret file");
        let key = random_key();
        let inner = Arc::new(Inner {
            issuer,
            state: Mutex::new(State {
                user: json!({}),
                overrides: Default::default(),
                grants: HashMap::new(),
                keys_served: vec![("key-1".into(), key.clone())],
                key,
                kid: "key-1".into(),
                apps: None,
                apps_requests: 0,
                directory: None,
            }),
        });
        let serving = inner.clone();
        let server = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let inner = serving.clone();
                tokio::spawn(async move {
                    let _ = serve(stream, &inner).await;
                });
            }
        });
        let p = FakeProvider { inner, dir, server };
        p.sign_in_as("sub-alice", "alice", &["admins"]);
        p
    }

    pub fn issuer(&self) -> &str {
        &self.inner.issuer
    }

    /// `[oidc]` for an app that is the client `client_id` of this provider, defaults otherwise.
    pub fn config(&self, client_id: &str) -> OidcConfig {
        OidcConfig {
            issuer: self.inner.issuer.clone(),
            client_id: client_id.into(),
            client_secret_file: self.dir.join("client-secret"),
            label: "Kutup Home".into(),
            password_login: true,
            auto_create: true,
            admin_group: "admins".into(),
            allowed_groups: vec![],
            session_hours: 24,
            ca_file: None,
        }
    }

    /// The provider has an apps endpoint from now on and answers `apps` (a JSON array) for
    /// `subject`; `Value::Null` makes it answer something that is no list.
    pub fn set_apps(&self, subject: &str, apps: Value) {
        self.inner.state.lock().unwrap().apps.get_or_insert_default().insert(subject.into(), apps);
    }

    /// The provider has a directory endpoint from now on and answers `directory` (the whole
    /// body, `{"users": [...], "groups": [...]}`); `Value::Null` makes it refuse with 403.
    pub fn set_directory(&self, directory: Value) {
        self.inner.state.lock().unwrap().directory = Some(directory);
    }

    /// How often the apps endpoint was asked.
    pub fn apps_requests(&self) -> usize {
        self.inner.state.lock().unwrap().apps_requests
    }

    /// The account that signs in at the provider from now on.
    pub fn sign_in_as(&self, subject: &str, username: &str, groups: &[&str]) {
        self.inner.state.lock().unwrap().user = json!({
            "sub": subject,
            "preferred_username": username,
            "name": username,
            "email": format!("{username}@example.com"),
            "email_verified": true,
            "groups": groups,
        });
    }

    /// Puts `value` in place of the claim `name` in every ID token from now on (`Value::Null`
    /// leaves the claim out): how tests get tokens with a wrong `aud`, `nonce`, `exp` or `iss`.
    pub fn set_claim(&self, name: &str, value: Value) {
        self.inner.state.lock().unwrap().overrides.insert(name.into(), value);
    }

    /// Back to tokens as the protocol wants them.
    pub fn clear_claims(&self) {
        self.inner.state.lock().unwrap().overrides.clear();
    }

    /// Signs with a new key from now on. `published`: the JWKS lists it (a key rotation); else
    /// tokens are signed with a key nobody can check.
    pub fn new_key(&self, published: bool) {
        let mut s = self.inner.state.lock().unwrap();
        s.key = random_key();
        s.kid = format!("key-{}", random_name());
        if published {
            let entry = (s.kid.clone(), s.key.clone());
            s.keys_served.push(entry);
        }
    }

    /// The user signs in at the provider: takes the authorize URL the app redirected to
    /// ([`crate::Started::url`]) and returns what the provider sends to the app's callback.
    /// Panics when the URL is not the authorization request the protocol asks for.
    pub fn authorize(&self, authorize_url: &str) -> Callback {
        let u = url::Url::parse(authorize_url).expect("authorize URL");
        assert_eq!(&u[..url::Position::AfterPath], format!("{}/oauth2/authorize", self.inner.issuer));
        let q: HashMap<String, String> = u.query_pairs().into_owned().collect();
        assert_eq!(q.get("response_type").map(String::as_str), Some("code"));
        assert_eq!(q.get("code_challenge_method").map(String::as_str), Some("S256"), "PKCE S256");
        assert!(q["scope"].split(' ').any(|s| s == "openid"), "scope openid");
        let code = random_name();
        let grant = Grant {
            client_id: q["client_id"].clone(),
            redirect_uri: q["redirect_uri"].clone(),
            challenge: q["code_challenge"].clone(),
            nonce: q["nonce"].clone(),
        };
        self.inner.state.lock().unwrap().grants.insert(code.clone(), grant);
        Callback { code, state: q["state"].clone() }
    }

    /// An ID token with exactly these claims, signed with the current key.
    pub fn sign(&self, claims: &Value) -> String {
        let s = self.inner.state.lock().unwrap();
        sign(&s.key, &s.kid, claims)
    }
}

impl Drop for FakeProvider {
    fn drop(&mut self) {
        self.server.abort();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn sign(key: &SigningKey, kid: &str, claims: &Value) -> String {
    let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&json!({"alg": "ES256", "typ": "JWT", "kid": kid})).expect("json"));
    let c = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).expect("json"));
    let sig: Signature = key.sign(format!("{h}.{c}").as_bytes());
    format!("{h}.{c}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()))
}

fn unix_now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or_default()
}

/// One request per connection; just enough HTTP for reqwest.
async fn serve(mut stream: TcpStream, inner: &Inner) -> std::io::Result<()> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let (head_end, content_length) = loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..i]).to_ascii_lowercase();
            let len = head.lines().find_map(|l| l.strip_prefix("content-length:")).and_then(|v| v.trim().parse::<usize>().ok()).unwrap_or(0);
            break (i + 4, len);
        }
    };
    while buf.len() < head_end + content_length {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let body = String::from_utf8_lossy(&buf[head_end..]).into_owned();
    let mut first = head.lines().next().unwrap_or("").split(' ');
    let (method, path) = (first.next().unwrap_or(""), first.next().unwrap_or(""));
    let authorization = head.lines().find_map(|l| l.split_once(':').filter(|(k, _)| k.eq_ignore_ascii_case("authorization")).map(|(_, v)| v.trim().to_string()));

    let (status, answer) = match (method, path) {
        ("GET", "/.well-known/openid-configuration") => {
            let b = &inner.issuer;
            let mut document = json!({
                "issuer": b,
                "authorization_endpoint": format!("{b}/oauth2/authorize"),
                "token_endpoint": format!("{b}/oauth2/token"),
                "jwks_uri": format!("{b}/oauth2/jwks"),
                "end_session_endpoint": format!("{b}/oauth2/logout"),
            });
            if inner.state.lock().unwrap().apps.is_some() {
                document["kutup_apps_endpoint"] = json!(format!("{b}/oauth2/apps"));
            }
            if inner.state.lock().unwrap().directory.is_some() {
                document["kutup_directory_endpoint"] = json!(format!("{b}/oauth2/directory"));
            }
            ("200 OK", document)
        }
        ("GET", "/oauth2/jwks") => {
            let s = inner.state.lock().unwrap();
            let keys: Vec<Value> = s
                .keys_served
                .iter()
                .map(|(kid, key)| {
                    let point = key.verifying_key().to_sec1_point(false);
                    let b = point.as_bytes();
                    json!({"kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": kid,
                           "x": URL_SAFE_NO_PAD.encode(&b[1..33]), "y": URL_SAFE_NO_PAD.encode(&b[33..65])})
                })
                .collect();
            ("200 OK", json!({ "keys": keys }))
        }
        ("POST", "/oauth2/token") => match token(inner, authorization.as_deref(), &body) {
            Ok(v) => ("200 OK", v),
            Err((error, description)) => ("400 Bad Request", json!({"error": error, "error_description": description})),
        },
        ("POST", "/oauth2/apps") => apps(inner, authorization.as_deref(), &body),
        ("POST", "/oauth2/directory") => {
            let basic = authorization.as_deref().and_then(|a| a.strip_prefix("Basic ")).and_then(|b| STANDARD.decode(b).ok()).and_then(|b| String::from_utf8(b).ok());
            match inner.state.lock().unwrap().directory.clone() {
                _ if basic.as_deref().and_then(|b| b.split_once(':')).map(|(_, secret)| secret) != Some(CLIENT_SECRET) => ("401 Unauthorized", json!({"error": "invalid_client"})),
                Some(Value::Null) | None => ("403 Forbidden", json!({"error": "unauthorized_client"})),
                Some(d) => ("200 OK", d),
            }
        }
        _ => ("404 Not Found", json!({"error": "not_found"})),
    };
    let answer = serde_json::to_vec(&answer).expect("json");
    let head = format!("HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", answer.len());
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(&answer).await?;
    stream.shutdown().await
}

fn apps(inner: &Inner, authorization: Option<&str>, body: &str) -> (&'static str, Value) {
    let f: HashMap<String, String> = url::form_urlencoded::parse(body.as_bytes()).into_owned().collect();
    let mut s = inner.state.lock().unwrap();
    s.apps_requests += 1;
    let basic = authorization.and_then(|a| a.strip_prefix("Basic ")).and_then(|b| STANDARD.decode(b).ok()).and_then(|b| String::from_utf8(b).ok());
    if basic.as_deref().and_then(|b| b.split_once(':')).map(|(_, secret)| secret) != Some(CLIENT_SECRET) {
        return ("401 Unauthorized", json!({"error": "invalid_client"}));
    }
    let of_subject = f.get("sub").and_then(|sub| s.apps.as_ref()?.get(sub)).cloned();
    ("200 OK", json!({ "apps": of_subject.unwrap_or_else(|| json!([])) }))
}

fn token(inner: &Inner, authorization: Option<&str>, body: &str) -> Result<Value, (&'static str, &'static str)> {
    let f: HashMap<String, String> = url::form_urlencoded::parse(body.as_bytes()).into_owned().collect();
    let field = |name: &str| f.get(name).map(String::as_str).unwrap_or("");
    let mut s = inner.state.lock().unwrap();
    // a code is single use, whatever comes of the request
    let grant = s.grants.remove(field("code")).ok_or(("invalid_grant", "unknown code"))?;
    let basic = authorization.and_then(|a| a.strip_prefix("Basic ")).and_then(|b| STANDARD.decode(b).ok()).and_then(|b| String::from_utf8(b).ok());
    let form_encoded = |s: &str| url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>();
    if basic.as_deref() != Some(format!("{}:{}", form_encoded(&grant.client_id), form_encoded(CLIENT_SECRET)).as_str()) {
        return Err(("invalid_client", "client authentication failed"));
    }
    if field("grant_type") != "authorization_code" {
        return Err(("unsupported_grant_type", "authorization_code only"));
    }
    if field("redirect_uri") != grant.redirect_uri {
        return Err(("invalid_grant", "redirect_uri differs"));
    }
    if URL_SAFE_NO_PAD.encode(Sha256::digest(field("code_verifier").as_bytes())) != grant.challenge {
        return Err(("invalid_grant", "PKCE verification failed"));
    }
    let now = unix_now();
    let mut claims = s.user.as_object().cloned().unwrap_or_default();
    claims.insert("iss".into(), json!(inner.issuer));
    claims.insert("aud".into(), json!(grant.client_id));
    claims.insert("iat".into(), json!(now));
    claims.insert("exp".into(), json!(now + 300));
    claims.insert("nonce".into(), json!(grant.nonce));
    for (k, v) in &s.overrides {
        if v.is_null() {
            claims.remove(k);
        } else {
            claims.insert(k.clone(), v.clone());
        }
    }
    let id_token = sign(&s.key, &s.kid, &Value::Object(claims));
    Ok(json!({"access_token": random_name(), "token_type": "Bearer", "expires_in": 300, "id_token": id_token}))
}
