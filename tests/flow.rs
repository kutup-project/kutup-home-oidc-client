//! The whole authorization code flow against a provider inside the test process: discovery,
//! JWKS, code exchange with client authentication and PKCE, and a real ES256 ID token.

use kutup_home_oidc_client::testing::FakeProvider;
use kutup_home_oidc_client::{Error, Link, Oidc, OidcConfig, state_cookie, state_from_cookies};
use serde_json::json;

const APP: &str = "https://books.example.com";

async fn setup() -> (FakeProvider, Oidc) {
    let provider = FakeProvider::start().await;
    let oidc = Oidc::new(provider.config("books"), APP).unwrap();
    (provider, oidc)
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
}

/// A sign-in up to the callback: what the provider sends back, and the browser's state cookie.
async fn to_callback(provider: &FakeProvider, oidc: &Oidc) -> (String, String, String) {
    let started = oidc.start("/books/3", None, None).await.unwrap();
    let back = provider.authorize(&started.url);
    // the browser stores the Set-Cookie header and sends the pair back
    let set_cookie = state_cookie(&started.state, true);
    let cookie = state_from_cookies([set_cookie.split(';').next().unwrap()]).unwrap();
    (back.code, back.state, cookie)
}

#[tokio::test]
async fn happy_path() {
    let (provider, oidc) = setup().await;
    provider.sign_in_as("sub-1", "alice", &["admins", "family"]);
    let (code, state, cookie) = to_callback(&provider, &oidc).await;
    let done = oidc.finish(&code, &state, Some(&cookie)).await.unwrap();
    let who = &done.identity;
    assert_eq!((who.subject.as_str(), who.username.as_str()), ("sub-1", "alice"));
    assert_eq!((who.name.as_deref(), who.email.as_deref(), who.email_verified), (Some("alice"), Some("alice@example.com"), true));
    assert_eq!(who.groups, ["admins", "family"]);
    assert_eq!(who.admin(oidc.config()), Some(true));
    assert!(who.allowed(oidc.config()));
    assert_eq!((done.next.as_str(), &done.link), ("/books/3", &None));
    assert_eq!(done.id_token.split('.').count(), 3, "the raw ID token comes back");

    // signing out: the provider gets the token it issued, and where to return to
    let logout = url::Url::parse(&oidc.end_session_url(&done.id_token).await.unwrap()).unwrap();
    assert_eq!(&logout[..url::Position::AfterPath], format!("{}/oauth2/logout", provider.issuer()));
    let q: std::collections::HashMap<_, _> = logout.query_pairs().into_owned().collect();
    assert_eq!(q["id_token_hint"], done.id_token);
    assert_eq!(q["client_id"], "books");
    assert_eq!(q["post_logout_redirect_uri"], "https://books.example.com/");

    // a link request travels with the sign-in
    let link = Link { user_id: 42, session: "session-hash".into() };
    let started = oidc.start("/settings", Some("192.0.2.1"), Some(link.clone())).await.unwrap();
    let back = provider.authorize(&started.url);
    let done = oidc.finish(&back.code, &back.state, Some(&started.state)).await.unwrap();
    assert_eq!((done.next.as_str(), done.link), ("/settings", Some(link)));
}

#[tokio::test]
async fn wrong_state_cookie() {
    let (provider, oidc) = setup().await;
    let (code, state, cookie) = to_callback(&provider, &oidc).await;
    // another browser: no cookie, or the cookie of its own sign-in
    let other = oidc.start("/", None, None).await.unwrap().state;
    for foreign in [None, Some(other.as_str()), Some("")] {
        assert!(matches!(oidc.finish(&code, &state, foreign).await, Err(Error::NotThisBrowser)), "{foreign:?}");
    }
    // which did not use up the sign-in of the browser that started it
    assert_eq!(oidc.finish(&code, &state, Some(&cookie)).await.unwrap().identity.username, "alice");
}

#[tokio::test]
async fn replayed_state() {
    let (provider, oidc) = setup().await;
    let (code, state, cookie) = to_callback(&provider, &oidc).await;
    oidc.finish(&code, &state, Some(&cookie)).await.unwrap();
    assert!(matches!(oidc.finish(&code, &state, Some(&cookie)).await, Err(Error::UnknownState)), "the same callback again");
    // a state that failed once is used up too: a second code does not revive it
    let started = oidc.start("/", None, None).await.unwrap();
    let back = provider.authorize(&started.url);
    assert!(matches!(oidc.finish("not-the-code", &back.state, Some(&started.state)).await, Err(Error::Exchange(_))));
    assert!(matches!(oidc.finish(&back.code, &back.state, Some(&started.state)).await, Err(Error::UnknownState)));
    assert!(matches!(oidc.finish(&code, "never-issued", Some("never-issued")).await, Err(Error::UnknownState)));
}

#[tokio::test]
async fn wrong_nonce() {
    let (provider, oidc) = setup().await;
    for nonce in [json!("the-nonce-of-another-sign-in"), json!(null), json!(7)] {
        provider.set_claim("nonce", nonce.clone());
        let (code, state, cookie) = to_callback(&provider, &oidc).await;
        let e = oidc.finish(&code, &state, Some(&cookie)).await.unwrap_err();
        assert!(matches!(e, Error::Token(_)) && e.to_string().contains("nonce"), "{nonce}: {e}");
    }
}

#[tokio::test]
async fn wrong_audience() {
    let (provider, oidc) = setup().await;
    for aud in [json!("chat"), json!(["chat", "drive"]), json!(null)] {
        provider.set_claim("aud", aud.clone());
        let (code, state, cookie) = to_callback(&provider, &oidc).await;
        let e = oidc.finish(&code, &state, Some(&cookie)).await.unwrap_err();
        assert!(matches!(e, Error::Token(_)) && e.to_string().contains("another client"), "{aud}: {e}");
    }
    provider.set_claim("aud", json!(["chat", "books"]));
    let (code, state, cookie) = to_callback(&provider, &oidc).await;
    assert!(oidc.finish(&code, &state, Some(&cookie)).await.is_ok(), "one of several audiences");
}

#[tokio::test]
async fn expired_token() {
    let (provider, oidc) = setup().await;
    for exp in [json!(now() - 3600), json!(null)] {
        provider.set_claim("exp", exp.clone());
        let (code, state, cookie) = to_callback(&provider, &oidc).await;
        let e = oidc.finish(&code, &state, Some(&cookie)).await.unwrap_err();
        assert!(matches!(e, Error::Token(_)) && e.to_string().contains("expired"), "{exp}: {e}");
    }
}

#[tokio::test]
async fn wrong_issuer_and_signature() {
    let (provider, oidc) = setup().await;
    provider.set_claim("iss", json!("https://evil.example"));
    let (code, state, cookie) = to_callback(&provider, &oidc).await;
    let e = oidc.finish(&code, &state, Some(&cookie)).await.unwrap_err();
    assert!(e.to_string().contains("someone else"), "{e}");
    provider.clear_claims();

    // a key the provider does not publish
    provider.new_key(false);
    let (code, state, cookie) = to_callback(&provider, &oidc).await;
    let e = oidc.finish(&code, &state, Some(&cookie)).await.unwrap_err();
    assert!(e.to_string().contains("unknown key"), "{e}");

    // a rotated key that it does publish is picked up without waiting for the cache
    provider.new_key(true);
    let (code, state, cookie) = to_callback(&provider, &oidc).await;
    assert!(oidc.finish(&code, &state, Some(&cookie)).await.is_ok());
}

#[tokio::test]
async fn the_client_proves_itself_to_the_token_endpoint() {
    let provider = FakeProvider::start().await;
    // wrong client secret
    let dir = std::env::temp_dir().join(format!("kutup-oidc-flow-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("wrong"), "not the secret").unwrap();
    let oidc = Oidc::new(OidcConfig { client_secret_file: dir.join("wrong"), ..provider.config("books") }, APP).unwrap();
    std::fs::remove_dir_all(&dir).ok();
    let (code, state, cookie) = to_callback(&provider, &oidc).await;
    let e = oidc.finish(&code, &state, Some(&cookie)).await.unwrap_err();
    assert!(matches!(e, Error::Exchange(_)) && e.to_string().contains("client authentication failed"), "{e}");

    // a code issued to another client's sign-in (another redirect URI and PKCE verifier)
    let books = Oidc::new(provider.config("books"), APP).unwrap();
    let chat = Oidc::new(provider.config("chat"), "https://chat.example.com").unwrap();
    let theirs = chat.start("/", None, None).await.unwrap();
    let stolen = provider.authorize(&theirs.url);
    let mine = books.start("/", None, None).await.unwrap();
    provider.authorize(&mine.url);
    assert!(matches!(books.finish(&stolen.code, &mine.state, Some(&mine.state)).await, Err(Error::Exchange(_))));
}

#[tokio::test]
async fn a_provider_that_is_not_there() {
    let provider = FakeProvider::start().await;
    let mut cfg = provider.config("books");
    cfg.issuer = "http://127.0.0.1:9".into();
    let oidc = Oidc::new(cfg, APP).unwrap();
    assert!(matches!(oidc.start("/", None, None).await, Err(Error::Provider(_))));
    assert_eq!(oidc.end_session_url("h.c.s").await, None);

    // a discovery document that names another issuer is not believed
    let mut cfg = provider.config("books");
    cfg.issuer = provider.issuer().replace("127.0.0.1", "localhost");
    let e = Oidc::new(cfg, APP).unwrap().start("/", None, None).await.unwrap_err();
    assert!(e.to_string().contains("issuer mismatch"), "{e}");
}

#[test]
fn the_config_section_parses() {
    let minimal: OidcConfig = toml::from_str(
        r#"issuer = "https://account.example.com"
           client_id = "books"
           client_secret_file = "/etc/app/oidc-client-secret""#,
    )
    .unwrap();
    assert_eq!((minimal.label.as_str(), minimal.password_login, minimal.auto_create), ("Kutup Home", true, true));
    assert_eq!((minimal.admin_group.as_str(), minimal.allowed_groups.len(), minimal.session_hours), ("admins", 0, 24));
    let full: OidcConfig = toml::from_str(
        r#"issuer = "https://account.example.com"
           client_id = "books"
           client_secret_file = "/etc/app/oidc-client-secret"
           label = "Home"
           password_login = false
           auto_create = false
           admin_group = ""
           allowed_groups = ["family"]
           session_hours = 8
           ca_file = "/etc/ssl/private-ca.pem""#,
    )
    .unwrap();
    assert_eq!((full.admin_group.as_str(), full.session_secs()), ("", 8 * 3600));
    assert_eq!(minimal.ca_file, None);
    assert_eq!(full.ca_file.as_deref(), Some(std::path::Path::new("/etc/ssl/private-ca.pem")));
    assert!(toml::from_str::<OidcConfig>("issuer = \"https://account.example.com\"\nclient_id = \"x\"\nclient_secret_file = \"/x\"\nadmin_groups = \"a\"").is_err(), "unknown keys are errors");
}

#[tokio::test]
async fn apps_for_the_switcher() {
    let (provider, oidc) = setup().await;
    assert!(oidc.apps("sub-other").await.unwrap().apps.is_empty(), "a provider without the endpoint");

    // the provider was upgraded; its discovery document is asked again
    provider.set_apps("sub-alice", json!([{"id": "books", "name": "Books", "url": "https://books.example.com/", "kind": "oidc", "icon": "book"}]));
    let got = oidc.apps("sub-alice").await.unwrap();
    assert_eq!((got.current.as_str(), got.apps.len(), got.apps[0].icon.as_deref()), ("books", 1, Some("book")));
    assert_eq!(oidc.apps("sub-alice").await.unwrap(), got);
    assert_eq!(provider.apps_requests(), 1, "cached");

    // signing in drops what was cached for that account
    let (code, state, cookie) = to_callback(&provider, &oidc).await;
    oidc.finish(&code, &state, Some(&cookie)).await.unwrap();
    oidc.apps("sub-alice").await.unwrap();
    assert_eq!(provider.apps_requests(), 2);

    provider.set_apps("sub-broken", serde_json::Value::Null);
    assert!(matches!(oidc.apps("sub-broken").await, Err(Error::Provider(_))));

    let mut cfg = provider.config("books");
    let wrong = std::env::temp_dir().join(format!("kutup-oidc-apps-secret-{}", std::process::id()));
    std::fs::write(&wrong, "not the secret").unwrap();
    cfg.client_secret_file = wrong.clone();
    let intruder = Oidc::new(cfg, APP).unwrap();
    std::fs::remove_file(&wrong).ok();
    assert!(matches!(intruder.apps("sub-alice").await, Err(Error::Provider(_))), "client authentication");
}

#[tokio::test]
async fn directory() {
    let (provider, oidc) = setup().await;
    assert_eq!(oidc.directory().await.unwrap(), None, "no endpoint");
    provider.set_directory(json!({
        "users": [{"sub": "sub-1", "username": "ali", "name": "Ali", "groups": ["family"]}, {"sub": ""}],
        "groups": ["family"],
    }));
    let d = oidc.directory().await.unwrap().unwrap();
    assert_eq!(d.users.len(), 1, "the broken entry is left out");
    assert_eq!((d.users[0].sub.as_str(), d.users[0].groups.as_slice()), ("sub-1", &["family".to_string()][..]));
    provider.set_directory(serde_json::Value::Null);
    assert_eq!(oidc.directory().await.unwrap(), None, "not enabled for this client");
}
