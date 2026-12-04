<div align="center">

<img src="docs/kutup-mark.svg" alt="Kutup Home" width="96" />

# kutup-home-oidc-client

**The OpenID Connect client behind “Sign in with Kutup” in the Kutup Home apps.**

![Rust](https://img.shields.io/badge/Rust-1.88-000000?logo=rust) ![License](https://img.shields.io/badge/License-AGPL--3.0--only-green)

</div>

---

The OpenID Connect client ("Sign in with Kutup") shared by the **Kutup Home** apps
([kutup-home-ai-chat](https://github.com/kutup-project/kutup-home-ai-chat),
[kutup-home-ai-gateway](https://github.com/kutup-project/kutup-home-ai-gateway),
[kutup-home-books](https://github.com/kutup-project/kutup-home-books)). It signs users in through
[kutup-home-account](https://github.com/kutup-project/kutup-home-account) or any other OpenID
Connect provider that signs ID tokens with ES256.

It is a Rust library and not a program. It knows no web framework and no database: the app
hands it strings from the request and gets plain types back. The apps keep only their own
part: the routes, the mapping of an identity to a local user, and their session.

> **Status:** early (0.1.x), used by the three apps above. The API may change between commits;
> the apps name the commit they are built with.

## What it does

- Authorization code flow with PKCE (S256), `state` and `nonce`; the client authenticates to
  the token endpoint with `client_secret_basic`.
- Discovery (`/.well-known/openid-configuration`) and JWKS, cached for an hour and fetched
  again when a token names a key that is not among them (key rotation).
- TLS to the provider with the built-in public CAs, plus the CA in `ca_file` for a provider
  behind a private one.
- ID token verification: ES256 signature, `iss`, `aud`, `exp` (60 s leeway), `nonce`, a
  non-empty `sub`. Other algorithms are refused.
- A sign-in is bound to the browser that started it: the `state` is also set as a
  short-lived HttpOnly cookie and must come back with the callback (login CSRF). A callback
  from another browser fails and does not use up the real one's sign-in.
- A state is single use and valid for ten minutes. Sign-ins in progress are bounded (20 per
  client when the app names the client, 10 000 in total; the oldest is dropped), so starting
  them cannot grow memory or lock others out.
- `safe_next`: the place to land after sign-in is a local path, never another site.
- Groups: `allowed_groups` decides who may sign in; `admin_group` decides who is an admin
  (`""` leaves admin rights as the app has them).
- Account linking by the stable subject only. A username never selects an existing local
  user. `SignInRefusal` and `LinkRefusal` carry the codes and messages all apps show.
- App switcher: `apps(subject)` asks the provider, with the client's credentials, which apps the
  account may open (`kutup_apps_endpoint` in the discovery document; kutup-home-account has
  it). A list is cached for a minute and dropped when the account signs in. While the provider
  cannot answer, the last list serves for up to 15 minutes. A provider without the endpoint
  gives an empty list. What comes back is checked before it becomes links: http(s) only,
  bounded, and an icon is a name, never an address.
- RP-initiated logout: `end_session_url` builds the provider's sign-out URL with
  `id_token_hint`, `client_id` and `post_logout_redirect_uri`.

## Configuration

The apps embed `OidcConfig` as the `[oidc]` section of their configuration file:

```toml
[oidc]
issuer = "https://account.example.com"                    # required
client_id = "books"                                         # required
client_secret_file = "/etc/app/oidc-client-secret"          # required: file holding the client secret
label = "Kutup Home"        # name on the sign-in button
password_login = true       # keep the username + passphrase form as well
auto_create = true          # create a local user at the first sign-in of an account that is not linked
admin_group = "admins"      # members are admins, others are not, at every sign-in; "" = leave admin rights alone
allowed_groups = []         # only members of one of these groups may sign in; empty = everyone
session_hours = 24          # a session that began with this sign-in ends after this, used or not
# ca_file = "/etc/app/provider-ca.pem"   # only for a provider whose certificate is from a private CA
```

**The provider's certificate.** The provider is reached over HTTPS and its certificate is
checked against the public CAs built into the program (the Mozilla list; the system's
certificate store is not read). If the provider's certificate comes from a private CA (for example one you run for a home
network), name that CA's certificate in
`ca_file` (PEM, one or more certificates); it is then trusted as well. Without it every
sign-in ends with `login_error=unavailable`, and the app's log says that the certificate was
not accepted.

At the provider, register for the client:

- redirect URI: `<the app's public URL>/auth/kutup/callback`
- post-logout redirect URI: `<the app's public URL>/` (with the trailing slash)

## Using it

```toml
[dependencies]
kutup-home-oidc-client = { git = "https://github.com/kutup-project/kutup-home-oidc-client", rev = "<commit>" }
```

```rust
use kutup_home_oidc_client::{Oidc, Link, safe_next, state_cookie, clear_state_cookie, state_from_cookies};

// once, at start
let oidc = Oidc::new(config.oidc, "https://books.example.com")?;

// GET /auth/kutup/login?next=...
let started = oidc.start(safe_next(next), client_address, None).await?;
// -> redirect to started.url, Set-Cookie: state_cookie(&started.state, secure)

// GET /auth/kutup/callback?code=...&state=...
let cookie = state_from_cookies(cookie_header_values);
let done = oidc.finish(code, state, cookie.as_deref()).await?;
// -> Set-Cookie: clear_state_cookie(secure), whatever the outcome
// done.identity.subject finds the local user; done.id_token is kept with the app's session

// signing out of a session that began this way
if let Some(url) = oidc.end_session_url(&session_id_token).await { /* send the browser there */ }
```

Linking an existing local user: a signed-in session calls
`oidc.start("/settings", client, Some(Link { user_id, session }))`; `Finished::link` then
carries the request back, and the app links `identity.subject` to that user if the session is
still valid.

The public API:

| Item | What it is |
| --- | --- |
| `OidcConfig` | the `[oidc]` section; `session_secs()` |
| `Oidc::new(cfg, public_url)` | reads the client secret; no request yet |
| `Oidc::start(next, client, link)` | → `Started { url, state }` |
| `Oidc::finish(code, state, cookie_state)` | → `Finished { identity, id_token, next, link }` |
| `Oidc::apps(subject)` | → `Apps { current, apps: Vec<App> }`, the body of an app's `GET /api/apps` |
| `Oidc::end_session_url(id_token)` | → the provider's sign-out URL, if it has one |
| `Oidc::config()`, `redirect_uri()`, `post_logout_redirect_uri()` | what the client was built with |
| `Identity` | `subject`, `username`, `name`, `email`, `email_verified`, `groups`; `allowed(cfg)`, `admin(cfg)`, `new_user(cfg, username_valid, username_taken)` |
| `SignInRefusal`, `LinkRefusal` | why not, with `code()` for the redirect and `reason()` / `message()` |
| `state_cookie`, `clear_state_cookie`, `state_from_cookies`, `STATE_COOKIE` | the cookie that binds a sign-in to the browser |
| `safe_next` | a local path, or `/` |
| `Error` | `Config`, `Provider`, `NotThisBrowser`, `UnknownState`, `Exchange`, `Token` |

With the feature `test-util`, `testing::FakeProvider` is a provider inside the test process
(discovery, JWKS, a token endpoint that checks the client secret and PKCE and signs real
ES256 ID tokens). The apps use it in their own tests:

```toml
[dev-dependencies]
kutup-home-oidc-client = { git = "https://github.com/kutup-project/kutup-home-oidc-client", rev = "<commit>", features = ["test-util"] }
```

## Development

Rust 1.88 or newer.

```sh
cargo test
```

`tests/flow.rs` runs the whole flow against the fake provider: the happy path, a wrong state
cookie, a replayed state, a wrong nonce, a wrong audience, an expired token, a wrong issuer,
an unknown and a rotated signing key, a wrong client secret, and a provider that is not there.
`tests/private_ca.rs` runs a TLS provider with a certificate from a private CA (the test
certificates are in `tests/fixtures/tls`).

To try a change in an app before it is pushed, point the app at the working copy with a
`.cargo/config.toml` that is not committed:

```toml
[patch."https://github.com/kutup-project/kutup-home-oidc-client"]
kutup-home-oidc-client = { path = "../kutup-home-oidc-client" }
```

## License

**AGPL-3.0-only** — Copyright (c) 2026 Alperen Albayrak. See [LICENSE](LICENSE).

The Kutup names and the three-diamond mark are not granted by the AGPL; see [TRADEMARK.md](TRADEMARK.md).
