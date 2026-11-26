//! "Sign in with Kutup": the OpenID Connect client the Kutup Home apps share, for
//! kutup-home-account or any other provider that signs ID tokens with ES256.
//!
//! The flow, as an app uses it:
//!
//! 1. [`Oidc::start`] returns the provider's authorize URL (state, nonce, PKCE S256) and the
//!    state. The app redirects the browser there and sets [`state_cookie`].
//! 2. The provider redirects to `<public url>/auth/kutup/callback`. The app hands the `code`,
//!    the `state` and the value of the state cookie ([`state_from_cookies`]) to
//!    [`Oidc::finish`], which exchanges the code (client_secret_basic), verifies the ID token
//!    (signature through the provider's JWKS, `iss`, `aud`, `exp`, `nonce`) and returns
//!    [`Finished`]. The app clears the cookie ([`clear_state_cookie`]) whatever the outcome.
//! 3. The app finds its local user by [`Identity::subject`] and starts its own session. It keeps
//!    [`Finished::id_token`] with that session, so that signing out can also end the session at
//!    the provider ([`Oidc::end_session_url`]).
//! 4. For the app switcher, the app serves [`Oidc::apps`] of the signed-in user's subject as
//!    `GET /api/apps`.
//!
//! What the crate guarantees:
//!
//! - A callback only completes in the browser that started the sign-in (state cookie; login
//!   CSRF), and a callback from another browser does not use up the real one's sign-in.
//! - A state is single use and valid for ten minutes; sign-ins in progress are bounded per
//!   client and in total, so starting them (which needs no authentication) cannot grow memory.
//! - The place to land after sign-in is a local path ([`safe_next`]).
//! - The local user is found by the stable subject only. [`Identity::username`] names a user
//!   that is created at the first sign-in; it never selects an existing one. An existing user is
//!   linked on purpose: by its owner from a signed-in session ([`Link`]) or by an admin.
//!
//! The crate knows no web framework and no database: strings in, plain types out.

mod apps;
mod client;
mod config;
mod directory;
mod identity;
#[cfg(feature = "test-util")]
pub mod testing;

pub use apps::{App, Apps, Glyph};
pub use client::{
    CALLBACK_PATH, Error, Finished, Link, Oidc, STATE_COOKIE, Started, clear_state_cookie, safe_next, state_cookie,
    state_from_cookies,
};
pub use config::OidcConfig;
pub use directory::{Directory, Person};
pub use identity::{Identity, LinkRefusal, NewUser, SignInRefusal};
