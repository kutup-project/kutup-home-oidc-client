# Security policy

## Reporting a vulnerability

Please report security problems privately through GitHub's private vulnerability reporting:
open the repository's **Security** tab and choose **Report a vulnerability**
(<https://github.com/kutup-project/kutup-home-oidc-client/security/advisories/new>).

Do not open a public issue or pull request for a vulnerability, and do not send it by e-mail.

A useful report says which commit is affected, what an attacker can do, and how to reproduce
it (a request, a token, a short test). You will get an answer in the advisory thread; fixes
are published together with the advisory.

This is a small project maintained in spare time. Reports are read and answered as time
allows; there is no bounty.

## Supported versions

Only the latest commit on the default branch is supported. There are no maintenance branches.
The apps name the commit they are built with in their `Cargo.toml`.

## Scope

In scope: everything in `src/`: the authorization code flow (state, nonce, PKCE, the state
cookie), the verification of ID tokens, the check of the place to land after sign-in, the
bound on sign-ins in progress, and the sign-out URL.

Out of scope: the provider, the apps that use the crate (report those in their own
repositories), and the provider in `src/testing.rs`, which exists for tests only and is not
compiled into the apps.
