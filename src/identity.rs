use crate::OidcConfig;

/// Who signed in, from a verified ID token.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Identity {
    /// The account's stable ID at the provider (`sub`). The only thing that identifies it.
    pub subject: String,
    /// `preferred_username`: a name chosen at the provider. It names a local user created at the
    /// first sign-in and proves nothing about an existing one.
    pub username: String,
    pub name: Option<String>,
    pub email: Option<String>,
    /// The provider vouches for the address (false when the claim is missing).
    pub email_verified: bool,
    pub groups: Vec<String>,
}

/// The local user to create at an account's first sign-in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewUser {
    pub username: String,
    pub is_admin: bool,
}

impl Identity {
    /// May this account use the app (`allowed_groups`)?
    pub fn allowed(&self, cfg: &OidcConfig) -> bool {
        cfg.allowed_groups.is_empty() || cfg.allowed_groups.iter().any(|g| self.groups.contains(g))
    }

    /// Admin rights to set at this sign-in: `Some(member of admin_group)`, or `None` when
    /// `admin_group = ""` and the app's own setting stays.
    pub fn admin(&self, cfg: &OidcConfig) -> Option<bool> {
        (!cfg.admin_group.is_empty()).then(|| self.groups.contains(&cfg.admin_group))
    }

    /// The local user for an account that is not linked to one yet, or why there is none.
    /// `username_valid`: [`Identity::username`] can be a username in the app. `username_taken`:
    /// a local user has that name (it is not linked to this account, or the app would not ask).
    pub fn new_user(&self, cfg: &OidcConfig, username_valid: bool, username_taken: bool) -> Result<NewUser, SignInRefusal> {
        if !self.allowed(cfg) {
            return Err(SignInRefusal::NotAllowed);
        }
        if username_taken {
            return Err(SignInRefusal::UsernameTaken);
        }
        if !cfg.auto_create {
            return Err(SignInRefusal::NotLinked);
        }
        if !username_valid {
            return Err(SignInRefusal::UsernameInvalid);
        }
        Ok(NewUser { username: self.username.clone(), is_admin: self.admin(cfg).unwrap_or(false) })
    }
}

/// Why a verified sign-in gets no session in the app.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignInRefusal {
    /// Not in one of `allowed_groups`.
    NotAllowed,
    /// The local user is disabled.
    Disabled,
    /// A local user has the account's username and is not linked to it. Nothing is linked by
    /// name: that user links the account from a signed-in session, or an admin does.
    UsernameTaken,
    /// No local user is linked to the account and `auto_create` is off.
    NotLinked,
    /// The account's username cannot be a username in the app.
    UsernameInvalid,
}

impl SignInRefusal {
    /// Value of `login_error` in the redirect to the app's sign-in page.
    pub fn code(self) -> &'static str {
        match self {
            Self::NotAllowed | Self::Disabled => "denied",
            Self::UsernameTaken => "username_taken",
            Self::NotLinked => "not_linked",
            Self::UsernameInvalid => "username_invalid",
        }
    }

    /// For the app's log.
    pub fn reason(self) -> &'static str {
        match self {
            Self::NotAllowed => "the account is not in an allowed group",
            Self::Disabled => "the local user is disabled",
            Self::UsernameTaken => "a local user with this name exists and is not linked to the account",
            Self::NotLinked => "no local user is linked to the account and auto_create is off",
            Self::UsernameInvalid => "the account's username is not a valid username here",
        }
    }
}

/// Why a local user was not linked to an account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkRefusal {
    NoSuchUser,
    /// The local user is linked to another account (remove that link first).
    AlreadyLinked,
    /// The account is linked to another local user.
    InUse,
    /// The account is not in one of `allowed_groups`.
    NotAllowed,
    /// The session that asked for the link is gone.
    SessionEnded,
}

impl LinkRefusal {
    /// Value of `kutup_link` in the redirect to the app's settings page (a link that worked is
    /// [`LinkRefusal::LINKED`]).
    pub fn code(self) -> &'static str {
        match self {
            Self::AlreadyLinked => "already_linked",
            Self::InUse => "in_use",
            Self::NotAllowed => "denied",
            Self::NoSuchUser | Self::SessionEnded => "failed",
        }
    }

    /// Value of `kutup_link` after a link that worked.
    pub const LINKED: &'static str = "linked";

    /// Message of the app's API error (the frontends translate these exact texts).
    pub fn message(self) -> &'static str {
        match self {
            Self::NoSuchUser => "no such user",
            Self::AlreadyLinked => "this user is already linked to a Kutup account",
            Self::InUse => "that Kutup account is linked to another user",
            Self::NotAllowed => "that Kutup account may not use this app",
            Self::SessionEnded => "the session that asked for the link has ended",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(admin_group: &str, auto_create: bool, allowed: &[&str]) -> OidcConfig {
        OidcConfig {
            issuer: "https://accounts.example.com".into(),
            client_id: "app".into(),
            client_secret_file: "/nonexistent".into(),
            label: "Kutup".into(),
            password_login: true,
            auto_create,
            admin_group: admin_group.into(),
            allowed_groups: allowed.iter().map(|s| s.to_string()).collect(),
            session_hours: 24,
            ca_file: None,
        }
    }

    fn who(groups: &[&str]) -> Identity {
        Identity { subject: "s1".into(), username: "alice".into(), groups: groups.iter().map(|s| s.to_string()).collect(), ..Default::default() }
    }

    #[test]
    fn admin_group_is_synced_or_left_alone() {
        assert_eq!(who(&["admins"]).admin(&cfg("admins", true, &[])), Some(true));
        assert_eq!(who(&["users"]).admin(&cfg("admins", true, &[])), Some(false));
        assert_eq!(who(&[]).admin(&cfg("staff", true, &[])), Some(false));
        assert_eq!(who(&["admins"]).admin(&cfg("", true, &[])), None, "an empty admin_group leaves roles alone");
        assert_eq!(who(&[""]).admin(&cfg("", true, &[])), None, "and no group is called \"\"");
    }

    #[test]
    fn allowed_groups() {
        assert!(who(&[]).allowed(&cfg("admins", true, &[])));
        assert!(who(&["family", "x"]).allowed(&cfg("admins", true, &["readers", "family"])));
        assert!(!who(&["x"]).allowed(&cfg("admins", true, &["readers"])));
        assert!(!who(&[]).allowed(&cfg("admins", true, &["readers"])));
    }

    #[test]
    fn first_sign_in() {
        let open = cfg("admins", true, &[]);
        assert_eq!(who(&["admins"]).new_user(&open, true, false), Ok(NewUser { username: "alice".into(), is_admin: true }));
        assert_eq!(who(&[]).new_user(&open, true, false), Ok(NewUser { username: "alice".into(), is_admin: false }));
        assert!(!who(&["admins"]).new_user(&cfg("", true, &[]), true, false).unwrap().is_admin, "local roles: a new user is no admin");
        // a name that exists is never taken over, with or without auto_create
        assert_eq!(who(&["admins"]).new_user(&open, true, true), Err(SignInRefusal::UsernameTaken));
        assert_eq!(who(&[]).new_user(&cfg("admins", false, &[]), true, true), Err(SignInRefusal::UsernameTaken));
        assert_eq!(who(&[]).new_user(&cfg("admins", false, &[]), true, false), Err(SignInRefusal::NotLinked));
        assert_eq!(who(&[]).new_user(&cfg("admins", false, &[]), false, false), Err(SignInRefusal::NotLinked));
        assert_eq!(who(&[]).new_user(&open, false, false), Err(SignInRefusal::UsernameInvalid));
        assert_eq!(who(&[]).new_user(&cfg("admins", true, &["readers"]), true, false), Err(SignInRefusal::NotAllowed));
    }

    #[test]
    fn codes_are_stable() {
        use SignInRefusal as S;
        let codes: Vec<_> = [S::NotAllowed, S::Disabled, S::UsernameTaken, S::NotLinked, S::UsernameInvalid].iter().map(|r| r.code()).collect();
        assert_eq!(codes, ["denied", "denied", "username_taken", "not_linked", "username_invalid"]);
        use LinkRefusal as L;
        let codes: Vec<_> = [L::NoSuchUser, L::AlreadyLinked, L::InUse, L::NotAllowed, L::SessionEnded].iter().map(|r| r.code()).collect();
        assert_eq!(codes, ["failed", "already_linked", "in_use", "denied", "failed"]);
        assert_eq!(L::LINKED, "linked");
        assert_eq!(L::AlreadyLinked.message(), "this user is already linked to a Kutup account");
        assert_eq!(L::InUse.message(), "that Kutup account is linked to another user");
    }
}
