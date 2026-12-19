use crate::config::AuthUser;
use crate::proxy::observe::{UserAccount, credential_hash};
use arc_swap::ArcSwap;
use std::collections::HashMap;
use std::sync::Arc;

type Credentials = HashMap<Vec<u8>, Vec<Arc<str>>>;

pub(super) struct PasswordUsers {
    protocol: &'static str,
    credentials: ArcSwap<Credentials>,
}

impl PasswordUsers {
    pub(super) fn new(protocol: &'static str, users: Vec<AuthUser>) -> anyhow::Result<Self> {
        let mut credentials = Credentials::new();
        for user in users {
            let key = credential_hash(protocol, &user.username, &user.password)?;
            credentials
                .entry(key)
                .or_default()
                .push(Arc::from(user.username));
        }
        Ok(Self {
            protocol,
            credentials: ArcSwap::from_pointee(credentials),
        })
    }

    pub(super) fn authenticate(&self, key: &[u8]) -> Option<Identity> {
        let credentials = self.credentials.load();
        match credentials.get(key)?.as_slice() {
            [name] => Some(Identity::Unique(UserAccount::new(name.clone()))),
            // Password-only protocols cannot disambiguate accounts sharing a credential.
            _ => Some(Identity::Shared),
        }
    }

    pub(super) fn contains(&self, name: &str) -> bool {
        self.credentials
            .load()
            .values()
            .flatten()
            .any(|n| n.as_ref() == name)
    }

    pub(super) fn upsert(&self, user: &AuthUser) -> anyhow::Result<()> {
        let key = credential_hash(self.protocol, &user.username, &user.password)?;
        self.update(&user.username, Some(key));
        Ok(())
    }

    pub(super) fn remove(&self, name: &str) {
        self.update(name, None);
    }

    fn update(&self, name: &str, key: Option<Vec<u8>>) {
        self.credentials.rcu(|current| {
            let mut next = (**current).clone();
            next.retain(|_, names| {
                names.retain(|n| n.as_ref() != name);
                !names.is_empty()
            });
            if let Some(key) = &key {
                next.entry(key.clone()).or_default().push(Arc::from(name));
            }
            next
        });
    }
}

pub(super) enum Identity {
    Unique(UserAccount),
    Shared,
}

impl Identity {
    pub(super) fn account(self) -> Option<UserAccount> {
        match self {
            Self::Unique(account) => Some(account),
            Self::Shared => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_password_never_picks_an_arbitrary_user() {
        for protocol in ["trojan", "anytls"] {
            let alice = AuthUser {
                username: "alice".into(),
                password: "pw".into(),
            };
            let mut bob = AuthUser {
                username: "bob".into(),
                password: "pw".into(),
            };
            let users = PasswordUsers::new(protocol, vec![alice, bob.clone()]).unwrap();
            let key = credential_hash(protocol, "", "pw").unwrap();
            assert!(matches!(users.authenticate(&key), Some(Identity::Shared)));
            assert!(users.authenticate(b"invalid").is_none());

            bob.password = "new".into();
            users.upsert(&bob).unwrap();
            let new_key = credential_hash(protocol, "", "new").unwrap();
            for (credential, name) in [(&key, "alice"), (&new_key, "bob")] {
                let user = users.authenticate(credential).unwrap().account().unwrap();
                assert_eq!(user.username.as_ref(), name);
            }
            users.remove("bob");
            assert!(users.authenticate(&new_key).is_none());
            users.upsert(&bob).unwrap();
            assert!(users.contains("bob"));
        }
    }
}
