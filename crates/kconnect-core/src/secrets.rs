//! Accès aux secrets : coffre chiffré (portable ou installé) ou trousseau du système
//! (Secret Service sous Linux via zbus, Credential Manager sous Windows).

use crate::vault::{Vault, VaultError};

pub const KEYRING_SERVICE: &str = "kconnect";

#[derive(Debug, thiserror::Error)]
pub enum SecretError {
    #[error(transparent)]
    Vault(#[from] VaultError),
    #[error("{p}{0}", p = kconnect_i18n::tr("trousseau système : ", "system keyring: "))]
    Keyring(String),
}

pub enum Secrets {
    Vault(Vault),
    Keyring,
}

impl Secrets {
    pub fn is_available(&self) -> bool {
        match self {
            Secrets::Vault(v) => v.is_unlocked(),
            Secrets::Keyring => true,
        }
    }

    pub fn vault_mut(&mut self) -> Option<&mut Vault> {
        match self {
            Secrets::Vault(v) => Some(v),
            Secrets::Keyring => None,
        }
    }

    pub fn get(&mut self, id: &str) -> Result<Option<String>, SecretError> {
        match self {
            Secrets::Vault(v) => Ok(v.get_secret(id)?),
            Secrets::Keyring => match keyring::Entry::new(KEYRING_SERVICE, id).and_then(|e| e.get_password()) {
                Ok(p) => Ok(Some(p)),
                Err(keyring::Error::NoEntry) => Ok(None),
                Err(e) => Err(SecretError::Keyring(e.to_string())),
            },
        }
    }

    pub fn set(&mut self, id: &str, value: &str) -> Result<(), SecretError> {
        match self {
            Secrets::Vault(v) => Ok(v.set_secret(id, value)?),
            Secrets::Keyring => keyring::Entry::new(KEYRING_SERVICE, id)
                .and_then(|e| e.set_password(value))
                .map_err(|e| SecretError::Keyring(e.to_string())),
        }
    }

    pub fn delete(&mut self, id: &str) -> Result<(), SecretError> {
        match self {
            Secrets::Vault(v) => Ok(v.delete_secret(id)?),
            Secrets::Keyring => match keyring::Entry::new(KEYRING_SERVICE, id).and_then(|e| e.delete_credential()) {
                Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
                Err(e) => Err(SecretError::Keyring(e.to_string())),
            },
        }
    }
}

pub fn key_secret_id(key: uuid::Uuid) -> String {
    format!("key:{key}")
}
