use std::path::Path;
use std::time::Duration;

use airlock_common::parse_env_pair;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use log::debug;
use rand_core::{OsRng, RngCore};
use rusqlite::{params, Connection, OptionalExtension};
use zeroize::Zeroize;

use crate::auth::AuthenticatorRecord;
use crate::crypto::derive_chacha20_key;
use crate::error::AirlockError;
use crate::models::{
    DecryptedSecret, KeychainRef, OpRef, PrfSecretRow, SecretMetadata, SecretType, WrappedDekRow,
};

const NONCE_SIZE: usize = 24;
const SALT_SIZE: usize = 16;
const SCHEMA_VERSION: i64 = 3;

pub struct Vault {
    conn: Connection,
}

impl Vault {
    pub fn new(db_path: impl AsRef<Path>) -> Result<Self, AirlockError> {
        debug!("opening vault at {}", db_path.as_ref().display());
        let conn = Connection::open(db_path)?;
        Self::configure_connection(&conn)?;
        let vault = Self { conn };
        vault.initialize_schema()?;
        Ok(vault)
    }

    pub fn new_with_key(db_path: impl AsRef<Path>, master_key: &str) -> Result<Self, AirlockError> {
        debug!("opening encrypted vault at {}", db_path.as_ref().display());
        let conn = Connection::open(db_path)?;
        conn.pragma_update(None, "key", master_key)?;
        Self::configure_connection(&conn)?;
        let vault = Self { conn };
        vault.initialize_schema()?;
        Ok(vault)
    }

    fn configure_connection(conn: &Connection) -> Result<(), AirlockError> {
        conn.busy_timeout(Duration::from_secs(5))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        Ok(())
    }

    fn schema_version(&self) -> Result<i64, AirlockError> {
        let exists: bool = self
            .conn
            .query_row(
                "SELECT COUNT(1) FROM sqlite_master WHERE type='table' AND name='schema_migrations'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .map(|count| count > 0)?;
        if !exists {
            return Ok(0);
        }
        let version: i64 = self.conn.query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
            [],
            |row| row.get(0),
        )?;
        Ok(version)
    }

    fn set_schema_version(&self, version: i64) -> Result<(), AirlockError> {
        self.conn.execute(
            "INSERT OR IGNORE INTO schema_migrations (version) VALUES (?1)",
            params![version],
        )?;
        Ok(())
    }

    fn initialize_schema(&self) -> Result<(), AirlockError> {
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )",
            [],
        )?;
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS entries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alias TEXT NOT NULL,
                key TEXT NOT NULL,
                type TEXT NOT NULL,
                nonce BLOB NOT NULL,
                ciphertext BLOB NOT NULL,
                salt BLOB NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                created_by_uid INTEGER NOT NULL,
                UNIQUE(alias, key)
            )",
            [],
        )?;
        self.migrate_entries_schema()?;
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS authenticators (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alias TEXT NOT NULL,
                credential_id BLOB NOT NULL UNIQUE,
                public_key BLOB NOT NULL,
                user_handle BLOB NOT NULL,
                sign_count INTEGER NOT NULL DEFAULT 0
            )",
            [],
        )?;
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS op_refs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alias TEXT NOT NULL,
                op_reference TEXT NOT NULL,
                env_key TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(alias, env_key)
            )",
            [],
        )?;
        // macOS Keychain references — twin construction to op_refs:
        // we store a POINTER, not the value; the secret is read on demand at `run`.
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS keychain_refs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alias TEXT NOT NULL,
                service TEXT NOT NULL,
                account TEXT,
                kind TEXT NOT NULL DEFAULT 'internet',
                env_key TEXT NOT NULL,
                fingerprint TEXT,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(alias, env_key)
            )",
            [],
        )?;
        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS keychain_refs_alias_idx ON keychain_refs(alias)",
            [],
        )?;
        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS op_refs_alias_idx ON op_refs(alias)",
            [],
        )?;
        // Hidden encrypted secrets imported from 1Password (separate from entries)
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS op_secrets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alias TEXT NOT NULL,
                env_key TEXT NOT NULL,
                op_reference TEXT NOT NULL,
                nonce BLOB NOT NULL,
                ciphertext BLOB NOT NULL,
                salt BLOB NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(alias, env_key)
            )",
            [],
        )?;
        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS op_secrets_alias_idx ON op_secrets(alias)",
            [],
        )?;
        self.migrate_v3_schema()?;
        Ok(())
    }

    fn migrate_v3_schema(&self) -> Result<(), AirlockError> {
        let current_version = self.schema_version()?;

        // Idempotent: add `protection` column to existing entries (default = 'master' = Tier A).
        let entries_cols = self.table_columns("entries")?;
        if !entries_cols.iter().any(|c| c == "protection") {
            self.conn.execute(
                "ALTER TABLE entries ADD COLUMN protection TEXT NOT NULL DEFAULT 'master'",
                [],
            )?;
        }

        // Idempotent: Keychain entry fingerprint (creation date) — pins the reference
        // to a specific entry so a planted one cannot hijack the read.
        let kc_cols = self.table_columns("keychain_refs")?;
        if !kc_cols.is_empty() && !kc_cols.iter().any(|c| c == "fingerprint") {
            self.conn
                .execute("ALTER TABLE keychain_refs ADD COLUMN fingerprint TEXT", [])?;
        }

        // Idempotent: add `prf_capable` flag to authenticators.
        let auth_cols = self.table_columns("authenticators")?;
        if !auth_cols.iter().any(|c| c == "prf_capable") {
            self.conn.execute(
                "ALTER TABLE authenticators ADD COLUMN prf_capable INTEGER NOT NULL DEFAULT 0",
                [],
            )?;
        }

        // Tier C value storage: encrypted with DEK (AES-256-GCM, browser-side).
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS prf_secrets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alias TEXT NOT NULL,
                key TEXT NOT NULL,
                type TEXT NOT NULL,
                value_iv BLOB NOT NULL,
                value_ct BLOB NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                created_by_uid INTEGER NOT NULL,
                UNIQUE(alias, key)
            )",
            [],
        )?;
        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS prf_secrets_alias_idx ON prf_secrets(alias)",
            [],
        )?;

        // Envelope: one DEK wrapped N times (per passkey, per recovery code).
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS wrapped_deks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                secret_id INTEGER NOT NULL REFERENCES prf_secrets(id) ON DELETE CASCADE,
                wrap_method TEXT NOT NULL,
                credential_id BLOB,
                prf_eval_salt BLOB,
                hkdf_salt BLOB NOT NULL,
                wrap_iv BLOB NOT NULL,
                wrapped_dek BLOB NOT NULL,
                label TEXT,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(secret_id, wrap_method, credential_id)
            )",
            [],
        )?;

        // Public part of secrets generated in the browser (`admin generate`):
        // public key / fingerprint. Public by definition — the private value is in prf_secrets.
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS public_info (
                alias TEXT NOT NULL,
                key TEXT NOT NULL,
                kind TEXT NOT NULL,
                public TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY(alias, key)
            )",
            [],
        )?;

        if current_version < SCHEMA_VERSION {
            self.set_schema_version(SCHEMA_VERSION)?;
        }
        Ok(())
    }

    fn migrate_entries_schema(&self) -> Result<(), AirlockError> {
        let current_version = self.schema_version()?;
        let entries_exists: bool = self
            .conn
            .query_row(
                "SELECT COUNT(1) FROM sqlite_master WHERE type='table' AND name='entries'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .map(|count| count > 0)?;
        let entries_old_exists: bool = self
            .conn
            .query_row(
                "SELECT COUNT(1) FROM sqlite_master WHERE type='table' AND name='entries_old'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .map(|count| count > 0)?;
        let entries_old_index_exists: bool = self
            .conn
            .query_row(
                "SELECT COUNT(1) FROM sqlite_master WHERE type='index' AND name='entries_old'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .map(|count| count > 0)?;

        if !entries_exists && entries_old_exists {
            debug!("recovering interrupted migration: renaming entries_old back to entries");
            self.conn
                .execute("ALTER TABLE entries_old RENAME TO entries", [])?;
        }

        if !entries_exists && !entries_old_exists {
            self.create_entries_index()?;
            self.set_schema_version(SCHEMA_VERSION)?;
            return Ok(());
        }

        let columns = self.table_columns("entries")?;
        let has_created_at = columns.iter().any(|c| c == "created_at");
        let has_created_by_uid = columns.iter().any(|c| c == "created_by_uid");
        let has_key = columns.iter().any(|c| c == "key");

        let mut stmt = self.conn.prepare("PRAGMA index_list('entries')")?;
        let mut rows = stmt.query([])?;
        let mut has_unique_alias_key = false;
        while let Some(row) = rows.next()? {
            let index_name: String = row.get(1)?;
            let unique: i32 = row.get(2)?;
            if unique == 0 {
                continue;
            }
            let mut info = self
                .conn
                .prepare(&format!("PRAGMA index_info('{}')", index_name))?;
            let mut info_rows = info.query([])?;
            let mut index_columns = Vec::new();
            while let Some(info_row) = info_rows.next()? {
                let col_name: String = info_row.get(2)?;
                index_columns.push(col_name);
            }
            if index_columns.len() == 2 && index_columns[0] == "alias" && index_columns[1] == "key"
            {
                has_unique_alias_key = true;
                break;
            }
        }

        if has_key && has_created_at && has_created_by_uid && has_unique_alias_key {
            if entries_old_exists {
                debug!("dropping stale entries_old table");
                let _ = self.conn.execute("DROP TABLE IF EXISTS entries_old", []);
            }
            if entries_old_index_exists {
                let _ = self.conn.execute("DROP INDEX IF EXISTS entries_old", []);
            }
            self.create_entries_index()?;
            if current_version < SCHEMA_VERSION {
                self.set_schema_version(SCHEMA_VERSION)?;
            }
            return Ok(());
        }

        if entries_old_exists {
            let old_columns = self.table_columns("entries_old")?;
            let old_has_key = old_columns.iter().any(|c| c == "key");
            if has_key {
                debug!("dropping stale entries_old table before migration");
                self.conn.execute("DROP TABLE IF EXISTS entries_old", [])?;
            } else {
                let entries_count: i64 =
                    self.conn
                        .query_row("SELECT COUNT(1) FROM entries", [], |row| row.get(0))?;
                let entries_old_count: i64 =
                    self.conn
                        .query_row("SELECT COUNT(1) FROM entries_old", [], |row| row.get(0))?;
                if old_has_key && entries_old_count >= entries_count {
                    debug!("recovering migrated entries from entries_old");
                    self.conn.execute("DROP TABLE IF EXISTS entries", [])?;
                    self.conn
                        .execute("ALTER TABLE entries_old RENAME TO entries", [])?;
                    self.create_entries_index()?;
                    self.set_schema_version(SCHEMA_VERSION)?;
                    return Ok(());
                }
                if entries_old_count >= entries_count {
                    debug!("using entries_old as migration source");
                    self.conn.execute("DROP TABLE IF EXISTS entries", [])?;
                    self.conn
                        .execute("ALTER TABLE entries_old RENAME TO entries", [])?;
                } else {
                    debug!("dropping stale entries_old table before migration");
                    self.conn.execute("DROP TABLE IF EXISTS entries_old", [])?;
                }
            }
        }
        if entries_old_index_exists {
            self.conn.execute("DROP INDEX IF EXISTS entries_old", [])?;
        }

        self.conn
            .execute("ALTER TABLE entries RENAME TO entries_old", [])?;
        self.conn.execute(
            "CREATE TABLE entries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alias TEXT NOT NULL,
                key TEXT NOT NULL,
                type TEXT NOT NULL,
                nonce BLOB NOT NULL,
                ciphertext BLOB NOT NULL,
                salt BLOB NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                created_by_uid INTEGER NOT NULL,
                UNIQUE(alias, key)
            )",
            [],
        )?;

        let created_at_expr = if has_created_at {
            "created_at"
        } else {
            "CURRENT_TIMESTAMP"
        };
        let created_by_uid_expr = if has_created_by_uid {
            "created_by_uid"
        } else {
            "0"
        };
        let insert_sql = format!(
            "INSERT OR REPLACE INTO entries (alias, key, type, nonce, ciphertext, salt, created_at, created_by_uid)
             SELECT alias, alias, type, nonce, ciphertext, salt, {created_at_expr}, {created_by_uid_expr}
             FROM entries_old
             ORDER BY id"
        );
        self.conn.execute(&insert_sql, [])?;
        self.conn.execute("DROP TABLE entries_old", [])?;
        self.create_entries_index()?;
        self.set_schema_version(SCHEMA_VERSION)?;
        Ok(())
    }

    fn table_columns(&self, table: &str) -> Result<Vec<String>, AirlockError> {
        let mut stmt = self
            .conn
            .prepare(&format!("PRAGMA table_info('{table}')"))?;
        let mut rows = stmt.query([])?;
        let mut columns = Vec::new();
        while let Some(row) = rows.next()? {
            let col_name: String = row.get(1)?;
            columns.push(col_name);
        }
        Ok(columns)
    }

    fn create_entries_index(&self) -> Result<(), AirlockError> {
        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS entries_alias_idx ON entries(alias)",
            [],
        )?;
        Ok(())
    }

    pub fn add_secret(
        &self,
        alias: &str,
        secret_type: SecretType,
        plaintext: &str,
        master_password: &str,
        created_by_uid: u32,
    ) -> Result<(), AirlockError> {
        match secret_type {
            SecretType::EnvVar => {
                let (key, value) = parse_env_pair(alias, plaintext);
                self.add_env_var(alias, &key, &value, master_password, created_by_uid)
            }
            SecretType::File | SecretType::SshKey => self.insert_entry(
                alias,
                alias,
                secret_type,
                plaintext,
                master_password,
                created_by_uid,
            ),
        }
    }

    pub fn add_env_var(
        &self,
        alias: &str,
        key: &str,
        value: &str,
        master_password: &str,
        created_by_uid: u32,
    ) -> Result<(), AirlockError> {
        let key = key.trim();
        if key.is_empty() {
            return Err(AirlockError::InvalidInput("env var key empty".into()));
        }
        self.insert_entry(
            alias,
            key,
            SecretType::EnvVar,
            value,
            master_password,
            created_by_uid,
        )
    }

    /// Tier A entry with an explicit key and type — used when importing a bundle,
    /// where the file/SSH key name need not equal the alias.
    pub fn import_entry(
        &self,
        alias: &str,
        key: &str,
        secret_type: SecretType,
        plaintext: &str,
        master_password: &str,
        created_by_uid: u32,
    ) -> Result<(), AirlockError> {
        let key = key.trim();
        if key.is_empty() {
            return Err(AirlockError::InvalidInput("import: empty key".into()));
        }
        self.insert_entry(
            alias,
            key,
            secret_type,
            plaintext,
            master_password,
            created_by_uid,
        )
    }

    fn insert_entry(
        &self,
        alias: &str,
        key_name: &str,
        secret_type: SecretType,
        plaintext: &str,
        master_password: &str,
        created_by_uid: u32,
    ) -> Result<(), AirlockError> {
        debug!(
            "upserting secret alias '{}' key '{}' type {:?}",
            alias, key_name, secret_type
        );
        // Single-tier invariant: an alias is either all Tier A or all Tier C.
        // Mixing would silently drop the other tier's keys at run-time.
        if self.has_prf_secrets(alias)? {
            return Err(AirlockError::TierConflict(format!(
                "alias '{alias}' already has Tier C (PRF) secrets — cannot add Tier A (master) to the same alias"
            )));
        }
        let mut salt = [0u8; SALT_SIZE];
        OsRng.fill_bytes(&mut salt);
        let mut nonce = [0u8; NONCE_SIZE];
        OsRng.fill_bytes(&mut nonce);

        let mut key = derive_chacha20_key(master_password, &salt)?;
        let cipher = XChaCha20Poly1305::new(Key::from_slice(&key));
        let ciphertext = cipher
            .encrypt(XNonce::from_slice(&nonce), plaintext.as_bytes())
            .map_err(|err| AirlockError::EncryptionError(err.to_string()))?;
        key.zeroize();

        self.conn.execute(
            "INSERT INTO entries (alias, key, type, nonce, ciphertext, salt, created_at, created_by_uid)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, CURRENT_TIMESTAMP, ?7)
             ON CONFLICT(alias, key) DO UPDATE SET
                type=excluded.type,
                nonce=excluded.nonce,
                ciphertext=excluded.ciphertext,
                salt=excluded.salt,
                created_at=CURRENT_TIMESTAMP,
                created_by_uid=excluded.created_by_uid",
            params![
                alias,
                key_name,
                secret_type.to_string(),
                nonce.as_slice(),
                ciphertext.as_slice(),
                salt.as_slice(),
                created_by_uid as i64
            ],
        )?;
        Ok(())
    }

    pub fn get_secrets(
        &self,
        alias: &str,
        master_password: &str,
    ) -> Result<Vec<DecryptedSecret>, AirlockError> {
        debug!("reading secrets for alias '{}'", alias);
        let mut stmt = self.conn.prepare(
            "SELECT key, type, nonce, ciphertext, salt FROM entries WHERE alias = ?1 ORDER BY key",
        )?;
        let mut rows = stmt.query([alias])?;
        let mut secrets = Vec::new();

        while let Some(row) = rows.next()? {
            let key_name: String = row.get(0)?;
            let secret_type: String = row.get(1)?;
            let nonce: Vec<u8> = row.get(2)?;
            let ciphertext: Vec<u8> = row.get(3)?;
            let salt: Vec<u8> = row.get(4)?;
            let decrypted = self.decrypt_entry(
                alias,
                key_name,
                secret_type,
                nonce,
                ciphertext,
                salt,
                master_password,
            )?;
            secrets.push(decrypted);
        }

        if secrets.is_empty() {
            return Err(AirlockError::SecretNotFound(alias.to_string()));
        }

        Ok(secrets)
    }

    pub fn get_secret(
        &self,
        alias: &str,
        master_password: &str,
    ) -> Result<DecryptedSecret, AirlockError> {
        debug!("reading single secret for alias '{}'", alias);
        self.get_secrets(alias, master_password)?
            .into_iter()
            .next()
            .ok_or_else(|| AirlockError::SecretNotFound(alias.to_string()))
    }

    pub fn get_ciphertext_len(&self, alias: &str) -> Result<usize, AirlockError> {
        let len: Option<i64> = self
            .conn
            .query_row(
                "SELECT SUM(length(ciphertext)) FROM entries WHERE alias = ?1",
                [alias],
                |row| row.get::<_, Option<i64>>(0),
            )
            .optional()?
            .flatten();
        match len {
            Some(value) => Ok(value as usize),
            None => Err(AirlockError::SecretNotFound(alias.to_string())),
        }
    }

    pub fn list_secrets(&self) -> Result<Vec<SecretMetadata>, AirlockError> {
        debug!("listing secrets metadata");
        let mut stmt = self.conn.prepare(
            "SELECT alias, MIN(type), MIN(created_at), MAX(created_by_uid), 'master' AS protection
             FROM entries
             GROUP BY alias
             UNION ALL
             SELECT alias, MIN(type), MIN(created_at), MAX(created_by_uid), 'prf' AS protection
             FROM prf_secrets
             GROUP BY alias
             UNION ALL
             -- An alias backed solely by a Keychain reference was runnable
             -- but absent from the inventory: `run` worked on something `admin ls`
             -- did not show.
             SELECT alias, 'EnvVar', MIN(created_at), 0, 'keychain' AS protection
             FROM keychain_refs
             GROUP BY alias
             ORDER BY alias",
        )?;
        let mut rows = stmt.query([])?;
        let mut items = Vec::new();
        while let Some(row) = rows.next()? {
            let alias: String = row.get(0)?;
            let type_str: String = row.get(1)?;
            let created_at: String = row.get(2)?;
            let created_by_uid: i64 = row.get(3)?;
            let protection: String = row.get(4)?;
            let secret_type = type_str
                .parse()
                .map_err(|_| AirlockError::SecretTypeDecoding(type_str.clone()))?;
            items.push(SecretMetadata {
                alias,
                secret_type,
                created_at,
                created_by_uid: created_by_uid as u32,
                protection,
            });
        }
        Ok(items)
    }

    pub fn inspect_secret(&self, alias: &str) -> Result<SecretMetadata, AirlockError> {
        debug!("inspecting secret metadata for alias '{}'", alias);
        let mut stmt = self.conn.prepare(
            "SELECT alias, type, created_at, created_by_uid, 'master' AS protection
             FROM entries WHERE alias = ?1
             UNION ALL
             SELECT alias, type, created_at, created_by_uid, 'prf' AS protection
             FROM prf_secrets WHERE alias = ?1
             UNION ALL
             SELECT alias, 'EnvVar', created_at, 0, 'keychain' AS protection
             FROM keychain_refs WHERE alias = ?1
             ORDER BY created_at LIMIT 1",
        )?;
        let mut rows = stmt.query([alias])?;
        let row = rows
            .next()?
            .ok_or_else(|| AirlockError::SecretNotFound(alias.to_string()))?;
        let alias: String = row.get(0)?;
        let type_str: String = row.get(1)?;
        let created_at: String = row.get(2)?;
        let created_by_uid: i64 = row.get(3)?;
        let protection: String = row.get(4)?;
        let secret_type = type_str
            .parse()
            .map_err(|_| AirlockError::SecretTypeDecoding(type_str.clone()))?;
        Ok(SecretMetadata {
            alias,
            secret_type,
            created_at,
            created_by_uid: created_by_uid as u32,
            protection,
        })
    }

    pub fn remove_secret(&self, alias: &str) -> Result<(), AirlockError> {
        debug!("removing secret for alias '{}'", alias);
        let deleted_entries = self
            .conn
            .execute("DELETE FROM entries WHERE alias = ?1", [alias])?;
        let deleted_prf = self
            .conn
            .execute("DELETE FROM prf_secrets WHERE alias = ?1", [alias])?;
        // Without this the alias "came back from the dead": after the secret was deleted the
        // reference remained, and a re-created alias got the Keychain value instead of the newly stored one.
        let deleted_keychain = self
            .conn
            .execute("DELETE FROM keychain_refs WHERE alias = ?1", [alias])?;
        self.conn
            .execute("DELETE FROM public_info WHERE alias = ?1", [alias])?;
        if deleted_entries == 0 && deleted_prf == 0 && deleted_keychain == 0 {
            return Err(AirlockError::SecretNotFound(alias.to_string()));
        }
        Ok(())
    }

    pub fn integrity_check(&self) -> Result<(), AirlockError> {
        debug!("running database integrity_check");
        let status: String = self
            .conn
            .pragma_query_value(None, "integrity_check", |row| row.get(0))?;
        if status != "ok" {
            return Err(AirlockError::DatabaseIntegrity(status));
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn decrypt_entry(
        &self,
        alias: &str,
        key_name: String,
        type_str: String,
        nonce_bytes: Vec<u8>,
        ciphertext: Vec<u8>,
        salt_bytes: Vec<u8>,
        master_password: &str,
    ) -> Result<DecryptedSecret, AirlockError> {
        if nonce_bytes.len() != NONCE_SIZE {
            return Err(AirlockError::DecryptionError(
                "nonce has invalid length".into(),
            ));
        }
        if salt_bytes.len() < 8 {
            return Err(AirlockError::DecryptionError(
                "salt has invalid length".into(),
            ));
        }

        let secret_type = type_str
            .parse::<SecretType>()
            .map_err(|_| AirlockError::SecretTypeDecoding(type_str.clone()))?;

        let mut key = derive_chacha20_key(master_password, &salt_bytes)?;
        let cipher = XChaCha20Poly1305::new(Key::from_slice(&key));
        let plaintext = cipher
            .decrypt(XNonce::from_slice(&nonce_bytes), ciphertext.as_ref())
            .map_err(|err| AirlockError::DecryptionError(err.to_string()))?;
        key.zeroize();

        let content = String::from_utf8(plaintext).map_err(|_| {
            AirlockError::DecryptionError("decrypted secret is not valid UTF-8".into())
        })?;

        Ok(DecryptedSecret {
            alias: alias.to_string(),
            key: key_name,
            secret_type,
            content,
        })
    }

    pub fn connection(&self) -> &Connection {
        &self.conn
    }

    // --- Tier C: PRF zero-knowledge secrets --- //

    /// Whether the alias exists in any form (Tier A, Tier C, Keychain).
    pub fn alias_exists(&self, alias: &str) -> Result<bool, AirlockError> {
        match self.inspect_secret(alias) {
            Ok(_) => Ok(true),
            Err(AirlockError::SecretNotFound(_)) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Stores the public part of a generated secret (overwrites for the same alias.key).
    pub fn set_public_info(
        &self,
        alias: &str,
        key: &str,
        kind: &str,
        public: &str,
    ) -> Result<(), AirlockError> {
        self.conn.execute(
            "INSERT INTO public_info (alias, key, kind, public, created_at)
             VALUES (?1, ?2, ?3, ?4, CURRENT_TIMESTAMP)
             ON CONFLICT(alias, key) DO UPDATE SET
               kind = excluded.kind, public = excluded.public, created_at = excluded.created_at",
            rusqlite::params![alias, key, kind, public],
        )?;
        Ok(())
    }

    /// Public parts of an alias: `(key, kind, public)`, sorted by key.
    pub fn list_public_info(
        &self,
        alias: &str,
    ) -> Result<Vec<(String, String, String)>, AirlockError> {
        let mut stmt = self
            .conn
            .prepare("SELECT key, kind, public FROM public_info WHERE alias = ?1 ORDER BY key")?;
        let rows = stmt.query_map([alias], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Store the AES-256-GCM–encrypted value blob (browser-side encryption).
    /// Returns the `prf_secrets.id` needed to attach wrapped DEKs.
    pub fn add_prf_secret(
        &self,
        alias: &str,
        key: &str,
        secret_type: SecretType,
        value_iv: &[u8],
        value_ct: &[u8],
        created_by_uid: u32,
    ) -> Result<i64, AirlockError> {
        // Single-tier invariant: an alias is either all Tier A or all Tier C.
        // Mixing would silently drop the other tier's keys at run-time.
        if self.has_master_secrets(alias)? {
            return Err(AirlockError::TierConflict(format!(
                "alias '{alias}' already has Tier A (master) secrets — cannot add Tier C (PRF) to the same alias"
            )));
        }
        self.insert_prf_secret_row(alias, key, secret_type, value_iv, value_ct, created_by_uid)
    }

    /// Insert a PRF secret WITHOUT the single-tier guard. Only for `migrate-to-prf`,
    /// which transiently holds both tiers for one alias before deleting the Tier A
    /// rows at the end of the migration.
    pub fn add_prf_secret_migrating(
        &self,
        alias: &str,
        key: &str,
        secret_type: SecretType,
        value_iv: &[u8],
        value_ct: &[u8],
        created_by_uid: u32,
    ) -> Result<i64, AirlockError> {
        self.insert_prf_secret_row(alias, key, secret_type, value_iv, value_ct, created_by_uid)
    }

    fn insert_prf_secret_row(
        &self,
        alias: &str,
        key: &str,
        secret_type: SecretType,
        value_iv: &[u8],
        value_ct: &[u8],
        created_by_uid: u32,
    ) -> Result<i64, AirlockError> {
        debug!(
            "upserting prf secret alias='{}' key='{}' type={:?}",
            alias, key, secret_type
        );
        self.conn.execute(
            "INSERT INTO prf_secrets (alias, key, type, value_iv, value_ct, created_at, created_by_uid)
             VALUES (?1, ?2, ?3, ?4, ?5, CURRENT_TIMESTAMP, ?6)
             ON CONFLICT(alias, key) DO UPDATE SET
                type=excluded.type,
                value_iv=excluded.value_iv,
                value_ct=excluded.value_ct,
                created_at=CURRENT_TIMESTAMP,
                created_by_uid=excluded.created_by_uid",
            params![
                alias,
                key,
                secret_type.to_string(),
                value_iv,
                value_ct,
                created_by_uid as i64,
            ],
        )?;
        let id = self.conn.last_insert_rowid();
        Ok(id)
    }

    /// Attach a key-wrapping record for an existing `prf_secrets` row.
    #[allow(clippy::too_many_arguments)]
    pub fn add_wrapped_dek(
        &self,
        secret_id: i64,
        wrap_method: &str,
        credential_id: Option<&[u8]>,
        prf_eval_salt: Option<&[u8]>,
        hkdf_salt: &[u8],
        wrap_iv: &[u8],
        wrapped_dek: &[u8],
        label: Option<&str>,
    ) -> Result<(), AirlockError> {
        self.conn.execute(
            "INSERT INTO wrapped_deks
                (secret_id, wrap_method, credential_id, prf_eval_salt, hkdf_salt, wrap_iv, wrapped_dek, label)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(secret_id, wrap_method, credential_id) DO UPDATE SET
                prf_eval_salt=excluded.prf_eval_salt,
                hkdf_salt=excluded.hkdf_salt,
                wrap_iv=excluded.wrap_iv,
                wrapped_dek=excluded.wrapped_dek,
                label=excluded.label",
            params![
                secret_id,
                wrap_method,
                credential_id,
                prf_eval_salt,
                hkdf_salt,
                wrap_iv,
                wrapped_dek,
                label,
            ],
        )?;
        Ok(())
    }

    pub fn get_prf_secrets(&self, alias: &str) -> Result<Vec<PrfSecretRow>, AirlockError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, alias, key, type, value_iv, value_ct, created_at, created_by_uid
             FROM prf_secrets WHERE alias = ?1 ORDER BY key",
        )?;
        let rows = stmt.query_map([alias], |row| {
            Ok(PrfSecretRow {
                id: row.get(0)?,
                alias: row.get(1)?,
                key: row.get(2)?,
                secret_type: row.get::<_, String>(3)?.parse().map_err(|_| {
                    rusqlite::Error::InvalidColumnType(
                        3,
                        "type".into(),
                        rusqlite::types::Type::Text,
                    )
                })?,
                value_iv: row.get(4)?,
                value_ct: row.get(5)?,
                created_at: row.get(6)?,
                created_by_uid: row.get::<_, i64>(7)? as u32,
            })
        })?;
        let mut result = Vec::new();
        for row in rows {
            result.push(row?);
        }
        Ok(result)
    }

    pub fn get_wrapped_deks_for_secret(
        &self,
        secret_id: i64,
    ) -> Result<Vec<WrappedDekRow>, AirlockError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, secret_id, wrap_method, credential_id, prf_eval_salt,
                    hkdf_salt, wrap_iv, wrapped_dek, label, created_at
             FROM wrapped_deks WHERE secret_id = ?1 ORDER BY id",
        )?;
        let rows = stmt.query_map([secret_id], |row| {
            Ok(WrappedDekRow {
                id: row.get(0)?,
                secret_id: row.get(1)?,
                wrap_method: row.get(2)?,
                credential_id: row.get(3)?,
                prf_eval_salt: row.get(4)?,
                hkdf_salt: row.get(5)?,
                wrap_iv: row.get(6)?,
                wrapped_dek: row.get(7)?,
                label: row.get(8)?,
                created_at: row.get(9)?,
            })
        })?;
        let mut result = Vec::new();
        for row in rows {
            result.push(row?);
        }
        Ok(result)
    }

    /// Convenience: all PRF secrets for an alias with their wrapped DEKs.
    pub fn get_prf_secrets_with_deks(
        &self,
        alias: &str,
    ) -> Result<Vec<(PrfSecretRow, Vec<WrappedDekRow>)>, AirlockError> {
        let secrets = self.get_prf_secrets(alias)?;
        let mut result = Vec::with_capacity(secrets.len());
        for secret in secrets {
            let deks = self.get_wrapped_deks_for_secret(secret.id)?;
            result.push((secret, deks));
        }
        Ok(result)
    }

    pub fn has_prf_secrets(&self, alias: &str) -> Result<bool, AirlockError> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(1) FROM prf_secrets WHERE alias = ?1",
            [alias],
            |row| row.get(0),
        )?;
        Ok(count > 0)
    }

    /// True if the alias has any Tier A (master-encrypted) secret in `entries`.
    pub fn has_master_secrets(&self, alias: &str) -> Result<bool, AirlockError> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(1) FROM entries WHERE alias = ?1",
            [alias],
            |row| row.get(0),
        )?;
        Ok(count > 0)
    }

    pub fn remove_prf_secret(&self, alias: &str) -> Result<(), AirlockError> {
        let deleted = self
            .conn
            .execute("DELETE FROM prf_secrets WHERE alias = ?1", [alias])?;
        if deleted == 0 {
            return Err(AirlockError::SecretNotFound(alias.to_string()));
        }
        Ok(())
    }

    /// Delete only Tier A entries for an alias (leaves prf_secrets intact).
    pub fn remove_tier_a_only(&self, alias: &str) -> Result<(), AirlockError> {
        self.conn
            .execute("DELETE FROM entries WHERE alias = ?1", [alias])?;
        Ok(())
    }

    /// Remove all PRF wraps for an alias+credential pair (used during re-key/recover).
    pub fn remove_prf_wraps_for_credential(
        &self,
        alias: &str,
        credential_id: &[u8],
    ) -> Result<(), AirlockError> {
        self.conn.execute(
            "DELETE FROM wrapped_deks WHERE wrap_method = 'prf' AND credential_id = ?1
             AND secret_id IN (SELECT id FROM prf_secrets WHERE alias = ?2)",
            params![credential_id, alias],
        )?;
        Ok(())
    }

    /// Remove all PRF-method wraps for all secrets of an alias (used during recovery).
    pub fn remove_all_prf_wraps_for_alias(&self, alias: &str) -> Result<(), AirlockError> {
        self.conn.execute(
            "DELETE FROM wrapped_deks WHERE wrap_method = 'prf' \
             AND secret_id IN (SELECT id FROM prf_secrets WHERE alias = ?1)",
            [alias],
        )?;
        Ok(())
    }

    pub fn set_prf_capable(
        &self,
        credential_id: &[u8],
        prf_capable: bool,
    ) -> Result<(), AirlockError> {
        let updated = self.conn.execute(
            "UPDATE authenticators SET prf_capable = ?2 WHERE credential_id = ?1",
            params![credential_id, prf_capable as i64],
        )?;
        if updated == 0 {
            return Err(AirlockError::AuthenticatorNotFound("credential".into()));
        }
        Ok(())
    }

    pub fn list_prf_capable_authenticators(
        &self,
    ) -> Result<Vec<AuthenticatorRecord>, AirlockError> {
        let mut stmt = self.conn.prepare(
            "SELECT alias, credential_id, public_key, user_handle, sign_count
             FROM authenticators WHERE prf_capable = 1",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(AuthenticatorRecord {
                alias: row.get(0)?,
                credential_id: row.get(1)?,
                public_key: row.get(2)?,
                user_handle: row.get(3)?,
                sign_count: row.get::<_, i64>(4)? as u32,
            })
        })?;
        let mut records = Vec::new();
        for row in rows {
            records.push(row?);
        }
        Ok(records)
    }

    pub fn store_authenticator(&self, record: &AuthenticatorRecord) -> Result<(), AirlockError> {
        self.conn.execute(
            "INSERT OR REPLACE INTO authenticators (alias, credential_id, public_key, user_handle, sign_count)
            VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                record.alias,
                record.credential_id,
                record.public_key,
                record.user_handle,
                record.sign_count as i64
            ],
        )?;
        Ok(())
    }

    pub fn get_authenticator(
        &self,
        credential_id: &[u8],
    ) -> Result<AuthenticatorRecord, AirlockError> {
        self.conn
            .query_row(
                "SELECT alias, credential_id, public_key, user_handle, sign_count
                FROM authenticators WHERE credential_id = ?1",
                params![credential_id],
                |row| {
                    Ok(AuthenticatorRecord {
                        alias: row.get(0)?,
                        credential_id: row.get(1)?,
                        public_key: row.get(2)?,
                        user_handle: row.get(3)?,
                        sign_count: row.get::<_, i64>(4)? as u32,
                    })
                },
            )
            .map_err(|err| match err {
                rusqlite::Error::QueryReturnedNoRows => {
                    AirlockError::AuthenticatorNotFound("credential".into())
                }
                other => other.into(),
            })
    }

    pub fn list_authenticators(&self) -> Result<Vec<AuthenticatorRecord>, AirlockError> {
        let mut stmt = self.conn.prepare(
            "SELECT alias, credential_id, public_key, user_handle, sign_count FROM authenticators",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(AuthenticatorRecord {
                alias: row.get(0)?,
                credential_id: row.get(1)?,
                public_key: row.get(2)?,
                user_handle: row.get(3)?,
                sign_count: row.get::<_, i64>(4)? as u32,
            })
        })?;
        let mut records = Vec::new();
        for row in rows {
            records.push(row?);
        }
        Ok(records)
    }

    pub fn update_sign_count(
        &self,
        credential_id: &[u8],
        sign_count: u32,
    ) -> Result<(), AirlockError> {
        let updated = self.conn.execute(
            "UPDATE authenticators SET sign_count = ?2 WHERE credential_id = ?1",
            params![credential_id, sign_count as i64],
        )?;
        if updated == 0 {
            return Err(AirlockError::AuthenticatorNotFound("credential".into()));
        }
        Ok(())
    }

    // --- 1Password proxy references --- //

    pub fn add_op_ref(
        &self,
        alias: &str,
        op_reference: &str,
        env_key: &str,
    ) -> Result<(), AirlockError> {
        debug!(
            "adding op ref alias='{}' env_key='{}' ref='{}'",
            alias, env_key, op_reference
        );
        self.conn.execute(
            "INSERT INTO op_refs (alias, op_reference, env_key, created_at)
             VALUES (?1, ?2, ?3, CURRENT_TIMESTAMP)
             ON CONFLICT(alias, env_key) DO UPDATE SET
                op_reference=excluded.op_reference,
                created_at=CURRENT_TIMESTAMP",
            params![alias, op_reference, env_key],
        )?;
        Ok(())
    }

    pub fn list_op_refs(&self) -> Result<Vec<OpRef>, AirlockError> {
        debug!("listing op refs");
        let mut stmt = self.conn.prepare(
            "SELECT alias, op_reference, env_key, created_at FROM op_refs ORDER BY alias, env_key",
        )?;
        let mut rows = stmt.query([])?;
        let mut refs = Vec::new();
        while let Some(row) = rows.next()? {
            refs.push(OpRef {
                alias: row.get(0)?,
                op_reference: row.get(1)?,
                env_key: row.get(2)?,
                created_at: row.get(3)?,
            });
        }
        Ok(refs)
    }

    pub fn get_op_refs_by_alias(&self, alias: &str) -> Result<Vec<OpRef>, AirlockError> {
        debug!("getting op refs for alias '{}'", alias);
        let mut stmt = self.conn.prepare(
            "SELECT alias, op_reference, env_key, created_at FROM op_refs WHERE alias = ?1 ORDER BY env_key",
        )?;
        let mut rows = stmt.query([alias])?;
        let mut refs = Vec::new();
        while let Some(row) = rows.next()? {
            refs.push(OpRef {
                alias: row.get(0)?,
                op_reference: row.get(1)?,
                env_key: row.get(2)?,
                created_at: row.get(3)?,
            });
        }
        Ok(refs)
    }

    pub fn has_op_refs(&self, alias: &str) -> Result<bool, AirlockError> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(1) FROM op_refs WHERE alias = ?1",
            [alias],
            |row| row.get(0),
        )?;
        Ok(count > 0)
    }

    pub fn remove_op_ref(&self, alias: &str) -> Result<(), AirlockError> {
        debug!("removing op refs for alias '{}'", alias);
        let deleted = self
            .conn
            .execute("DELETE FROM op_refs WHERE alias = ?1", [alias])?;
        if deleted == 0 {
            return Err(AirlockError::OpRefNotFound(alias.to_string()));
        }
        Ok(())
    }

    // --- macOS Keychain references (keychain_refs) --- //
    // Twin construction to op_refs above. Deliberately a SEPARATE table and a separate
    // path rather than a `SecretType` variant — otherwise a secret readable by the daemon
    // would look identical in `entries` to Tier C, which cannot be decrypted without
    // Touch ID. The tier difference must stay visible.

    pub fn add_keychain_ref(
        &self,
        alias: &str,
        service: &str,
        account: &str,
        kind: &str,
        env_key: &str,
        fingerprint: Option<&str>,
    ) -> Result<(), AirlockError> {
        if alias.trim().is_empty() {
            return Err(AirlockError::InvalidInput("alias is empty".into()));
        }
        if service.trim().is_empty() {
            return Err(AirlockError::InvalidInput("service is empty".into()));
        }
        // H5: without an account `security` matches on the service alone, so any process
        // under this uid could plant its own entry and hijack the read.
        if account.trim().is_empty() {
            return Err(AirlockError::InvalidInput(
                "account is required (matching on the service alone can be hijacked)".into(),
            ));
        }
        crate::keychain::ensure_not_denied(service, account)?;
        crate::keychain::subcommand(kind)?;
        // M8: env_key goes straight into the child process environment.
        if !env_key
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            || !env_key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            return Err(AirlockError::InvalidInput(format!(
                "env_key '{env_key}' must match ^[A-Za-z_][A-Za-z0-9_]*$"
            )));
        }
        const FORBIDDEN_ENV: [&str; 5] = [
            "PATH",
            "DYLD_INSERT_LIBRARIES",
            "DYLD_LIBRARY_PATH",
            "LD_PRELOAD",
            "LD_LIBRARY_PATH",
        ];
        if FORBIDDEN_ENV
            .iter()
            .any(|z| env_key.eq_ignore_ascii_case(z))
        {
            return Err(AirlockError::InvalidInput(format!(
                "env_key '{env_key}' controls code loading — refused"
            )));
        }
        // H2: a passkey-protected alias cannot get a reference that would be
        // ignored anyway — a state that "looks configured but does not work".
        if self.has_prf_secrets(alias)? {
            return Err(AirlockError::TierConflict(format!(
                "alias '{alias}' is passkey-protected (Tier C); a Keychain reference would be ignored"
            )));
        }
        debug!(
            "adding keychain ref alias='{}' env_key='{}' service='{}' kind='{}'",
            alias, env_key, service, kind
        );
        self.conn.execute(
            "INSERT INTO keychain_refs (alias, service, account, kind, env_key, fingerprint, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, CURRENT_TIMESTAMP)
             ON CONFLICT(alias, env_key) DO UPDATE SET
                service=excluded.service,
                account=excluded.account,
                kind=excluded.kind,
                fingerprint=excluded.fingerprint,
                created_at=CURRENT_TIMESTAMP",
            params![alias, service, account, kind, env_key, fingerprint],
        )?;
        Ok(())
    }

    pub fn list_keychain_refs(&self) -> Result<Vec<KeychainRef>, AirlockError> {
        let mut stmt = self.conn.prepare(
            "SELECT alias, service, account, kind, env_key, fingerprint, created_at
             FROM keychain_refs ORDER BY alias, env_key",
        )?;
        let mut rows = stmt.query([])?;
        let mut refs = Vec::new();
        while let Some(row) = rows.next()? {
            refs.push(KeychainRef {
                alias: row.get(0)?,
                service: row.get(1)?,
                account: row.get(2)?,
                kind: row.get(3)?,
                env_key: row.get(4)?,
                fingerprint: row.get(5)?,
                created_at: row.get(6)?,
            });
        }
        Ok(refs)
    }

    pub fn get_keychain_refs_by_alias(
        &self,
        alias: &str,
    ) -> Result<Vec<KeychainRef>, AirlockError> {
        let mut stmt = self.conn.prepare(
            "SELECT alias, service, account, kind, env_key, fingerprint, created_at
             FROM keychain_refs WHERE alias = ?1 ORDER BY env_key",
        )?;
        let mut rows = stmt.query([alias])?;
        let mut refs = Vec::new();
        while let Some(row) = rows.next()? {
            refs.push(KeychainRef {
                alias: row.get(0)?,
                service: row.get(1)?,
                account: row.get(2)?,
                kind: row.get(3)?,
                env_key: row.get(4)?,
                fingerprint: row.get(5)?,
                created_at: row.get(6)?,
            });
        }
        Ok(refs)
    }

    pub fn has_keychain_refs(&self, alias: &str) -> Result<bool, AirlockError> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(1) FROM keychain_refs WHERE alias = ?1",
            [alias],
            |row| row.get(0),
        )?;
        Ok(count > 0)
    }

    pub fn remove_keychain_ref(&self, alias: &str) -> Result<(), AirlockError> {
        let deleted = self
            .conn
            .execute("DELETE FROM keychain_refs WHERE alias = ?1", [alias])?;
        if deleted == 0 {
            return Err(AirlockError::SecretNotFound(alias.to_string()));
        }
        Ok(())
    }

    // --- Hidden 1Password imported secrets (op_secrets) --- //

    pub fn store_op_secret(
        &self,
        alias: &str,
        env_key: &str,
        op_reference: &str,
        plaintext: &str,
        master_password: &str,
    ) -> Result<(), AirlockError> {
        debug!(
            "storing op secret alias='{}' key='{}' (from {})",
            alias, env_key, op_reference
        );
        let mut salt = [0u8; SALT_SIZE];
        OsRng.fill_bytes(&mut salt);
        let mut nonce = [0u8; NONCE_SIZE];
        OsRng.fill_bytes(&mut nonce);

        let mut key = derive_chacha20_key(master_password, &salt)?;
        let cipher = XChaCha20Poly1305::new(Key::from_slice(&key));
        let ciphertext = cipher
            .encrypt(XNonce::from_slice(&nonce), plaintext.as_bytes())
            .map_err(|err| AirlockError::EncryptionError(err.to_string()))?;
        key.zeroize();

        self.conn.execute(
            "INSERT INTO op_secrets (alias, env_key, op_reference, nonce, ciphertext, salt, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, CURRENT_TIMESTAMP)
             ON CONFLICT(alias, env_key) DO UPDATE SET
                op_reference=excluded.op_reference,
                nonce=excluded.nonce,
                ciphertext=excluded.ciphertext,
                salt=excluded.salt,
                created_at=CURRENT_TIMESTAMP",
            params![
                alias,
                env_key,
                op_reference,
                nonce.as_slice(),
                ciphertext.as_slice(),
                salt.as_slice(),
            ],
        )?;
        Ok(())
    }

    pub fn get_op_secrets(
        &self,
        alias: &str,
        master_password: &str,
    ) -> Result<Vec<(String, String)>, AirlockError> {
        debug!("decrypting op secrets for alias '{}'", alias);
        let mut stmt = self.conn.prepare(
            "SELECT env_key, nonce, ciphertext, salt FROM op_secrets WHERE alias = ?1 ORDER BY env_key",
        )?;
        let mut rows = stmt.query([alias])?;
        let mut results = Vec::new();
        while let Some(row) = rows.next()? {
            let env_key: String = row.get(0)?;
            let nonce_bytes: Vec<u8> = row.get(1)?;
            let ciphertext: Vec<u8> = row.get(2)?;
            let salt_bytes: Vec<u8> = row.get(3)?;

            let mut key = derive_chacha20_key(master_password, &salt_bytes)?;
            let cipher = XChaCha20Poly1305::new(Key::from_slice(&key));
            let plaintext = cipher
                .decrypt(XNonce::from_slice(&nonce_bytes), ciphertext.as_ref())
                .map_err(|err| AirlockError::DecryptionError(err.to_string()))?;
            key.zeroize();

            let content = String::from_utf8(plaintext).map_err(|_| {
                AirlockError::DecryptionError("op secret is not valid UTF-8".into())
            })?;
            results.push((env_key, content));
        }
        Ok(results)
    }

    pub fn has_op_secrets(&self, alias: &str) -> Result<bool, AirlockError> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(1) FROM op_secrets WHERE alias = ?1",
            [alias],
            |row| row.get(0),
        )?;
        Ok(count > 0)
    }

    pub fn remove_op_secrets(&self, alias: &str) -> Result<(), AirlockError> {
        self.conn
            .execute("DELETE FROM op_secrets WHERE alias = ?1", [alias])?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::Vault;
    use crate::models::SecretType;
    use crate::AirlockError;

    const MASTER: &str = "vault-unit-master";

    #[test]
    fn get_secrets_returns_multiple_entries() {
        let temp = tempfile::TempDir::new().expect("tempdir");
        let db_path = temp.path().join("vault.db");
        let vault = Vault::new_with_key(&db_path, MASTER).expect("vault");

        vault
            .add_env_var("svc", "ONE", "1", MASTER, 1000)
            .expect("insert 1");
        vault
            .add_env_var("svc", "TWO", "2", MASTER, 1000)
            .expect("insert 2");

        let secrets = vault.get_secrets("svc", MASTER).expect("get secrets");
        assert_eq!(secrets.len(), 2);
        let keys: Vec<String> = secrets.into_iter().map(|s| s.key.clone()).collect();
        assert!(keys.contains(&"ONE".to_string()));
        assert!(keys.contains(&"TWO".to_string()));
    }

    #[test]
    fn keychain_ref_crud() {
        let temp = tempfile::TempDir::new().expect("tempdir");
        let vault = Vault::new_with_key(temp.path().join("vault.db"), MASTER).expect("vault");

        vault
            .add_keychain_ref(
                "portal",
                "portal.example.com",
                "jan@example.com",
                "internet",
                "EXAMPLE_PASS",
                Some("20260111224644Z"),
            )
            .expect("add");
        assert!(vault.has_keychain_refs("portal").expect("has"));

        let refs = vault.get_keychain_refs_by_alias("portal").expect("get");
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].service, "portal.example.com");
        assert_eq!(refs[0].account, "jan@example.com");
        assert_eq!(refs[0].fingerprint.as_deref(), Some("20260111224644Z"));

        vault.remove_keychain_ref("portal").expect("rm");
        assert!(!vault.has_keychain_refs("portal").expect("has"));
        assert!(vault.remove_keychain_ref("portal").is_err());
    }

    #[test]
    fn keychain_ref_upsert_does_not_duplicate() {
        let temp = tempfile::TempDir::new().expect("tempdir");
        let vault = Vault::new_with_key(temp.path().join("vault.db"), MASTER).expect("vault");

        vault
            .add_keychain_ref("svc", "stara.example", "k", "internet", "PASS", Some("A"))
            .expect("add");
        vault
            .add_keychain_ref("svc", "nowa.example", "k2", "generic", "PASS", Some("B"))
            .expect("upsert");

        let refs = vault.get_keychain_refs_by_alias("svc").expect("get");
        assert_eq!(refs.len(), 1, "the same (alias, env_key) must overwrite");
        assert_eq!(refs[0].service, "nowa.example");
        assert_eq!(refs[0].fingerprint.as_deref(), Some("B"));
    }

    #[test]
    fn keychain_ref_requires_account() {
        // H5: without an account `security` matches on the service alone and the read can be hijacked
        let temp = tempfile::TempDir::new().expect("tempdir");
        let vault = Vault::new_with_key(temp.path().join("vault.db"), MASTER).expect("vault");
        assert!(vault
            .add_keychain_ref("a", "svc", "", "internet", "K", None)
            .is_err());
        assert!(vault
            .add_keychain_ref("a", "svc", "   ", "internet", "K", None)
            .is_err());
    }

    #[test]
    fn keychain_ref_rejects_airlock_entry() {
        // H4: a reference to the master key = handing it to a `run` command
        let temp = tempfile::TempDir::new().expect("tempdir");
        let vault = Vault::new_with_key(temp.path().join("vault.db"), MASTER).expect("vault");
        assert!(vault
            .add_keychain_ref("a", "airlock", "master_key", "generic", "K", None)
            .is_err());
    }

    #[test]
    fn keychain_ref_rejects_dangerous_env_key() {
        // M8: the value goes straight into the child process environment
        let temp = tempfile::TempDir::new().expect("tempdir");
        let vault = Vault::new_with_key(temp.path().join("vault.db"), MASTER).expect("vault");
        for bad in ["DYLD_INSERT_LIBRARIES", "LD_PRELOAD", "PATH", "path"] {
            assert!(
                vault
                    .add_keychain_ref("a", "svc", "k", "internet", bad, None)
                    .is_err(),
                "env_key {bad} powinien byc odrzucony"
            );
        }
        for bad in ["1PASS", "MY-KEY", "A=B", "", "has spaces"] {
            assert!(
                vault
                    .add_keychain_ref("a", "svc", "k", "internet", bad, None)
                    .is_err(),
                "env_key {bad:?} has the wrong shape"
            );
        }
        assert!(vault
            .add_keychain_ref("a", "svc", "k", "internet", "_OK_KEY9", None)
            .is_ok());
    }

    #[test]
    fn keychain_ref_rejects_bad_kind_and_empty_fields() {
        let temp = tempfile::TempDir::new().expect("tempdir");
        let vault = Vault::new_with_key(temp.path().join("vault.db"), MASTER).expect("vault");
        assert!(vault
            .add_keychain_ref("", "svc", "k", "internet", "K", None)
            .is_err());
        assert!(vault
            .add_keychain_ref("a", "", "k", "internet", "K", None)
            .is_err());
        assert!(vault
            .add_keychain_ref("a", "svc", "k", "internetish", "K", None)
            .is_err());
    }

    #[test]
    fn keychain_only_alias_is_visible_in_inventory() {
        // M7: an alias backed only by a reference was runnable but absent
        // from `admin ls` — `run` worked on something the inventory did not show
        let temp = tempfile::TempDir::new().expect("tempdir");
        let vault = Vault::new_with_key(temp.path().join("vault.db"), MASTER).expect("vault");

        vault
            .add_keychain_ref("kc-only", "portal.example", "jan", "internet", "PASS", None)
            .expect("add");

        let list = vault.list_secrets().expect("list");
        let entry = list
            .iter()
            .find(|m| m.alias == "kc-only")
            .expect("alias must be in the inventory");
        assert_eq!(entry.protection, "keychain", "tier must be visible");

        let insp = vault.inspect_secret("kc-only").expect("inspect");
        assert_eq!(insp.protection, "keychain");
    }

    #[test]
    fn removing_alias_also_deletes_keychain_refs() {
        // M7: without the cascade the alias "came back from the dead" — after the secret
        // was deleted the reference remained and overrode the value of the re-created alias
        let temp = tempfile::TempDir::new().expect("tempdir");
        let vault = Vault::new_with_key(temp.path().join("vault.db"), MASTER).expect("vault");

        vault
            .add_env_var("two-sources", "PASS", "from-vault", MASTER, 1000)
            .expect("add env");
        vault
            .add_keychain_ref(
                "two-sources",
                "portal.example",
                "jan",
                "internet",
                "OTHER",
                None,
            )
            .expect("add kc");

        vault.remove_secret("two-sources").expect("remove");
        assert!(
            !vault.has_keychain_refs("two-sources").expect("has"),
            "the reference must not survive alias removal"
        );

        // an alias backed ONLY by the keychain can also be removed via remove_secret
        vault
            .add_keychain_ref("solo-kc", "portal.example", "jan", "internet", "PASS", None)
            .expect("add kc2");
        vault.remove_secret("solo-kc").expect("remove kc-only");
        assert!(!vault.has_keychain_refs("solo-kc").expect("has"));
    }

    #[test]
    fn keychain_refs_are_separate_from_op_refs() {
        let temp = tempfile::TempDir::new().expect("tempdir");
        let vault = Vault::new_with_key(temp.path().join("vault.db"), MASTER).expect("vault");

        vault
            .add_keychain_ref("shared", "portal.example", "k", "internet", "KC", None)
            .expect("add kc");
        vault
            .add_op_ref("shared", "op://Vault/Item/field", "OP")
            .expect("add op");

        assert_eq!(vault.get_keychain_refs_by_alias("shared").unwrap().len(), 1);
        assert_eq!(vault.get_op_refs_by_alias("shared").unwrap().len(), 1);
        vault.remove_keychain_ref("shared").expect("rm kc");
        assert_eq!(vault.get_op_refs_by_alias("shared").unwrap().len(), 1);
    }

    #[test]
    fn op_ref_crud() {
        let temp = tempfile::TempDir::new().expect("tempdir");
        let db_path = temp.path().join("vault.db");
        let vault = Vault::new_with_key(&db_path, MASTER).expect("vault");

        vault
            .add_op_ref("cf-api", "op://DevOps/Cloudflare/api-key", "CF_API_KEY")
            .expect("add op ref");
        vault
            .add_op_ref("cf-api", "op://DevOps/Cloudflare/email", "CF_API_EMAIL")
            .expect("add op ref 2");

        let refs = vault.get_op_refs_by_alias("cf-api").expect("get refs");
        assert_eq!(refs.len(), 2);
        assert_eq!(refs[0].env_key, "CF_API_EMAIL");
        assert_eq!(refs[1].env_key, "CF_API_KEY");
        assert_eq!(refs[1].op_reference, "op://DevOps/Cloudflare/api-key");

        assert!(vault.has_op_refs("cf-api").expect("has"));
        assert!(!vault.has_op_refs("nonexistent").expect("has not"));

        let all = vault.list_op_refs().expect("list");
        assert_eq!(all.len(), 2);

        // list_secrets should NOT include op_refs
        let secrets = vault.list_secrets().expect("list secrets");
        assert!(secrets.is_empty());

        vault.remove_op_ref("cf-api").expect("remove");
        assert!(!vault.has_op_refs("cf-api").expect("has after remove"));
    }

    #[test]
    fn op_ref_upsert() {
        let temp = tempfile::TempDir::new().expect("tempdir");
        let db_path = temp.path().join("vault.db");
        let vault = Vault::new_with_key(&db_path, MASTER).expect("vault");

        vault
            .add_op_ref("svc", "op://Vault/Item/old", "TOKEN")
            .expect("add");
        vault
            .add_op_ref("svc", "op://Vault/Item/new", "TOKEN")
            .expect("upsert");

        let refs = vault.get_op_refs_by_alias("svc").expect("get");
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].op_reference, "op://Vault/Item/new");
    }

    #[test]
    fn wrong_master_key_fails_decryption() {
        let temp = tempfile::TempDir::new().expect("tempdir");
        let db_path = temp.path().join("vault.db");
        let vault = Vault::new_with_key(&db_path, MASTER).expect("vault");

        vault
            .add_secret("svc", SecretType::EnvVar, "ONE=1", MASTER, 1000)
            .expect("insert secret");

        let err = vault.get_secret("svc", "wrong-key").unwrap_err();
        assert!(err.to_string().contains("decryption failed"));
    }

    #[test]
    fn schema_v3_migration_is_idempotent() {
        let temp = tempfile::TempDir::new().expect("tempdir");
        let db_path = temp.path().join("vault.db");
        // First open — creates v3 schema.
        let _vault = Vault::new_with_key(&db_path, MASTER).expect("vault first open");
        // Second open — must not fail (migrate_v3_schema is guarded by column checks).
        let vault2 = Vault::new_with_key(&db_path, MASTER).expect("vault second open");
        vault2
            .integrity_check()
            .expect("integrity after double open");
    }

    #[test]
    fn prf_secret_crud() {
        let temp = tempfile::TempDir::new().expect("tempdir");
        let db_path = temp.path().join("vault.db");
        let vault = Vault::new_with_key(&db_path, MASTER).expect("vault");

        assert!(!vault.has_prf_secrets("svc").expect("has prf"));

        let value_iv = vec![0u8; 12];
        let value_ct = vec![0xAAu8; 32];
        let secret_id = vault
            .add_prf_secret(
                "svc",
                "API_KEY",
                SecretType::EnvVar,
                &value_iv,
                &value_ct,
                1000,
            )
            .expect("add prf secret");
        assert!(secret_id > 0);
        assert!(vault.has_prf_secrets("svc").expect("has prf after add"));

        let secrets = vault.get_prf_secrets("svc").expect("get prf secrets");
        assert_eq!(secrets.len(), 1);
        assert_eq!(secrets[0].key, "API_KEY");
        assert_eq!(secrets[0].value_iv, value_iv);
        assert_eq!(secrets[0].value_ct, value_ct);

        // Upsert — same alias/key updates in place.
        let new_ct = vec![0xBBu8; 32];
        vault
            .add_prf_secret(
                "svc",
                "API_KEY",
                SecretType::EnvVar,
                &value_iv,
                &new_ct,
                1000,
            )
            .expect("upsert prf secret");
        let secrets2 = vault.get_prf_secrets("svc").expect("get after upsert");
        assert_eq!(secrets2.len(), 1);
        assert_eq!(secrets2[0].value_ct, new_ct);

        vault.remove_prf_secret("svc").expect("remove prf");
        assert!(!vault.has_prf_secrets("svc").expect("has prf after remove"));
    }

    #[test]
    fn wrapped_dek_crud() {
        let temp = tempfile::TempDir::new().expect("tempdir");
        let db_path = temp.path().join("vault.db");
        let vault = Vault::new_with_key(&db_path, MASTER).expect("vault");

        let secret_id = vault
            .add_prf_secret(
                "svc",
                "KEY",
                SecretType::EnvVar,
                &[0u8; 12],
                &[0u8; 16],
                1000,
            )
            .expect("add prf secret");

        let hkdf_salt = vec![1u8; 32];
        let wrap_iv = vec![2u8; 12];
        let wrapped_dek = vec![3u8; 48];
        let cred_id = vec![0xCCu8; 16];

        vault
            .add_wrapped_dek(
                secret_id,
                "prf",
                Some(&cred_id),
                Some(&[4u8; 32]),
                &hkdf_salt,
                &wrap_iv,
                &wrapped_dek,
                Some("primary"),
            )
            .expect("add prf wrap");

        vault
            .add_wrapped_dek(
                secret_id,
                "recovery",
                None,
                None,
                &[5u8; 32],
                &[6u8; 12],
                &[7u8; 48],
                Some("recovery-20260629"),
            )
            .expect("add recovery wrap");

        let deks = vault
            .get_wrapped_deks_for_secret(secret_id)
            .expect("get deks");
        assert_eq!(deks.len(), 2);
        assert_eq!(deks[0].wrap_method, "prf");
        assert_eq!(deks[1].wrap_method, "recovery");
        assert_eq!(deks[0].credential_id, Some(cred_id.clone()));
        assert!(deks[1].credential_id.is_none());

        // Cascade delete: remove secret → wrapped_deks gone.
        vault.remove_prf_secret("svc").expect("remove prf");
        let deks_after = vault
            .get_wrapped_deks_for_secret(secret_id)
            .expect("get deks after remove");
        assert!(deks_after.is_empty());
    }

    #[test]
    fn list_secrets_mixed_tier() {
        let temp = tempfile::TempDir::new().expect("tempdir");
        let db_path = temp.path().join("vault.db");
        let vault = Vault::new_with_key(&db_path, MASTER).expect("vault");

        // Tier A
        vault
            .add_env_var("tier-a", "FOO", "bar", MASTER, 1000)
            .expect("add tier a");
        // Tier C
        vault
            .add_prf_secret(
                "tier-c",
                "BAZ",
                SecretType::EnvVar,
                &[0u8; 12],
                &[0u8; 16],
                1000,
            )
            .expect("add tier c");

        let list = vault.list_secrets().expect("list");
        assert_eq!(list.len(), 2);
        let a = list.iter().find(|m| m.alias == "tier-a").expect("tier-a");
        let c = list.iter().find(|m| m.alias == "tier-c").expect("tier-c");
        assert_eq!(a.protection, "master");
        assert_eq!(c.protection, "prf");

        // remove_secret handles both tiers.
        vault.remove_secret("tier-a").expect("remove tier-a");
        vault.remove_secret("tier-c").expect("remove tier-c");
        assert!(vault.list_secrets().expect("list after remove").is_empty());
    }

    #[test]
    fn has_prf_secrets_run_routing() {
        // Validates the routing logic used in fetch_and_spawn + the single-tier guard:
        // - Tier A only → has_prf_secrets = false (master key path)
        // - Tier C only → has_prf_secrets = true (PRF path)
        // - Mixing tiers in one alias → rejected with TierConflict (no silent drop)
        let temp = tempfile::TempDir::new().expect("tempdir");
        let db_path = temp.path().join("vault.db");
        let vault = Vault::new_with_key(&db_path, MASTER).expect("vault");

        // Tier A only.
        vault
            .add_env_var("svc-a", "TOKEN", "abc", MASTER, 1000)
            .expect("add tier a");
        assert!(!vault.has_prf_secrets("svc-a").expect("tier-a check"));

        // Tier C only.
        vault
            .add_prf_secret(
                "svc-c",
                "SECRET",
                SecretType::EnvVar,
                &[0u8; 12],
                &[0u8; 16],
                1000,
            )
            .expect("add tier c");
        assert!(vault.has_prf_secrets("svc-c").expect("tier-c check"));

        // Single-tier guard: an alias must not mix tiers. svc-both starts as Tier A;
        // attempting to add a Tier C secret to it must be rejected with TierConflict,
        // and the reverse (Tier C alias gaining a Tier A secret) too.
        vault
            .add_env_var("svc-both", "TIER_A", "val", MASTER, 1000)
            .expect("add tier a both");
        let mix_c = vault.add_prf_secret(
            "svc-both",
            "TIER_C",
            SecretType::EnvVar,
            &[0u8; 12],
            &[0u8; 16],
            1000,
        );
        assert!(
            matches!(mix_c, Err(AirlockError::TierConflict(_))),
            "adding Tier C to a Tier A alias must be a TierConflict, got {mix_c:?}"
        );
        // The rejected insert left svc-both pure Tier A.
        assert!(!vault.has_prf_secrets("svc-both").expect("still no prf"));
        assert!(vault.has_master_secrets("svc-both").expect("still master"));

        // Reverse direction: a pure Tier C alias must reject a Tier A insert.
        let mix_a = vault.add_env_var("svc-c", "EXTRA", "val", MASTER, 1000);
        assert!(
            matches!(mix_a, Err(AirlockError::TierConflict(_))),
            "adding Tier A to a Tier C alias must be a TierConflict, got {mix_a:?}"
        );
        assert!(!vault.has_master_secrets("svc-c").expect("still no master"));
    }

    #[test]
    fn prf_capable_flag() {
        let temp = tempfile::TempDir::new().expect("tempdir");
        let db_path = temp.path().join("vault.db");
        let vault = Vault::new_with_key(&db_path, MASTER).expect("vault");

        use crate::auth::AuthenticatorRecord;
        let cred_id = vec![0xDDu8; 16];
        vault
            .store_authenticator(&AuthenticatorRecord {
                alias: "test-key".into(),
                credential_id: cred_id.clone(),
                public_key: vec![],
                user_handle: vec![],
                sign_count: 0,
            })
            .expect("store auth");

        assert!(vault
            .list_prf_capable_authenticators()
            .expect("list prf")
            .is_empty());

        vault.set_prf_capable(&cred_id, true).expect("set prf");
        let capable = vault
            .list_prf_capable_authenticators()
            .expect("list prf after set");
        assert_eq!(capable.len(), 1);
        assert_eq!(capable[0].credential_id, cred_id);

        vault.set_prf_capable(&cred_id, false).expect("unset prf");
        assert!(vault
            .list_prf_capable_authenticators()
            .expect("list prf after unset")
            .is_empty());
    }
}
