use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::params::Params as Argon2Params;
use argon2::{Algorithm, Argon2, Version};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use clap::{Parser, Subcommand};
use rand::RngCore;
use rpassword::prompt_password;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroize;

const VAULT_DIR_NAME: &str = ".securevault";
const VAULT_FILE_NAME: &str = "vault.json";
const FILE_VERSION: u8 = 1;

#[derive(Parser)]
#[command(name = "securevault", version, about = "Local-only credential manager")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Create a new empty vault
    Init,
    /// Store or update a secret value for a key
    Set {
        key: String,
        #[arg(long)]
        value: Option<String>,
    },
    /// Retrieve a secret value by key
    Get { key: String },
    /// List all keys
    List,
    /// Delete a key
    Delete { key: String },
    /// Change the master password
    ChangePassword,
}

#[derive(Debug, Error)]
enum VaultError {
    #[error("vault already exists at {0}")]
    VaultExists(String),
    #[error("vault not found at {0}")]
    VaultNotFound(String),
    #[error("invalid password or corrupted vault")]
    InvalidPasswordOrCorrupt,
    #[error("missing home directory")]
    NoHomeDir,
    #[error("io error: {0}")]
    Io(#[from] io::Error),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("crypto error")]
    Crypto,
}

#[derive(Serialize, Deserialize)]
struct VaultFile {
    version: u8,
    kdf: KdfParams,
    nonce_b64: String,
    ciphertext_b64: String,
}

#[derive(Serialize, Deserialize)]
struct KdfParams {
    salt_b64: String,
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
}

#[derive(Serialize, Deserialize, Default)]
struct VaultData {
    entries: BTreeMap<String, String>,
}

fn main() -> Result<(), VaultError> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Init => init_vault(),
        Commands::Set { key, value } => set_secret(&key, value),
        Commands::Get { key } => get_secret(&key),
        Commands::List => list_keys(),
        Commands::Delete { key } => delete_key(&key),
        Commands::ChangePassword => change_password(),
    }
}

fn vault_path() -> Result<PathBuf, VaultError> {
    let home = dirs::home_dir().ok_or(VaultError::NoHomeDir)?;
    Ok(home.join(VAULT_DIR_NAME).join(VAULT_FILE_NAME))
}

fn ensure_vault_dir(path: &Path) -> Result<(), VaultError> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
    }
    Ok(())
}

fn init_vault() -> Result<(), VaultError> {
    let path = vault_path()?;
    if path.exists() {
        return Err(VaultError::VaultExists(path.display().to_string()));
    }
    ensure_vault_dir(&path)?;

    let mut password = prompt_password("Create master password: ")?;
    let mut confirm = prompt_password("Confirm master password: ")?;
    if password != confirm {
        password.zeroize();
        confirm.zeroize();
        return Err(VaultError::InvalidPasswordOrCorrupt);
    }
    confirm.zeroize();

    let data = VaultData::default();
    let file = encrypt_vault(&password, &data)?;
    password.zeroize();

    write_vault_file(&path, &file)?;
    println!("Initialized vault at {}", path.display());
    Ok(())
}

fn set_secret(key: &str, value: Option<String>) -> Result<(), VaultError> {
    let path = vault_path()?;
    let (mut password, mut data, kdf) = load_and_decrypt(&path)?;

    let secret = match value {
        Some(v) => v,
        None => prompt_password("Secret value: ")?,
    };

    data.entries.insert(key.to_string(), secret);
    let file = encrypt_vault_with_kdf(&password, &data, &kdf)?;
    password.zeroize();
    write_vault_file(&path, &file)?;
    println!("Stored {key}");
    Ok(())
}

fn get_secret(key: &str) -> Result<(), VaultError> {
    let path = vault_path()?;
    let (mut password, data, _kdf) = load_and_decrypt(&path)?;
    password.zeroize();

    match data.entries.get(key) {
        Some(value) => {
            println!("{value}");
            Ok(())
        }
        None => {
            println!("Key not found: {key}");
            Ok(())
        }
    }
}

fn list_keys() -> Result<(), VaultError> {
    let path = vault_path()?;
    let (mut password, data, _kdf) = load_and_decrypt(&path)?;
    password.zeroize();

    if data.entries.is_empty() {
        println!("No entries");
    } else {
        for key in data.entries.keys() {
            println!("{key}");
        }
    }
    Ok(())
}

fn delete_key(key: &str) -> Result<(), VaultError> {
    let path = vault_path()?;
    let (mut password, mut data, kdf) = load_and_decrypt(&path)?;

    if data.entries.remove(key).is_some() {
        let file = encrypt_vault_with_kdf(&password, &data, &kdf)?;
        password.zeroize();
        write_vault_file(&path, &file)?;
        println!("Deleted {key}");
    } else {
        password.zeroize();
        println!("Key not found: {key}");
    }
    Ok(())
}

fn change_password() -> Result<(), VaultError> {
    let path = vault_path()?;
    let (mut old_password, data, _kdf) = load_and_decrypt(&path)?;

    let mut new_password = prompt_password("New master password: ")?;
    let mut confirm = prompt_password("Confirm new master password: ")?;
    if new_password != confirm {
        old_password.zeroize();
        new_password.zeroize();
        confirm.zeroize();
        return Err(VaultError::InvalidPasswordOrCorrupt);
    }
    confirm.zeroize();

    let file = encrypt_vault(&new_password, &data)?;
    old_password.zeroize();
    new_password.zeroize();
    write_vault_file(&path, &file)?;
    println!("Password updated");
    Ok(())
}

fn load_and_decrypt(path: &Path) -> Result<(String, VaultData, KdfParams), VaultError> {
    if !path.exists() {
        return Err(VaultError::VaultNotFound(path.display().to_string()));
    }
    let mut password = prompt_password("Master password: ")?;

    let file = read_vault_file(path)?;
    let data = decrypt_vault(&password, &file)?;

    Ok((password, data, file.kdf))
}

fn read_vault_file(path: &Path) -> Result<VaultFile, VaultError> {
    let mut buf = String::new();
    let mut f = fs::File::open(path)?;
    f.read_to_string(&mut buf)?;
    Ok(serde_json::from_str(&buf)?)
}

fn write_vault_file(path: &Path, file: &VaultFile) -> Result<(), VaultError> {
    let json = serde_json::to_string_pretty(file)?;
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    f.write_all(json.as_bytes())?;
    Ok(())
}

fn encrypt_vault(password: &str, data: &VaultData) -> Result<VaultFile, VaultError> {
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut salt);
    rand::thread_rng().fill_bytes(&mut nonce);

    let params = Argon2Params::new(64 * 1024, 3, 1, Some(32)).map_err(|_| VaultError::Crypto)?;
    let kdf = KdfParams {
        salt_b64: B64.encode(salt),
        m_cost_kib: params.m_cost(),
        t_cost: params.t_cost(),
        p_cost: params.p_cost(),
    };

    encrypt_vault_with_kdf_and_nonce(password, data, &kdf, &nonce)
}

fn encrypt_vault_with_kdf(
    password: &str,
    data: &VaultData,
    kdf: &KdfParams,
) -> Result<VaultFile, VaultError> {
    let mut nonce = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce);
    encrypt_vault_with_kdf_and_nonce(password, data, kdf, &nonce)
}

fn encrypt_vault_with_kdf_and_nonce(
    password: &str,
    data: &VaultData,
    kdf: &KdfParams,
    nonce: &[u8; 12],
) -> Result<VaultFile, VaultError> {
    let salt = B64
        .decode(&kdf.salt_b64)
        .map_err(|_| VaultError::Crypto)?;
    let key = derive_key(password, &salt, kdf)?;

    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| VaultError::Crypto)?;
    let plaintext = serde_json::to_vec(data)?;
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(nonce), plaintext.as_ref())
        .map_err(|_| VaultError::Crypto)?;

    Ok(VaultFile {
        version: FILE_VERSION,
        kdf: KdfParams {
            salt_b64: kdf.salt_b64.clone(),
            m_cost_kib: kdf.m_cost_kib,
            t_cost: kdf.t_cost,
            p_cost: kdf.p_cost,
        },
        nonce_b64: B64.encode(nonce),
        ciphertext_b64: B64.encode(ciphertext),
    })
}

fn decrypt_vault(password: &str, file: &VaultFile) -> Result<VaultData, VaultError> {
    if file.version != FILE_VERSION {
        return Err(VaultError::InvalidPasswordOrCorrupt);
    }

    let salt = B64
        .decode(&file.kdf.salt_b64)
        .map_err(|_| VaultError::Crypto)?;
    let nonce = B64
        .decode(&file.nonce_b64)
        .map_err(|_| VaultError::Crypto)?;
    let ciphertext = B64
        .decode(&file.ciphertext_b64)
        .map_err(|_| VaultError::Crypto)?;

    let key = derive_key(password, &salt, &file.kdf)?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| VaultError::Crypto)?;
    let plaintext = cipher
        .decrypt(Nonce::from_slice(&nonce), ciphertext.as_ref())
        .map_err(|_| VaultError::InvalidPasswordOrCorrupt)?;

    Ok(serde_json::from_slice(&plaintext)?)
}

fn derive_key(password: &str, salt: &[u8], params: &KdfParams) -> Result<[u8; 32], VaultError> {
    let argon2_params = Argon2Params::new(
        params.m_cost_kib,
        params.t_cost,
        params.p_cost,
        Some(32),
    )
    .map_err(|_| VaultError::Crypto)?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon2_params);
    let mut key = [0u8; 32];
    argon2
        .hash_password_into(password.as_bytes(), salt, &mut key)
        .map_err(|_| VaultError::Crypto)?;
    Ok(key)
}
