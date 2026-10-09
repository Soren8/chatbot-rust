//! Run-key wrapping, subkeys, and authenticated-encryption helpers.

use std::fmt;

use aes_gcm::aead::{Aead, AeadCore, Generate, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use rand::Rng;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::enc_key::EncryptionKey;

use super::ids::ThreadId;
use super::tables::user_prefix;
use super::LogError;

const NONCE_LEN: usize = 12;
const WRAP_INFO: &[u8] = b"agent-log/wrap/v1";
const SERVER_WRAP_INFO: &[u8] = b"agent-log/server-wrap/v1";

pub struct RunKey(pub(crate) Zeroizing<[u8; 32]>);

impl RunKey {
    pub fn generate() -> Self {
        let mut bytes = Zeroizing::new([0u8; 32]);
        rand::rng().fill_bytes(&mut bytes[..]);
        Self(bytes)
    }
}

impl Clone for RunKey {
    fn clone(&self) -> Self {
        Self(Zeroizing::new(*self.0))
    }
}

impl fmt::Debug for RunKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RunKey([redacted])")
    }
}

pub(crate) fn aes_seal(key: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, LogError> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| LogError::Corrupt)?;
    let nonce: Nonce<<Aes256Gcm as AeadCore>::NonceSize> = Nonce::generate();
    let ct = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| LogError::Corrupt)?;
    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(nonce.as_slice());
    out.extend_from_slice(&ct);
    Ok(out)
}

pub(crate) fn aes_open(key: &[u8], aad: &[u8], input: &[u8]) -> Result<Vec<u8>, LogError> {
    if input.len() < NONCE_LEN + 16 {
        return Err(LogError::Corrupt);
    }
    let (nonce, ct) = input.split_at(NONCE_LEN);
    let nonce: [u8; NONCE_LEN] = nonce.try_into().map_err(|_| LogError::Corrupt)?;
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| LogError::Corrupt)?;
    cipher
        .decrypt(&nonce.into(), Payload { msg: ct, aad })
        .map_err(|_| LogError::Corrupt)
}

fn kek(data_key: &EncryptionKey) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(None, data_key.as_bytes());
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(WRAP_INFO, &mut out[..])
        .expect("valid HKDF output size");
    out
}

fn wrap_aad(owner: &str, thread: ThreadId, epoch: u32) -> Vec<u8> {
    let mut aad = WRAP_INFO.to_vec();
    aad.extend_from_slice(&user_prefix(owner));
    aad.extend_from_slice(thread.as_bytes());
    aad.extend_from_slice(&epoch.to_be_bytes());
    aad
}

pub(crate) fn wrap(
    owner: &str,
    thread: ThreadId,
    epoch: u32,
    run_key: &RunKey,
    data_key: &EncryptionKey,
) -> Result<Vec<u8>, LogError> {
    aes_seal(
        &kek(data_key)[..],
        &wrap_aad(owner, thread, epoch),
        &run_key.0[..],
    )
}

pub(crate) fn unwrap(
    owner: &str,
    thread: ThreadId,
    epoch: u32,
    wrapped: &[u8],
    data_key: &EncryptionKey,
) -> Result<RunKey, LogError> {
    let key = aes_open(&kek(data_key)[..], &wrap_aad(owner, thread, epoch), wrapped)
        .map_err(|_| LogError::KeyRejected)?;
    let bytes: [u8; 32] = key.try_into().map_err(|_| LogError::Corrupt)?;
    Ok(RunKey(Zeroizing::new(bytes)))
}

fn server_kek(master_key: &EncryptionKey) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(None, master_key.as_bytes());
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(SERVER_WRAP_INFO, &mut out[..])
        .expect("valid HKDF output size");
    out
}

fn server_wrap_aad(owner: &str, thread: ThreadId, epoch: u32) -> Vec<u8> {
    let mut aad = SERVER_WRAP_INFO.to_vec();
    aad.extend_from_slice(&user_prefix(owner));
    aad.extend_from_slice(thread.as_bytes());
    aad.extend_from_slice(&epoch.to_be_bytes());
    aad
}

pub(crate) fn server_wrap(
    owner: &str,
    thread: ThreadId,
    epoch: u32,
    run_key: &RunKey,
    master_key: &EncryptionKey,
) -> Result<Vec<u8>, LogError> {
    aes_seal(
        &server_kek(master_key)[..],
        &server_wrap_aad(owner, thread, epoch),
        &run_key.0[..],
    )
}

pub(crate) fn server_unwrap(
    owner: &str,
    thread: ThreadId,
    epoch: u32,
    wrapped: &[u8],
    master_key: &EncryptionKey,
) -> Result<RunKey, LogError> {
    let key = aes_open(
        &server_kek(master_key)[..],
        &server_wrap_aad(owner, thread, epoch),
        wrapped,
    )
    .map_err(|_| LogError::KeyRejected)?;
    let bytes: [u8; 32] = key.try_into().map_err(|_| LogError::Corrupt)?;
    Ok(RunKey(Zeroizing::new(bytes)))
}

pub(crate) fn subkey(run_key: &RunKey, thread: ThreadId, purpose: &[u8]) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(thread.as_bytes()), &run_key.0[..]);
    let mut out = Zeroizing::new([0u8; 32]);
    let mut info = b"agent-log/v1/".to_vec();
    info.extend_from_slice(purpose);
    hk.expand(&info, &mut out[..])
        .expect("valid HKDF output size");
    out
}

pub(crate) fn head_aad(owner: &str, thread: ThreadId, epoch: u32) -> Vec<u8> {
    let mut aad = b"agent-log/v1/head".to_vec();
    aad.extend_from_slice(&user_prefix(owner));
    aad.extend_from_slice(thread.as_bytes());
    aad.extend_from_slice(&epoch.to_be_bytes());
    aad
}

pub(crate) fn record_aad(owner: &str, thread: ThreadId, seq: u64, epoch: u32, kind: u8) -> Vec<u8> {
    let mut aad = b"agent-log/v1".to_vec();
    aad.extend_from_slice(&user_prefix(owner));
    aad.extend_from_slice(thread.as_bytes());
    aad.extend_from_slice(&seq.to_be_bytes());
    aad.extend_from_slice(&epoch.to_be_bytes());
    aad.push(kind);
    aad
}

pub(crate) fn title_aad(owner: &str, thread: ThreadId, epoch: u32) -> Vec<u8> {
    let mut aad = b"agent-log/v1/title".to_vec();
    aad.extend_from_slice(&user_prefix(owner));
    aad.extend_from_slice(thread.as_bytes());
    aad.extend_from_slice(&epoch.to_be_bytes());
    aad
}
