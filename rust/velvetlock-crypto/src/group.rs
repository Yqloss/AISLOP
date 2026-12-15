use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use crate::aead::{aead_decrypt, aead_encrypt};
use crate::error::VelvetError;
use crate::ratchet::{kdf_ck, msg_nonce, MAX_SKIP};
use crate::zeroize::zeroize;

/// E2EE Group Sender Key symmetric ratchet state per PROTOCOL.md section 9.
#[derive(Clone)]
pub struct GroupSenderKey {
    gid: String,
    chain_key: [u8; 32],
    iter: u32,
    skipped_keys: BTreeMap<u32, [u8; 32]>,
}

impl Drop for GroupSenderKey {
    fn drop(&mut self) {
        zeroize(&mut self.chain_key);
        for k in self.skipped_keys.values_mut() {
            zeroize(k);
        }
        self.skipped_keys.clear();
    }
}

impl GroupSenderKey {
    pub fn new(gid: impl Into<String>, chain_key: [u8; 32]) -> Self {
        Self {
            gid: gid.into(),
            chain_key,
            iter: 0,
            skipped_keys: BTreeMap::new(),
        }
    }

    #[cfg(feature = "std")]
    pub fn generate(gid: impl Into<String>) -> Result<Self, VelvetError> {
        let chain_key = crate::rng::random_array::<32>()?;
        Ok(Self::new(gid, chain_key))
    }

    pub fn gid(&self) -> &str {
        &self.gid
    }

    pub fn chain_key(&self) -> &[u8; 32] {
        &self.chain_key
    }

    pub fn iter(&self) -> u32 {
        self.iter
    }

    fn build_aad(&self, iter: u32) -> Vec<u8> {
        let mut aad = Vec::with_capacity(5 + self.gid.len() + 4);
        aad.extend_from_slice(b"VL1G:");
        aad.extend_from_slice(self.gid.as_bytes());
        aad.extend_from_slice(&iter.to_be_bytes());
        aad
    }

    /// Advance sender chain key and encrypt `inner_json`, returning `(iter, ciphertext_and_tag)`.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<(u32, Vec<u8>), VelvetError> {
        let current_iter = self.iter;
        let (mut mk, next_ck) = kdf_ck(&self.chain_key);
        let nonce = msg_nonce(&mk);
        let aad = self.build_aad(current_iter);
        let ct = aead_encrypt(&mk, &nonce, &aad, plaintext);
        zeroize(&mut mk);

        self.chain_key = next_ck;
        self.iter = self.iter.checked_add(1).ok_or(VelvetError::InvalidLength)?;
        Ok((current_iter, ct))
    }

    /// Decrypt a group message at `target_iter`, supporting out-of-order delivery up to `MAX_SKIP`.
    pub fn decrypt(&mut self, target_iter: u32, ct: &[u8]) -> Result<Vec<u8>, VelvetError> {
        let aad = self.build_aad(target_iter);

        if let Some(mk_ref) = self.skipped_keys.get(&target_iter) {
            let mut mk = *mk_ref;
            let nonce = msg_nonce(&mk);
            let res = aead_decrypt(&mk, &nonce, &aad, ct);
            zeroize(&mut mk);
            let pt = res?;
            if let Some(mut old) = self.skipped_keys.remove(&target_iter) {
                zeroize(&mut old);
            }
            return Ok(pt);
        }

        if target_iter < self.iter {
            return Err(VelvetError::AuthFailed);
        }
        let gap = (target_iter - self.iter) as usize;
        if gap > MAX_SKIP {
            return Err(VelvetError::SkippedLimitExceeded);
        }

        let mut staged = self.clone();
        while staged.iter < target_iter {
            let (mk, next_ck) = kdf_ck(&staged.chain_key);
            staged.chain_key = next_ck;
            staged.skipped_keys.insert(staged.iter, mk);
            staged.iter += 1;
        }

        let (mut mk, next_ck) = kdf_ck(&staged.chain_key);
        staged.chain_key = next_ck;
        staged.iter = staged.iter.checked_add(1).ok_or(VelvetError::InvalidLength)?;

        let nonce = msg_nonce(&mk);
        let res = aead_decrypt(&mk, &nonce, &aad, ct);
        zeroize(&mut mk);
        let pt = res?;

        *self = staged;
        Ok(pt)
    }
}
