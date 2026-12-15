use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::aead::{aead_decrypt, aead_encrypt};
use crate::error::VelvetError;
use crate::identity::KeyPair;
use crate::kdf::{hkdf_sha256_array, hmac_sha256};
use crate::padding::{pad_zero, unpad};
use crate::x25519::x25519;
use crate::zeroize::zeroize;

/// Maximum number of skipped message keys per chain step (per PROTOCOL.md).
pub const MAX_SKIP: usize = 64;
const MAX_TOTAL_SKIPPED: usize = 256;

/// `KDF_RK(rk, dh_out)` -> `(new_rk, new_ck)`.
pub fn kdf_rk(rk: &[u8; 32], dh_out: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let mut okm = hkdf_sha256_array::<64>(rk, dh_out, b"VL1:RATCHET_RK");
    let mut new_rk = [0u8; 32];
    let mut new_ck = [0u8; 32];
    new_rk.copy_from_slice(&okm[..32]);
    new_ck.copy_from_slice(&okm[32..64]);
    zeroize(&mut okm);
    (new_rk, new_ck)
}

/// `KDF_CK(ck)` -> `(mk, next_ck)`.
pub fn kdf_ck(ck: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let mk = hmac_sha256(ck, &[0x01]);
    let next_ck = hmac_sha256(ck, &[0x02]);
    (mk, next_ck)
}

/// `MSG_NONCE(mk)` -> 12-byte ChaCha20-Poly1305 nonce.
pub fn msg_nonce(mk: &[u8; 32]) -> [u8; 12] {
    hkdf_sha256_array::<12>(&[], mk, b"VL1:MSG_NONCE")
}

/// X3DH + PQ-PSK initiator root key derivation (`RK_0`).
pub fn x3dh_initiator_rk0(
    ik_a_priv: &[u8; 32],
    ek_a_priv: &[u8; 32],
    bob_ik_pub: &[u8; 32],
    bob_spk_pub: &[u8; 32],
    psk: &[u8; 32],
) -> Result<[u8; 32], VelvetError> {
    let mut dh1 = x25519(ik_a_priv, bob_spk_pub)?;
    let mut dh2 = x25519(ek_a_priv, bob_ik_pub)?;
    let mut dh3 = x25519(ek_a_priv, bob_spk_pub)?;

    let mut ikm = [0u8; 128];
    ikm[0..32].copy_from_slice(&dh1);
    ikm[32..64].copy_from_slice(&dh2);
    ikm[64..96].copy_from_slice(&dh3);
    ikm[96..128].copy_from_slice(psk);

    let salt = [0u8; 32];
    let rk0 = hkdf_sha256_array::<32>(&salt, &ikm, b"VL1:X3DH_INIT");

    zeroize(&mut dh1);
    zeroize(&mut dh2);
    zeroize(&mut dh3);
    zeroize(&mut ikm);
    Ok(rk0)
}

/// X3DH + PQ-PSK responder root key derivation (`RK_0`).
pub fn x3dh_responder_rk0(
    ik_b_priv: &[u8; 32],
    spk_b_priv: &[u8; 32],
    alice_ik_pub: &[u8; 32],
    alice_ek_pub: &[u8; 32],
    psk: &[u8; 32],
) -> Result<[u8; 32], VelvetError> {
    let mut dh1 = x25519(spk_b_priv, alice_ik_pub)?;
    let mut dh2 = x25519(ik_b_priv, alice_ek_pub)?;
    let mut dh3 = x25519(spk_b_priv, alice_ek_pub)?;

    let mut ikm = [0u8; 128];
    ikm[0..32].copy_from_slice(&dh1);
    ikm[32..64].copy_from_slice(&dh2);
    ikm[64..96].copy_from_slice(&dh3);
    ikm[96..128].copy_from_slice(psk);

    let salt = [0u8; 32];
    let rk0 = hkdf_sha256_array::<32>(&salt, &ikm, b"VL1:X3DH_INIT");

    zeroize(&mut dh1);
    zeroize(&mut dh2);
    zeroize(&mut dh3);
    zeroize(&mut ikm);
    Ok(rk0)
}

/// VL1 Double Ratchet session state with automatic key zeroization on Drop.
#[derive(Clone)]
pub struct RatchetSession {
    rk: [u8; 32],
    dhs: KeyPair,
    dhr: Option<[u8; 32]>,
    cks: Option<[u8; 32]>,
    ckr: Option<[u8; 32]>,
    ns: u32,
    nr: u32,
    pn: u32,
    skipped_keys: BTreeMap<([u8; 32], u32), [u8; 32]>,
}

impl Drop for RatchetSession {
    fn drop(&mut self) {
        zeroize(&mut self.rk);
        if let Some(ref mut k) = self.cks {
            zeroize(k);
        }
        if let Some(ref mut k) = self.ckr {
            zeroize(k);
        }
        for v in self.skipped_keys.values_mut() {
            zeroize(v);
        }
        self.skipped_keys.clear();
    }
}

impl RatchetSession {
    /// Initialize initiator session with a caller-supplied ephemeral keypair `ek_a_priv`.
    pub fn init_initiator_with_ek(
        ik_a_priv: &[u8; 32],
        ek_a_priv: [u8; 32],
        bob_ik_pub: &[u8; 32],
        bob_spk_pub: &[u8; 32],
        psk: &[u8; 32],
    ) -> Result<Self, VelvetError> {
        let dhs = KeyPair::from_private(ek_a_priv);
        let rk0 = x3dh_initiator_rk0(ik_a_priv, &dhs.priv_key, bob_ik_pub, bob_spk_pub, psk)?;
        let mut dh_out = x25519(&dhs.priv_key, bob_spk_pub)?;
        let (rk, cks) = kdf_rk(&rk0, &dh_out);
        zeroize(&mut dh_out);

        Ok(Self {
            rk,
            dhs,
            dhr: Some(*bob_spk_pub),
            cks: Some(cks),
            ckr: None,
            ns: 0,
            nr: 0,
            pn: 0,
            skipped_keys: BTreeMap::new(),
        })
    }

    /// Initialize initiator session with a freshly generated CSPRNG ephemeral keypair.
    #[cfg(feature = "std")]
    pub fn init_initiator(
        ik_a_priv: &[u8; 32],
        bob_ik_pub: &[u8; 32],
        bob_spk_pub: &[u8; 32],
        psk: &[u8; 32],
    ) -> Result<Self, VelvetError> {
        let ek_priv = crate::rng::random_array::<32>()?;
        Self::init_initiator_with_ek(ik_a_priv, ek_priv, bob_ik_pub, bob_spk_pub, psk)
    }

    /// Initialize responder session from Alice's first message (`IK_A_pub` and `header.dh_pub = EK_A_pub`).
    pub fn init_responder(
        ik_b_priv: &[u8; 32],
        spk_b_priv: &[u8; 32],
        alice_ik_pub: &[u8; 32],
        alice_ek_pub: &[u8; 32],
        psk: &[u8; 32],
    ) -> Result<Self, VelvetError> {
        let rk0 = x3dh_responder_rk0(ik_b_priv, spk_b_priv, alice_ik_pub, alice_ek_pub, psk)?;
        let dhs = KeyPair::from_private(*spk_b_priv);

        Ok(Self {
            rk: rk0,
            dhs,
            dhr: None,
            cks: None,
            ckr: None,
            ns: 0,
            nr: 0,
            pn: 0,
            skipped_keys: BTreeMap::new(),
        })
    }

    /// Current sending DH public key.
    pub fn dhs_pub(&self) -> &[u8; 32] {
        &self.dhs.pub_key
    }

    /// Encrypt `plaintext` using deterministic zero-byte padding (for vector testing).
    pub fn encrypt_deterministic(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, VelvetError> {
        let padded = pad_zero(plaintext)?;
        self.encrypt_padded(&padded)
    }

    /// Encrypt `plaintext` using CSPRNG fixed-bucket padding.
    #[cfg(feature = "std")]
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, VelvetError> {
        let padded = crate::padding::pad_random(plaintext)?;
        self.encrypt_padded(&padded)
    }

    fn encrypt_padded(&mut self, padded: &[u8]) -> Result<Vec<u8>, VelvetError> {
        let cks = self.cks.ok_or(VelvetError::MissingSessionState)?;
        let (mut mk, next_cks) = kdf_ck(&cks);

        let mut header = [0u8; 40];
        header[0..32].copy_from_slice(&self.dhs.pub_key);
        header[32..36].copy_from_slice(&self.pn.to_be_bytes());
        header[36..40].copy_from_slice(&self.ns.to_be_bytes());

        let nonce = msg_nonce(&mk);
        let ct = aead_encrypt(&mk, &nonce, &header, padded);
        zeroize(&mut mk);

        self.cks = Some(next_cks);
        self.ns = self.ns.checked_add(1).ok_or(VelvetError::InvalidLength)?;

        let mut out = Vec::with_capacity(40 + ct.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Decrypt a Double Ratchet message using a freshly generated CSPRNG keypair on DH ratchet step.
    #[cfg(feature = "std")]
    pub fn decrypt(&mut self, msg: &[u8]) -> Result<Vec<u8>, VelvetError> {
        self.decrypt_with_dh_provider(msg, || crate::rng::random_array::<32>())
    }

    /// Decrypt a Double Ratchet message with a caller-supplied `next_dhs_priv` when a DH ratchet step occurs.
    pub fn decrypt_with_next_dh(
        &mut self,
        msg: &[u8],
        next_dhs_priv: Option<[u8; 32]>,
    ) -> Result<Vec<u8>, VelvetError> {
        let mut provided = next_dhs_priv;
        self.decrypt_with_dh_provider(msg, || provided.take().ok_or(VelvetError::MissingSessionState))
    }

    fn decrypt_with_dh_provider<F>(
        &mut self,
        msg: &[u8],
        mut next_dh_priv: F,
    ) -> Result<Vec<u8>, VelvetError>
    where
        F: FnMut() -> Result<[u8; 32], VelvetError>,
    {
        if msg.len() < 40 + 16 {
            return Err(VelvetError::InvalidLength);
        }
        let header = &msg[0..40];
        let mut dh_pub = [0u8; 32];
        dh_pub.copy_from_slice(&header[0..32]);
        let pn = u32::from_be_bytes([header[32], header[33], header[34], header[35]]);
        let n = u32::from_be_bytes([header[36], header[37], header[38], header[39]]);
        let ct = &msg[40..];

        // 1. Check skipped message keys first
        if let Some(mk_ref) = self.skipped_keys.get(&(dh_pub, n)) {
            let mut mk = *mk_ref;
            let nonce = msg_nonce(&mk);
            let res = aead_decrypt(&mk, &nonce, header, ct);
            zeroize(&mut mk);
            let padded = res?;
            let pt = unpad(&padded)?.to_vec();
            if let Some(mut old) = self.skipped_keys.remove(&(dh_pub, n)) {
                zeroize(&mut old);
            }
            return Ok(pt);
        }

        // Work on a cloned candidate state so forged/corrupted packets cannot desync the session.
        let mut staged = self.clone();

        // 2. Perform DH ratchet step if peer's DH public key changed
        if staged.dhr != Some(dh_pub) {
            if staged.ckr.is_some() {
                staged.skip_message_keys(pn)?;
            }
            staged.pn = staged.ns;
            staged.ns = 0;
            staged.nr = 0;
            staged.dhr = Some(dh_pub);

            let mut dh_recv = x25519(&staged.dhs.priv_key, &dh_pub)?;
            let (new_rk, new_ckr) = kdf_rk(&staged.rk, &dh_recv);
            zeroize(&mut dh_recv);
            staged.rk = new_rk;
            staged.ckr = Some(new_ckr);

            let fresh_priv = next_dh_priv()?;
            staged.dhs = KeyPair::from_private(fresh_priv);

            let mut dh_send = x25519(&staged.dhs.priv_key, &dh_pub)?;
            let (new_rk2, new_cks) = kdf_rk(&staged.rk, &dh_send);
            zeroize(&mut dh_send);
            staged.rk = new_rk2;
            staged.cks = Some(new_cks);
        }

        // 3. Skip ahead in receiving chain if needed
        staged.skip_message_keys(n)?;

        let ckr = staged.ckr.ok_or(VelvetError::MissingSessionState)?;
        let (mut mk, next_ckr) = kdf_ck(&ckr);
        staged.ckr = Some(next_ckr);
        staged.nr = staged.nr.checked_add(1).ok_or(VelvetError::InvalidLength)?;

        let nonce = msg_nonce(&mk);
        let padded = aead_decrypt(&mk, &nonce, header, ct);
        zeroize(&mut mk);
        let padded = padded?;
        let pt = unpad(&padded)?.to_vec();

        *self = staged;
        Ok(pt)
    }

    fn skip_message_keys(&mut self, until: u32) -> Result<(), VelvetError> {
        if until < self.nr {
            return Err(VelvetError::AuthFailed);
        }
        let gap = (until - self.nr) as usize;
        if gap > MAX_SKIP {
            return Err(VelvetError::SkippedLimitExceeded);
        }
        if let Some(mut ckr) = self.ckr {
            let dhr = self.dhr.ok_or(VelvetError::MissingSessionState)?;
            while self.nr < until {
                let (mk, next_ckr) = kdf_ck(&ckr);
                ckr = next_ckr;
                if self.skipped_keys.len() >= MAX_TOTAL_SKIPPED {
                    if let Some((&oldest_key, _)) = self.skipped_keys.iter().next() {
                        if let Some(mut evicted) = self.skipped_keys.remove(&oldest_key) {
                            zeroize(&mut evicted);
                        }
                    }
                }
                self.skipped_keys.insert((dhr, self.nr), mk);
                self.nr += 1;
            }
            self.ckr = Some(ckr);
        }
        Ok(())
    }
}
