#[cfg(feature = "std")]
use crate::error::VelvetError;
use crate::sha256::Sha256;

/// Deterministic PRNG seeded from 32 bytes (intended for reproducible tests and `no_std` environments).
pub struct DeterministicRng {
    seed: [u8; 32],
    counter: u64,
}

impl DeterministicRng {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self { seed, counter: 0 }
    }

    pub fn fill_bytes(&mut self, mut out: &mut [u8]) {
        while !out.is_empty() {
            let mut h = Sha256::new();
            h.update(b"VL1:DET_RNG:");
            h.update(&self.seed);
            h.update(&self.counter.to_be_bytes());
            let block = h.finalize();
            self.counter = self.counter.wrapping_add(1);
            let take = out.len().min(32);
            out[..take].copy_from_slice(&block[..take]);
            out = &mut out[take..];
        }
    }

    pub fn next_array<const N: usize>(&mut self) -> [u8; N] {
        let mut buf = [0u8; N];
        self.fill_bytes(&mut buf);
        buf
    }
}

/// Fill `buf` with cryptographically secure random bytes from `/dev/urandom` on Unix.
#[cfg(feature = "std")]
pub fn random_bytes(buf: &mut [u8]) -> Result<(), VelvetError> {
    use std::fs::File;
    use std::io::Read;

    if buf.is_empty() {
        return Ok(());
    }
    let mut f = File::open("/dev/urandom").map_err(|_| VelvetError::RngError)?;
    f.read_exact(buf).map_err(|_| VelvetError::RngError)?;
    Ok(())
}

/// Generate a fixed-size random byte array using the OS CSPRNG.
#[cfg(feature = "std")]
pub fn random_array<const N: usize>() -> Result<[u8; N], VelvetError> {
    let mut buf = [0u8; N];
    random_bytes(&mut buf)?;
    Ok(buf)
}
