//! The blind index hashes that `nacl` and `boring` share.

use argon2::{Algorithm, Argon2, Block, Params, Version};
use blake2::digest::consts::*;
use blake2::digest::{KeyInit, Mac};
use blake2::{Blake2b128, Blake2bMac, Digest};
use zeroize::Zeroizing;

use crate::{IndexError, IndexKey, SlowCost};

/// Keyed BLAKE2b. For an index of up to 263 bits it has 32 bytes, which the caller cuts or fills up. A larger one has
/// `bits / 8` bytes, and a hash of another length has nothing in common with it.
pub(super) fn fast_hash(key: &IndexKey, input: &[u8], bits: u16) -> Zeroizing<Vec<u8>> {
    // The size is part of the hash function's type.
    macro_rules! hash {
        ($size:ty) => {{
            let mut mac = <Blake2bMac<$size> as KeyInit>::new_from_slice(key.expose())
                .expect("BLAKE2b takes keys of up to 64 bytes");
            mac.update(input);
            Zeroizing::new(mac.finalize().into_bytes().to_vec())
        }};
    }
    macro_rules! hash_with_size {
        ($bytes:expr, $($number:literal $size:ty)*) => {
            match $bytes {
                $($number => hash!($size),)*
                _ => hash!(U32),
            }
        };
    }

    hash_with_size!(bits / 8,
        33 U33 34 U34 35 U35 36 U36 37 U37 38 U38 39 U39 40 U40 41 U41 42 U42 43 U43 44 U44 45 U45 46 U46 47 U47 48 U48
        49 U49 50 U50 51 U51 52 U52 53 U53 54 U54 55 U55 56 U56 57 U57 58 U58 59 U59 60 U60 61 U61 62 U62 63 U63 64 U64)
}

/// Argon2id with a salt made from the key, so equal values of two indexes have different hashes.
pub(super) fn slow_hash(
    key: &IndexKey,
    input: &[u8],
    bits: u16,
    cost: SlowCost,
) -> Result<Zeroizing<Vec<u8>>, IndexError> {
    let mut hash = Zeroizing::new(vec![0; usize::from(bits / 8).max(16)]);
    let params = Params::new(cost.memlimit / 1024, cost.opslimit, 1, Some(hash.len())).map_err(|_| IndexError::Cost)?;

    // The crate's own buffer isn't wiped. This one is, and too little memory is an error instead of an abort.
    let blocks = params.block_count();
    let mut memory = Zeroizing::new(Vec::new());
    memory.try_reserve_exact(blocks).map_err(|_| IndexError::Failed)?;
    memory.resize(blocks, Block::default());
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into_with_memory(input, &Blake2b128::digest(key.expose()), &mut hash, &mut memory[..])
        .map_err(|_| IndexError::Failed)?;

    Ok(hash)
}
