use zeroize::Zeroizing;

use crate::IndexError;

/// How the value of a blind index is computed.
///
/// Everything here changes the value, so existing index rows have to be computed again after a change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IndexSpec<'a> {
    /// The name of the index, which is part of its key.
    pub name: &'a str,
    /// The size of the value, from 1 to 512 bits.
    ///
    /// Equal values always share an index value. In a small index some different values share one too. A match then
    /// doesn't prove that two values are equal, and a search returns false matches, which have to be compared after
    /// decryption. No size protects a column that has only a few possible values, such as a diagnosis.
    ///
    /// Use a multiple of 8. Otherwise the bits after the last whole byte can be zero, as in CipherSweet: with `fips`
    /// from 9 bits on, and with the other backends from 257 bits on, or from 129 if the hash is slow.
    pub bits: u16,
    /// The hash function.
    pub hash: IndexHash,
}

/// The hash function of a blind index. Both use a secret key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IndexHash {
    /// A slow hash, so that someone who gets hold of the key and the database can't try every possible value quickly.
    /// CipherSweet's default.
    Slow(SlowCost),
    /// A fast hash, for values that are hard to guess.
    Fast,
}

/// What the slow hash costs. [`Self::DEFAULT`] is also the least: anything lower is raised to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlowCost {
    /// Passes of Argon2id, for the `nacl` and `boring` backends.
    pub opslimit: u32,
    /// Memory of Argon2id in bytes, for the `nacl` and `boring` backends.
    pub memlimit: u32,
    /// Rounds of PBKDF2, for the `fips` backend.
    pub iterations: u32,
}

impl Default for SlowCost {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl SlowCost {
    /// CipherSweet's cost.
    pub const DEFAULT: Self = Self {
        // These two are the constants of paragonie/sodium_compat. Those of libsodium itself are 2 and 64 MiB.
        opslimit: 4,
        memlimit: 32 * 1024 * 1024,
        iterations: 50_000,
    };

    /// This cost, with anything under the default raised to it.
    pub(crate) fn at_least_default(self) -> Self {
        let least = Self::DEFAULT;

        Self {
            opslimit: self.opslimit.max(least.opslimit),
            memlimit: self.memlimit.max(least.memlimit),
            iterations: self.iterations.max(least.iterations),
        }
    }
}

impl IndexSpec<'_> {
    pub(crate) fn check(&self) -> Result<(), IndexError> {
        if (1..=512).contains(&self.bits) {
            Ok(())
        } else {
            Err(IndexError::Size(self.bits))
        }
    }
}

/// Keeps the first bits of a hash. CipherSweet fills a hash that is too short with zeros.
pub(crate) fn first_bits(mut hash: Zeroizing<Vec<u8>>, bits: u16) -> Zeroizing<Vec<u8>> {
    let whole_bytes = usize::from(bits / 8);
    let rest = bits % 8;
    hash.resize(whole_bytes + usize::from(rest > 0), 0);
    if rest > 0 {
        hash[whole_bytes] &= 0xff << (8 - rest);
    }

    hash
}
