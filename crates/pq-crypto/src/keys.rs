//! Keys, signatures, signing and verification.
//!
//! Wire encoding of [`PublicKey`] and [`Signature`]:
//!
//! ```text
//! [ algorithm id: 1 byte ][ raw FIPS encoding: fixed length for that algorithm ]
//! ```

use alloc::{boxed::Box, vec::Vec};
use core::fmt;

use ml_dsa::{EncodedVerifyingKey, Keypair as _, MlDsa65, MlDsa87, MlDsaParams};
use slh_dsa::Shake128s;

use crate::{
    algorithm::SigAlgorithm,
    context::MAX_CONTEXT_LEN,
    error::Error,
    kdf::{kdf_into, labels},
};

// ---------------------------------------------------------------------------
// Public key
// ---------------------------------------------------------------------------

/// A post-quantum public key tagged with its algorithm.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PublicKey {
    algorithm: SigAlgorithm,
    raw: Vec<u8>,
}

impl PublicKey {
    /// Build from the raw FIPS encoding (no identifier byte). Checks the length.
    pub fn from_raw(algorithm: SigAlgorithm, raw: &[u8]) -> Result<Self, Error> {
        check_len(algorithm.public_key_len(), raw.len())?;
        Ok(Self {
            algorithm,
            raw: raw.to_vec(),
        })
    }

    /// Decode from the wire format `id ‖ raw`.
    pub fn from_bytes(encoded: &[u8]) -> Result<Self, Error> {
        let (&id, raw) = encoded.split_first().ok_or(Error::Empty)?;
        Self::from_raw(SigAlgorithm::from_id(id)?, raw)
    }

    /// Encode to the wire format `id ‖ raw`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + self.raw.len());
        out.push(self.algorithm.id());
        out.extend_from_slice(&self.raw);
        out
    }

    /// The algorithm of this key.
    pub fn algorithm(&self) -> SigAlgorithm {
        self.algorithm
    }

    /// Raw FIPS encoding, without the identifier byte.
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }

    /// Verify `signature` over `message` with context `ctx`.
    ///
    /// Returns `Ok(())` only if the signature is valid. Any other outcome is an error.
    pub fn verify(&self, message: &[u8], ctx: &[u8], signature: &Signature) -> Result<(), Error> {
        verify(self, message, ctx, signature)
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({}, ", self.algorithm)?;
        write_hex_prefix(f, &self.raw)?;
        f.write_str(")")
    }
}

// ---------------------------------------------------------------------------
// Signature
// ---------------------------------------------------------------------------

/// A post-quantum signature tagged with its algorithm.
#[derive(Clone, PartialEq, Eq)]
pub struct Signature {
    algorithm: SigAlgorithm,
    raw: Vec<u8>,
}

impl Signature {
    /// Build from the raw FIPS encoding (no identifier byte). Checks the length only;
    /// the content is checked during verification.
    pub fn from_raw(algorithm: SigAlgorithm, raw: &[u8]) -> Result<Self, Error> {
        check_len(algorithm.signature_len(), raw.len())?;
        Ok(Self {
            algorithm,
            raw: raw.to_vec(),
        })
    }

    /// Decode from the wire format `id ‖ raw`.
    pub fn from_bytes(encoded: &[u8]) -> Result<Self, Error> {
        let (&id, raw) = encoded.split_first().ok_or(Error::Empty)?;
        Self::from_raw(SigAlgorithm::from_id(id)?, raw)
    }

    /// Encode to the wire format `id ‖ raw`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + self.raw.len());
        out.push(self.algorithm.id());
        out.extend_from_slice(&self.raw);
        out
    }

    /// The algorithm of this signature.
    pub fn algorithm(&self) -> SigAlgorithm {
        self.algorithm
    }

    /// Raw FIPS encoding, without the identifier byte.
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Signature({}, ", self.algorithm)?;
        write_hex_prefix(f, &self.raw)?;
        f.write_str(")")
    }
}

// ---------------------------------------------------------------------------
// Verification
// ---------------------------------------------------------------------------

/// Verify `signature` over `message` with context `ctx` under `public_key`.
///
/// Fails closed: it returns `Ok(())` only when the FIPS verification
/// algorithm accepts. Algorithm mismatches, malformed encodings and oversized
/// contexts are errors.
pub fn verify(
    public_key: &PublicKey,
    message: &[u8],
    ctx: &[u8],
    signature: &Signature,
) -> Result<(), Error> {
    if ctx.len() > MAX_CONTEXT_LEN {
        return Err(Error::ContextTooLong);
    }
    if public_key.algorithm != signature.algorithm {
        return Err(Error::AlgorithmMismatch {
            expected: public_key.algorithm,
            found: signature.algorithm,
        });
    }
    let ok = match public_key.algorithm {
        SigAlgorithm::MlDsa65 => {
            mldsa_verify::<MlDsa65>(&public_key.raw, message, ctx, &signature.raw)
        }
        SigAlgorithm::MlDsa87 => {
            mldsa_verify::<MlDsa87>(&public_key.raw, message, ctx, &signature.raw)
        }
        SigAlgorithm::SlhDsaShake128s => {
            slhdsa_verify::<Shake128s>(&public_key.raw, message, ctx, &signature.raw)
        }
    };
    if ok {
        Ok(())
    } else {
        Err(Error::InvalidSignature)
    }
}

fn mldsa_verify<P: MlDsaParams>(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    let Ok(enc) = EncodedVerifyingKey::<P>::try_from(pk) else {
        return false;
    };
    let vk = ml_dsa::VerifyingKey::<P>::decode(&enc);
    let Ok(sig) = ml_dsa::Signature::<P>::try_from(sig) else {
        return false;
    };
    vk.verify_with_context(msg, ctx, &sig)
}

fn slhdsa_verify<P: slh_dsa::ParameterSet>(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    let Ok(vk) = slh_dsa::VerifyingKey::<P>::try_from(pk) else {
        return false;
    };
    let Ok(sig) = slh_dsa::Signature::<P>::try_from(sig) else {
        return false;
    };
    vk.try_verify_with_context(msg, ctx, &sig).is_ok()
}

// ---------------------------------------------------------------------------
// Keypair
// ---------------------------------------------------------------------------

enum Secret {
    MlDsa65(Box<ml_dsa::SigningKey<MlDsa65>>),
    MlDsa87(Box<ml_dsa::SigningKey<MlDsa87>>),
    SlhDsaShake128s(Box<slh_dsa::SigningKey<Shake128s>>),
}

/// A signing keypair. Secret material is zeroized on drop.
///
/// Keypairs are created from a 32-byte seed, normally obtained from
/// [`crate::SecretRoot::keypair`]. Not `Clone`, on purpose.
pub struct Keypair {
    secret: Secret,
    public: PublicKey,
}

impl Keypair {
    /// Deterministically create a keypair from a 32-byte seed.
    ///
    /// * ML-DSA: the seed is ξ of `ML-DSA.KeyGen_internal` (FIPS 204, Alg. 6),
    ///   so this function matches the NIST keyGen vectors.
    /// * SLH-DSA: the seed is expanded with SHAKE256 into `SK.seed ‖ SK.prf ‖ PK.seed`.
    ///
    /// The same seed must never be used with two algorithms; [`crate::SecretRoot`]
    /// takes care of that by mixing the algorithm id into every seed.
    pub fn from_seed(algorithm: SigAlgorithm, seed: &[u8; 32]) -> Self {
        match algorithm {
            SigAlgorithm::MlDsa65 => {
                let sk = Box::new(ml_dsa::SigningKey::<MlDsa65>::from_seed(&(*seed).into()));
                let public = mldsa_public(algorithm, &sk);
                Self {
                    secret: Secret::MlDsa65(sk),
                    public,
                }
            }
            SigAlgorithm::MlDsa87 => {
                let sk = Box::new(ml_dsa::SigningKey::<MlDsa87>::from_seed(&(*seed).into()));
                let public = mldsa_public(algorithm, &sk);
                Self {
                    secret: Secret::MlDsa87(sk),
                    public,
                }
            }
            SigAlgorithm::SlhDsaShake128s => {
                let mut seeds = zeroize::Zeroizing::new([0u8; 48]);
                kdf_into(
                    labels::SLH_DSA_SEEDS,
                    &[&[algorithm.id()], seed],
                    seeds.as_mut(),
                );
                Self::slh_dsa_shake128s_from_fips_seeds(&seeds[..16], &seeds[16..32], &seeds[32..])
            }
        }
    }

    /// SLH-DSA-SHAKE-128s keypair from the three FIPS 205 seeds (16 bytes each),
    /// `slh_keygen_internal`. Exposed for the NIST vector tests.
    #[doc(hidden)]
    pub fn slh_dsa_shake128s_from_fips_seeds(
        sk_seed: &[u8],
        sk_prf: &[u8],
        pk_seed: &[u8],
    ) -> Self {
        let sk = Box::new(slh_dsa::SigningKey::<Shake128s>::slh_keygen_internal(
            sk_seed, sk_prf, pk_seed,
        ));
        let vk: &slh_dsa::VerifyingKey<Shake128s> = (*sk).as_ref();
        let public = PublicKey {
            algorithm: SigAlgorithm::SlhDsaShake128s,
            raw: vk.to_bytes().to_vec(),
        };
        Self {
            secret: Secret::SlhDsaShake128s(sk),
            public,
        }
    }

    /// The algorithm of this keypair.
    pub fn algorithm(&self) -> SigAlgorithm {
        self.public.algorithm
    }

    /// The public key.
    pub fn public(&self) -> &PublicKey {
        &self.public
    }

    /// Sign with the deterministic variant (FIPS 204 Alg. 2 with `rnd = 0`,
    /// FIPS 205 Alg. 22 with `opt_rand = PK.seed`).
    ///
    /// Deterministic signing is reproducible and needs no RNG. On hardware
    /// exposed to fault or side-channel attacks (validator HSMs, wallets) prefer
    /// [`Keypair::sign_hedged`].
    pub fn sign(&self, message: &[u8], ctx: &[u8]) -> Result<Signature, Error> {
        self.sign_inner(message, ctx, None)
    }

    /// Sign with the hedged variant, mixing 32 bytes of fresh randomness into
    /// the signature. For SLH-DSA-SHAKE-128s the first 16 bytes are used as `opt_rand`.
    pub fn sign_hedged(
        &self,
        message: &[u8],
        ctx: &[u8],
        rnd: &[u8; 32],
    ) -> Result<Signature, Error> {
        self.sign_inner(message, ctx, Some(rnd))
    }

    fn sign_inner(
        &self,
        msg: &[u8],
        ctx: &[u8],
        rnd: Option<&[u8; 32]>,
    ) -> Result<Signature, Error> {
        if ctx.len() > MAX_CONTEXT_LEN {
            return Err(Error::ContextTooLong);
        }
        let raw = match &self.secret {
            Secret::MlDsa65(sk) => mldsa_sign(sk.expanded_key(), msg, ctx, rnd)?,
            Secret::MlDsa87(sk) => mldsa_sign(sk.expanded_key(), msg, ctx, rnd)?,
            Secret::SlhDsaShake128s(sk) => sk
                .try_sign_with_context(msg, ctx, rnd.map(|r| &r[..16]))
                .map_err(|_| Error::SigningFailed)?
                .to_vec(),
        };
        Ok(Signature {
            algorithm: self.algorithm(),
            raw,
        })
    }
}

impl fmt::Debug for Keypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Keypair")
            .field("public", &self.public)
            .field("secret", &"<redacted>")
            .finish()
    }
}

fn mldsa_public<P: MlDsaParams>(algorithm: SigAlgorithm, sk: &ml_dsa::SigningKey<P>) -> PublicKey {
    PublicKey {
        algorithm,
        raw: sk.verifying_key().encode().to_vec(),
    }
}

/// ML-DSA signing over an expanded key: deterministic (`rnd = None`) or hedged.
/// Exposed (hidden) so the NIST sigGen vectors, which only ship expanded keys,
/// can exercise exactly the code path used by [`Keypair`].
#[doc(hidden)]
pub fn mldsa_sign<P: MlDsaParams>(
    sk: &ml_dsa::ExpandedSigningKey<P>,
    msg: &[u8],
    ctx: &[u8],
    rnd: Option<&[u8; 32]>,
) -> Result<Vec<u8>, Error> {
    let sig = match rnd {
        None => sk
            .sign_deterministic(msg, ctx)
            .map_err(|_| Error::SigningFailed)?,
        Some(rnd) => {
            // FIPS 204 Alg. 2: M' = 0x00 ‖ len(ctx) ‖ ctx ‖ M, then Sign_internal(sk, M', rnd).
            let ctx_len = [u8::try_from(ctx.len()).map_err(|_| Error::ContextTooLong)?];
            sk.sign_internal(&[&[0u8], &ctx_len, ctx, msg], &(*rnd).into())
        }
    };
    Ok(sig.encode().to_vec())
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn check_len(expected: usize, found: usize) -> Result<(), Error> {
    if expected == found {
        Ok(())
    } else {
        Err(Error::InvalidLength { expected, found })
    }
}

fn write_hex_prefix(f: &mut fmt::Formatter<'_>, bytes: &[u8]) -> fmt::Result {
    for b in bytes.iter().take(8) {
        write!(f, "{b:02x}")?;
    }
    if bytes.len() > 8 {
        f.write_str("…")?;
    }
    Ok(())
}
