pub const PSKLEN: usize = 32;
pub const CIPHERKEYLEN: usize = 32;
pub const TAGLEN: usize = 16;

pub const MAXHASHLEN: usize = 64;
pub const MAXBLOCKLEN: usize = 128;
pub const MAXDHLEN: usize = 56;
pub const MAXMSGLEN: usize = 65535;

#[cfg(feature = "hfs")]
// QUANTUM VAULT PATCH: composite ML-KEM-768 + HQC-3 public key is 5698 bytes.
pub const MAXKEMPUBLEN: usize = 8192;
#[cfg(feature = "hfs")]
// QUANTUM VAULT PATCH: composite ML-KEM-768 + HQC-3 ciphertext is 10066 bytes.
pub const MAXKEMCTLEN: usize = 12288;
#[cfg(feature = "hfs")]
pub const MAXKEMSSLEN: usize = 32;
