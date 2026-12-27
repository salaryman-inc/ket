//! Standards-compliant RFC 8554 / NIST SP 800-208 / RFC 9858 LMS and multi-level HSS
//! stateful hash-based release signing and offline verification.

use crate::persistence::{self, WorkspaceLock};
use crate::schema;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::Shake256;
use std::fmt;
use std::path::Path;

/// RFC 8554 Section 4.3 domain separator for LM-OTS public key aggregation.
pub const D_PBLC: [u8; 2] = [0x80, 0x80];
/// RFC 8554 Section 4.5 domain separator for LM-OTS message hashing.
pub const D_MESG: [u8; 2] = [0x81, 0x81];
/// RFC 8554 Section 5.3 domain separator for LMS Merkle tree leaf nodes.
pub const D_LEAF: [u8; 2] = [0x82, 0x82];
/// RFC 8554 Section 5.3 domain separator for LMS Merkle tree internal nodes.
pub const D_INTR: [u8; 2] = [0x83, 0x83];

const MAX_HSS_VERIFY_LEVELS: usize = 8;
const MAX_HSS_KEYGEN_LEVELS: usize = 3;
const MAX_CACHED_TREE_HEIGHT: u8 = 10;
const TREE_ID_LEN: usize = 16;

/// Default remaining-leaf count threshold that triggers a low-capacity warning.
pub const DEFAULT_LOW_LEAF_THRESHOLD: u64 = 16;
/// Default remaining-leaf percentage threshold (0..=100) that triggers a low-capacity warning.
pub const DEFAULT_LOW_LEAF_PERCENT: u8 = 10;

/// Underlying hash function and digest length specified by RFC 8554 and NIST SP 800-208 / RFC 9858.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LmsHashAlgorithm {
    Sha256M32,
    Sha256M24,
    Shake256M32,
    Shake256M24,
}

impl LmsHashAlgorithm {
    /// Output digest length in bytes (`32` for 256-bit sets, `24` for 192-bit sets).
    pub const fn output_len(self) -> usize {
        match self {
            Self::Sha256M32 | Self::Shake256M32 => 32,
            Self::Sha256M24 | Self::Shake256M24 => 24,
        }
    }

    /// Canonical CLI/display identifier for this hash function.
    pub const fn cli_name(self) -> &'static str {
        match self {
            Self::Sha256M32 => "sha256",
            Self::Sha256M24 => "sha256-192",
            Self::Shake256M32 => "shake256",
            Self::Shake256M24 => "shake256-192",
        }
    }

    /// Parse a CLI hash selector (`sha256`, `sha256-192`, `shake256`, `shake256-192`).
    pub fn parse_cli(value: &str) -> Result<Self, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "sha256" | "sha-256" | "sha256-256" | "sha256/256" => Ok(Self::Sha256M32),
            "sha256-192" | "sha-256-192" | "sha256/192" | "sha-256/192" => Ok(Self::Sha256M24),
            "shake256" | "shake" | "shake256-256" | "shake256/256" => Ok(Self::Shake256M32),
            "shake256-192" | "shake-192" | "shake256/192" => Ok(Self::Shake256M24),
            other => Err(format!(
                "Unsupported hash algorithm '{other}'. Expected one of: sha256, sha256-192, shake256, shake256-192"
            )),
        }
    }
}

#[derive(Clone, Copy)]
struct DigestBuf {
    len: usize,
    bytes: [u8; 32],
}

impl DigestBuf {
    const fn zero(len: usize) -> Self {
        Self {
            len,
            bytes: [0u8; 32],
        }
    }

    fn from_slice(slice: &[u8]) -> Result<Self, String> {
        if slice.len() != 24 && slice.len() != 32 {
            return Err(format!("Unsupported digest length {}", slice.len()));
        }
        let mut bytes = [0u8; 32];
        bytes[..slice.len()].copy_from_slice(slice);
        Ok(Self {
            len: slice.len(),
            bytes,
        })
    }

    fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

enum HashState {
    Sha256 { hasher: Sha256, out_len: usize },
    Shake256 { hasher: Box<Shake256>, out_len: usize },
}

impl HashState {
    fn new(alg: LmsHashAlgorithm) -> Self {
        match alg {
            LmsHashAlgorithm::Sha256M32 => Self::Sha256 {
                hasher: Sha256::new(),
                out_len: 32,
            },
            LmsHashAlgorithm::Sha256M24 => Self::Sha256 {
                hasher: Sha256::new(),
                out_len: 24,
            },
            LmsHashAlgorithm::Shake256M32 => Self::Shake256 {
                hasher: Box::default(),
                out_len: 32,
            },
            LmsHashAlgorithm::Shake256M24 => Self::Shake256 {
                hasher: Box::default(),
                out_len: 24,
            },
        }
    }

    fn update(&mut self, data: &[u8]) {
        match self {
            Self::Sha256 { hasher, .. } => Digest::update(hasher, data),
            Self::Shake256 { hasher, .. } => Update::update(hasher.as_mut(), data),
        }
    }

    fn finalize(self) -> DigestBuf {
        match self {
            Self::Sha256 { hasher, out_len } => {
                let full: [u8; 32] = hasher.finalize().into();
                let mut bytes = [0u8; 32];
                bytes[..out_len].copy_from_slice(&full[..out_len]);
                DigestBuf {
                    len: out_len,
                    bytes,
                }
            }
            Self::Shake256 { hasher, out_len } => {
                let mut reader = hasher.finalize_xof();
                let mut bytes = [0u8; 32];
                reader.read(&mut bytes[..out_len]);
                DigestBuf {
                    len: out_len,
                    bytes,
                }
            }
        }
    }
}

fn hash_single(alg: LmsHashAlgorithm, data: &[u8]) -> DigestBuf {
    let mut state = HashState::new(alg);
    state.update(data);
    state.finalize()
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Standard RFC 8554 and NIST SP 800-208 / RFC 9858 LM-OTS parameter sets and 4-byte IANA typecodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u32)]
pub enum LmotsAlgorithm {
    LmotsSha256N32W1 = 0x0000_0001,
    LmotsSha256N32W2 = 0x0000_0002,
    LmotsSha256N32W4 = 0x0000_0003,
    LmotsSha256N32W8 = 0x0000_0004,
    LmotsSha256N24W1 = 0x0000_0005,
    LmotsSha256N24W2 = 0x0000_0006,
    LmotsSha256N24W4 = 0x0000_0007,
    LmotsSha256N24W8 = 0x0000_0008,
    LmotsShakeN32W1 = 0x0000_0009,
    LmotsShakeN32W2 = 0x0000_000A,
    LmotsShakeN32W4 = 0x0000_000B,
    LmotsShakeN32W8 = 0x0000_000C,
    LmotsShakeN24W1 = 0x0000_000D,
    LmotsShakeN24W2 = 0x0000_000E,
    LmotsShakeN24W4 = 0x0000_000F,
    LmotsShakeN24W8 = 0x0000_0010,
}

impl LmotsAlgorithm {
    /// Decode a 4-byte RFC 8554 / IANA LM-OTS typecode.
    pub const fn from_typecode(code: u32) -> Option<Self> {
        match code {
            0x0000_0001 => Some(Self::LmotsSha256N32W1),
            0x0000_0002 => Some(Self::LmotsSha256N32W2),
            0x0000_0003 => Some(Self::LmotsSha256N32W4),
            0x0000_0004 => Some(Self::LmotsSha256N32W8),
            0x0000_0005 => Some(Self::LmotsSha256N24W1),
            0x0000_0006 => Some(Self::LmotsSha256N24W2),
            0x0000_0007 => Some(Self::LmotsSha256N24W4),
            0x0000_0008 => Some(Self::LmotsSha256N24W8),
            0x0000_0009 => Some(Self::LmotsShakeN32W1),
            0x0000_000A => Some(Self::LmotsShakeN32W2),
            0x0000_000B => Some(Self::LmotsShakeN32W4),
            0x0000_000C => Some(Self::LmotsShakeN32W8),
            0x0000_000D => Some(Self::LmotsShakeN24W1),
            0x0000_000E => Some(Self::LmotsShakeN24W2),
            0x0000_000F => Some(Self::LmotsShakeN24W4),
            0x0000_0010 => Some(Self::LmotsShakeN24W8),
            _ => None,
        }
    }

    /// Construct an LM-OTS parameter set from hash algorithm and Winternitz width (`1`, `2`, `4`, or `8`).
    pub fn from_hash_and_w(hash: LmsHashAlgorithm, w: u8) -> Result<Self, String> {
        match (hash, w) {
            (LmsHashAlgorithm::Sha256M32, 1) => Ok(Self::LmotsSha256N32W1),
            (LmsHashAlgorithm::Sha256M32, 2) => Ok(Self::LmotsSha256N32W2),
            (LmsHashAlgorithm::Sha256M32, 4) => Ok(Self::LmotsSha256N32W4),
            (LmsHashAlgorithm::Sha256M32, 8) => Ok(Self::LmotsSha256N32W8),
            (LmsHashAlgorithm::Sha256M24, 1) => Ok(Self::LmotsSha256N24W1),
            (LmsHashAlgorithm::Sha256M24, 2) => Ok(Self::LmotsSha256N24W2),
            (LmsHashAlgorithm::Sha256M24, 4) => Ok(Self::LmotsSha256N24W4),
            (LmsHashAlgorithm::Sha256M24, 8) => Ok(Self::LmotsSha256N24W8),
            (LmsHashAlgorithm::Shake256M32, 1) => Ok(Self::LmotsShakeN32W1),
            (LmsHashAlgorithm::Shake256M32, 2) => Ok(Self::LmotsShakeN32W2),
            (LmsHashAlgorithm::Shake256M32, 4) => Ok(Self::LmotsShakeN32W4),
            (LmsHashAlgorithm::Shake256M32, 8) => Ok(Self::LmotsShakeN32W8),
            (LmsHashAlgorithm::Shake256M24, 1) => Ok(Self::LmotsShakeN24W1),
            (LmsHashAlgorithm::Shake256M24, 2) => Ok(Self::LmotsShakeN24W2),
            (LmsHashAlgorithm::Shake256M24, 4) => Ok(Self::LmotsShakeN24W4),
            (LmsHashAlgorithm::Shake256M24, 8) => Ok(Self::LmotsShakeN24W8),
            _ => Err(format!(
                "Unsupported Winternitz parameter w={w}. Expected one of: 1, 2, 4, 8"
            )),
        }
    }

    /// Parse a standard RFC 8554 / SP 800-208 parameter set name.
    pub fn parse_name(name: &str) -> Option<Self> {
        match name.trim() {
            "LMOTS_SHA256_N32_W1" => Some(Self::LmotsSha256N32W1),
            "LMOTS_SHA256_N32_W2" => Some(Self::LmotsSha256N32W2),
            "LMOTS_SHA256_N32_W4" => Some(Self::LmotsSha256N32W4),
            "LMOTS_SHA256_N32_W8" => Some(Self::LmotsSha256N32W8),
            "LMOTS_SHA256_N24_W1" => Some(Self::LmotsSha256N24W1),
            "LMOTS_SHA256_N24_W2" => Some(Self::LmotsSha256N24W2),
            "LMOTS_SHA256_N24_W4" => Some(Self::LmotsSha256N24W4),
            "LMOTS_SHA256_N24_W8" => Some(Self::LmotsSha256N24W8),
            "LMOTS_SHAKE_N32_W1" => Some(Self::LmotsShakeN32W1),
            "LMOTS_SHAKE_N32_W2" => Some(Self::LmotsShakeN32W2),
            "LMOTS_SHAKE_N32_W4" => Some(Self::LmotsShakeN32W4),
            "LMOTS_SHAKE_N32_W8" => Some(Self::LmotsShakeN32W8),
            "LMOTS_SHAKE_N24_W1" => Some(Self::LmotsShakeN24W1),
            "LMOTS_SHAKE_N24_W2" => Some(Self::LmotsShakeN24W2),
            "LMOTS_SHAKE_N24_W4" => Some(Self::LmotsShakeN24W4),
            "LMOTS_SHAKE_N24_W8" => Some(Self::LmotsShakeN24W8),
            _ => None,
        }
    }

    /// Official RFC 8554 / IANA parameter set name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::LmotsSha256N32W1 => "LMOTS_SHA256_N32_W1",
            Self::LmotsSha256N32W2 => "LMOTS_SHA256_N32_W2",
            Self::LmotsSha256N32W4 => "LMOTS_SHA256_N32_W4",
            Self::LmotsSha256N32W8 => "LMOTS_SHA256_N32_W8",
            Self::LmotsSha256N24W1 => "LMOTS_SHA256_N24_W1",
            Self::LmotsSha256N24W2 => "LMOTS_SHA256_N24_W2",
            Self::LmotsSha256N24W4 => "LMOTS_SHA256_N24_W4",
            Self::LmotsSha256N24W8 => "LMOTS_SHA256_N24_W8",
            Self::LmotsShakeN32W1 => "LMOTS_SHAKE_N32_W1",
            Self::LmotsShakeN32W2 => "LMOTS_SHAKE_N32_W2",
            Self::LmotsShakeN32W4 => "LMOTS_SHAKE_N32_W4",
            Self::LmotsShakeN32W8 => "LMOTS_SHAKE_N32_W8",
            Self::LmotsShakeN24W1 => "LMOTS_SHAKE_N24_W1",
            Self::LmotsShakeN24W2 => "LMOTS_SHAKE_N24_W2",
            Self::LmotsShakeN24W4 => "LMOTS_SHAKE_N24_W4",
            Self::LmotsShakeN24W8 => "LMOTS_SHAKE_N24_W8",
        }
    }

    /// 4-byte IANA numeric typecode.
    pub const fn typecode(self) -> u32 {
        self as u32
    }

    /// Hash algorithm used by this LM-OTS parameter set.
    pub const fn hash(self) -> LmsHashAlgorithm {
        match self {
            Self::LmotsSha256N32W1
            | Self::LmotsSha256N32W2
            | Self::LmotsSha256N32W4
            | Self::LmotsSha256N32W8 => LmsHashAlgorithm::Sha256M32,
            Self::LmotsSha256N24W1
            | Self::LmotsSha256N24W2
            | Self::LmotsSha256N24W4
            | Self::LmotsSha256N24W8 => LmsHashAlgorithm::Sha256M24,
            Self::LmotsShakeN32W1
            | Self::LmotsShakeN32W2
            | Self::LmotsShakeN32W4
            | Self::LmotsShakeN32W8 => LmsHashAlgorithm::Shake256M32,
            Self::LmotsShakeN24W1
            | Self::LmotsShakeN24W2
            | Self::LmotsShakeN24W4
            | Self::LmotsShakeN24W8 => LmsHashAlgorithm::Shake256M24,
        }
    }

    /// Hash output length `n` in bytes.
    pub const fn n(self) -> usize {
        self.hash().output_len()
    }

    /// Winternitz bit-width `w`.
    pub const fn w(self) -> u8 {
        match self {
            Self::LmotsSha256N32W1
            | Self::LmotsSha256N24W1
            | Self::LmotsShakeN32W1
            | Self::LmotsShakeN24W1 => 1,
            Self::LmotsSha256N32W2
            | Self::LmotsSha256N24W2
            | Self::LmotsShakeN32W2
            | Self::LmotsShakeN24W2 => 2,
            Self::LmotsSha256N32W4
            | Self::LmotsSha256N24W4
            | Self::LmotsShakeN32W4
            | Self::LmotsShakeN24W4 => 4,
            Self::LmotsSha256N32W8
            | Self::LmotsSha256N24W8
            | Self::LmotsShakeN32W8
            | Self::LmotsShakeN24W8 => 8,
        }
    }

    /// Number of Winternitz chains `p` per LM-OTS key/signature.
    pub const fn p(self) -> usize {
        match (self.n(), self.w()) {
            (32, 1) => 265,
            (32, 2) => 133,
            (32, 4) => 67,
            (32, 8) => 34,
            (24, 1) => 200,
            (24, 2) => 101,
            (24, 4) => 51,
            (24, 8) => 26,
            _ => unreachable!(),
        }
    }

    /// Left-shift bit count `ls` used in `Cksm`.
    pub const fn ls(self) -> u8 {
        match (self.n(), self.w()) {
            (32, 1) => 7,
            (24, 1) => 8,
            (_, 2) => 6,
            (_, 4) => 4,
            (_, 8) => 0,
            _ => unreachable!(),
        }
    }

    /// Serialized LM-OTS signature length in bytes (`4 + n + p * n`).
    pub const fn sig_len(self) -> usize {
        4 + self.n() + self.p() * self.n()
    }
}

/// Standard RFC 8554 and NIST SP 800-208 / RFC 9858 LMS Merkle tree parameter sets and 4-byte IANA typecodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u32)]
pub enum LmsAlgorithm {
    LmsSha256M32H5 = 0x0000_0005,
    LmsSha256M32H10 = 0x0000_0006,
    LmsSha256M32H15 = 0x0000_0007,
    LmsSha256M32H20 = 0x0000_0008,
    LmsSha256M32H25 = 0x0000_0009,
    LmsSha256M24H5 = 0x0000_000A,
    LmsSha256M24H10 = 0x0000_000B,
    LmsSha256M24H15 = 0x0000_000C,
    LmsSha256M24H20 = 0x0000_000D,
    LmsSha256M24H25 = 0x0000_000E,
    LmsShakeM32H5 = 0x0000_000F,
    LmsShakeM32H10 = 0x0000_0010,
    LmsShakeM32H15 = 0x0000_0011,
    LmsShakeM32H20 = 0x0000_0012,
    LmsShakeM32H25 = 0x0000_0013,
    LmsShakeM24H5 = 0x0000_0014,
    LmsShakeM24H10 = 0x0000_0015,
    LmsShakeM24H15 = 0x0000_0016,
    LmsShakeM24H20 = 0x0000_0017,
    LmsShakeM24H25 = 0x0000_0018,
}

impl LmsAlgorithm {
    /// Decode a 4-byte RFC 8554 / IANA LMS typecode.
    pub const fn from_typecode(code: u32) -> Option<Self> {
        match code {
            0x0000_0005 => Some(Self::LmsSha256M32H5),
            0x0000_0006 => Some(Self::LmsSha256M32H10),
            0x0000_0007 => Some(Self::LmsSha256M32H15),
            0x0000_0008 => Some(Self::LmsSha256M32H20),
            0x0000_0009 => Some(Self::LmsSha256M32H25),
            0x0000_000A => Some(Self::LmsSha256M24H5),
            0x0000_000B => Some(Self::LmsSha256M24H10),
            0x0000_000C => Some(Self::LmsSha256M24H15),
            0x0000_000D => Some(Self::LmsSha256M24H20),
            0x0000_000E => Some(Self::LmsSha256M24H25),
            0x0000_000F => Some(Self::LmsShakeM32H5),
            0x0000_0010 => Some(Self::LmsShakeM32H10),
            0x0000_0011 => Some(Self::LmsShakeM32H15),
            0x0000_0012 => Some(Self::LmsShakeM32H20),
            0x0000_0013 => Some(Self::LmsShakeM32H25),
            0x0000_0014 => Some(Self::LmsShakeM24H5),
            0x0000_0015 => Some(Self::LmsShakeM24H10),
            0x0000_0016 => Some(Self::LmsShakeM24H15),
            0x0000_0017 => Some(Self::LmsShakeM24H20),
            0x0000_0018 => Some(Self::LmsShakeM24H25),
            _ => None,
        }
    }

    /// Construct an LMS parameter set from hash algorithm and Merkle tree height (`5`, `10`, `15`, `20`, or `25`).
    pub fn from_hash_and_height(hash: LmsHashAlgorithm, height: u8) -> Result<Self, String> {
        match (hash, height) {
            (LmsHashAlgorithm::Sha256M32, 5) => Ok(Self::LmsSha256M32H5),
            (LmsHashAlgorithm::Sha256M32, 10) => Ok(Self::LmsSha256M32H10),
            (LmsHashAlgorithm::Sha256M32, 15) => Ok(Self::LmsSha256M32H15),
            (LmsHashAlgorithm::Sha256M32, 20) => Ok(Self::LmsSha256M32H20),
            (LmsHashAlgorithm::Sha256M32, 25) => Ok(Self::LmsSha256M32H25),
            (LmsHashAlgorithm::Sha256M24, 5) => Ok(Self::LmsSha256M24H5),
            (LmsHashAlgorithm::Sha256M24, 10) => Ok(Self::LmsSha256M24H10),
            (LmsHashAlgorithm::Sha256M24, 15) => Ok(Self::LmsSha256M24H15),
            (LmsHashAlgorithm::Sha256M24, 20) => Ok(Self::LmsSha256M24H20),
            (LmsHashAlgorithm::Sha256M24, 25) => Ok(Self::LmsSha256M24H25),
            (LmsHashAlgorithm::Shake256M32, 5) => Ok(Self::LmsShakeM32H5),
            (LmsHashAlgorithm::Shake256M32, 10) => Ok(Self::LmsShakeM32H10),
            (LmsHashAlgorithm::Shake256M32, 15) => Ok(Self::LmsShakeM32H15),
            (LmsHashAlgorithm::Shake256M32, 20) => Ok(Self::LmsShakeM32H20),
            (LmsHashAlgorithm::Shake256M32, 25) => Ok(Self::LmsShakeM32H25),
            (LmsHashAlgorithm::Shake256M24, 5) => Ok(Self::LmsShakeM24H5),
            (LmsHashAlgorithm::Shake256M24, 10) => Ok(Self::LmsShakeM24H10),
            (LmsHashAlgorithm::Shake256M24, 15) => Ok(Self::LmsShakeM24H15),
            (LmsHashAlgorithm::Shake256M24, 20) => Ok(Self::LmsShakeM24H20),
            (LmsHashAlgorithm::Shake256M24, 25) => Ok(Self::LmsShakeM24H25),
            _ => Err(format!(
                "Unsupported LMS tree height {height}. Expected one of: 5, 10, 15, 20, 25"
            )),
        }
    }

    /// Parse a standard RFC 8554 / SP 800-208 parameter set name.
    pub fn parse_name(name: &str) -> Option<Self> {
        match name.trim() {
            "LMS_SHA256_M32_H5" => Some(Self::LmsSha256M32H5),
            "LMS_SHA256_M32_H10" => Some(Self::LmsSha256M32H10),
            "LMS_SHA256_M32_H15" => Some(Self::LmsSha256M32H15),
            "LMS_SHA256_M32_H20" => Some(Self::LmsSha256M32H20),
            "LMS_SHA256_M32_H25" => Some(Self::LmsSha256M32H25),
            "LMS_SHA256_M24_H5" => Some(Self::LmsSha256M24H5),
            "LMS_SHA256_M24_H10" => Some(Self::LmsSha256M24H10),
            "LMS_SHA256_M24_H15" => Some(Self::LmsSha256M24H15),
            "LMS_SHA256_M24_H20" => Some(Self::LmsSha256M24H20),
            "LMS_SHA256_M24_H25" => Some(Self::LmsSha256M24H25),
            "LMS_SHAKE_M32_H5" => Some(Self::LmsShakeM32H5),
            "LMS_SHAKE_M32_H10" => Some(Self::LmsShakeM32H10),
            "LMS_SHAKE_M32_H15" => Some(Self::LmsShakeM32H15),
            "LMS_SHAKE_M32_H20" => Some(Self::LmsShakeM32H20),
            "LMS_SHAKE_M32_H25" => Some(Self::LmsShakeM32H25),
            "LMS_SHAKE_M24_H5" => Some(Self::LmsShakeM24H5),
            "LMS_SHAKE_M24_H10" => Some(Self::LmsShakeM24H10),
            "LMS_SHAKE_M24_H15" => Some(Self::LmsShakeM24H15),
            "LMS_SHAKE_M24_H20" => Some(Self::LmsShakeM24H20),
            "LMS_SHAKE_M24_H25" => Some(Self::LmsShakeM24H25),
            _ => None,
        }
    }

    /// Official RFC 8554 / IANA parameter set name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::LmsSha256M32H5 => "LMS_SHA256_M32_H5",
            Self::LmsSha256M32H10 => "LMS_SHA256_M32_H10",
            Self::LmsSha256M32H15 => "LMS_SHA256_M32_H15",
            Self::LmsSha256M32H20 => "LMS_SHA256_M32_H20",
            Self::LmsSha256M32H25 => "LMS_SHA256_M32_H25",
            Self::LmsSha256M24H5 => "LMS_SHA256_M24_H5",
            Self::LmsSha256M24H10 => "LMS_SHA256_M24_H10",
            Self::LmsSha256M24H15 => "LMS_SHA256_M24_H15",
            Self::LmsSha256M24H20 => "LMS_SHA256_M24_H20",
            Self::LmsSha256M24H25 => "LMS_SHA256_M24_H25",
            Self::LmsShakeM32H5 => "LMS_SHAKE_M32_H5",
            Self::LmsShakeM32H10 => "LMS_SHAKE_M32_H10",
            Self::LmsShakeM32H15 => "LMS_SHAKE_M32_H15",
            Self::LmsShakeM32H20 => "LMS_SHAKE_M32_H20",
            Self::LmsShakeM32H25 => "LMS_SHAKE_M32_H25",
            Self::LmsShakeM24H5 => "LMS_SHAKE_M24_H5",
            Self::LmsShakeM24H10 => "LMS_SHAKE_M24_H10",
            Self::LmsShakeM24H15 => "LMS_SHAKE_M24_H15",
            Self::LmsShakeM24H20 => "LMS_SHAKE_M24_H20",
            Self::LmsShakeM24H25 => "LMS_SHAKE_M24_H25",
        }
    }

    /// 4-byte IANA numeric typecode.
    pub const fn typecode(self) -> u32 {
        self as u32
    }

    /// Hash algorithm used by this LMS parameter set.
    pub const fn hash(self) -> LmsHashAlgorithm {
        match self {
            Self::LmsSha256M32H5
            | Self::LmsSha256M32H10
            | Self::LmsSha256M32H15
            | Self::LmsSha256M32H20
            | Self::LmsSha256M32H25 => LmsHashAlgorithm::Sha256M32,
            Self::LmsSha256M24H5
            | Self::LmsSha256M24H10
            | Self::LmsSha256M24H15
            | Self::LmsSha256M24H20
            | Self::LmsSha256M24H25 => LmsHashAlgorithm::Sha256M24,
            Self::LmsShakeM32H5
            | Self::LmsShakeM32H10
            | Self::LmsShakeM32H15
            | Self::LmsShakeM32H20
            | Self::LmsShakeM32H25 => LmsHashAlgorithm::Shake256M32,
            Self::LmsShakeM24H5
            | Self::LmsShakeM24H10
            | Self::LmsShakeM24H15
            | Self::LmsShakeM24H20
            | Self::LmsShakeM24H25 => LmsHashAlgorithm::Shake256M24,
        }
    }

    /// Node digest length `m` in bytes.
    pub const fn m(self) -> usize {
        self.hash().output_len()
    }

    /// Merkle tree height `h`.
    pub const fn height(self) -> u8 {
        match self {
            Self::LmsSha256M32H5
            | Self::LmsSha256M24H5
            | Self::LmsShakeM32H5
            | Self::LmsShakeM24H5 => 5,
            Self::LmsSha256M32H10
            | Self::LmsSha256M24H10
            | Self::LmsShakeM32H10
            | Self::LmsShakeM24H10 => 10,
            Self::LmsSha256M32H15
            | Self::LmsSha256M24H15
            | Self::LmsShakeM32H15
            | Self::LmsShakeM24H15 => 15,
            Self::LmsSha256M32H20
            | Self::LmsSha256M24H20
            | Self::LmsShakeM32H20
            | Self::LmsShakeM24H20 => 20,
            Self::LmsSha256M32H25
            | Self::LmsSha256M24H25
            | Self::LmsShakeM32H25
            | Self::LmsShakeM24H25 => 25,
        }
    }

    /// Number of one-time leaves (`2^h`) in a single LMS tree.
    pub const fn leaf_count(self) -> u32 {
        1u32 << self.height()
    }

    /// Serialized LMS public key length in bytes (`4 + 4 + 16 + m`).
    pub const fn pub_len(self) -> usize {
        24 + self.m()
    }
}

/// Pair of matching LMS and LM-OTS parameter sets for a single HSS level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HssLevelParam {
    pub lms: LmsAlgorithm,
    pub lmots: LmotsAlgorithm,
}

impl HssLevelParam {
    /// Construct and validate a level parameter pair (requiring identical hash function and output size).
    pub fn new(lms: LmsAlgorithm, lmots: LmotsAlgorithm) -> Result<Self, String> {
        if lms.hash() != lmots.hash() {
            return Err(format!(
                "Mismatched LMS/LM-OTS hash families: {} vs {}",
                lms.name(),
                lmots.name()
            ));
        }
        Ok(Self { lms, lmots })
    }
}

/// Complete multi-level HSS configuration (`L = 1, 2, 3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HssParams {
    pub levels: Vec<HssLevelParam>,
}

impl HssParams {
    /// Validate and build an HSS parameter hierarchy.
    pub fn new(levels: Vec<HssLevelParam>) -> Result<Self, String> {
        if levels.is_empty() || levels.len() > MAX_HSS_KEYGEN_LEVELS {
            return Err(format!(
                "Unsupported HSS level count {}. Expected 1..={MAX_HSS_KEYGEN_LEVELS}",
                levels.len()
            ));
        }
        let mut total_bits: u32 = 0;
        for level in &levels {
            if level.lms.hash() != level.lmots.hash() {
                return Err(format!(
                    "Mismatched LMS/LM-OTS hash families: {} vs {}",
                    level.lms.name(),
                    level.lmots.name()
                ));
            }
            total_bits = total_bits.saturating_add(u32::from(level.lms.height()));
        }
        if total_bits >= 64 {
            return Err(format!(
                "Combined HSS tree height {total_bits} exceeds 63-bit index capacity"
            ));
        }
        Ok(Self { levels })
    }

    /// Build an HSS parameter set from uniform hash family, per-level heights, and Winternitz width.
    pub fn from_spec(hash: LmsHashAlgorithm, heights: &[u8], w: u8) -> Result<Self, String> {
        let lmots = LmotsAlgorithm::from_hash_and_w(hash, w)?;
        let mut levels = Vec::with_capacity(heights.len());
        for &h in heights {
            let lms = LmsAlgorithm::from_hash_and_height(hash, h)?;
            levels.push(HssLevelParam::new(lms, lmots)?);
        }
        Self::new(levels)
    }

    /// Production default: `L=2` HSS with `LMS_SHA256_M32_H10` + `LMOTS_SHA256_N32_W4` at both levels
    /// (`2^20 = 1,048,576` signatures, fast keygen and millisecond signing).
    pub fn production_default() -> Self {
        Self {
            levels: vec![
                HssLevelParam {
                    lms: LmsAlgorithm::LmsSha256M32H10,
                    lmots: LmotsAlgorithm::LmotsSha256N32W4,
                },
                HssLevelParam {
                    lms: LmsAlgorithm::LmsSha256M32H10,
                    lmots: LmotsAlgorithm::LmotsSha256N32W4,
                },
            ],
        }
    }

    /// Compact two-level HSS (`H=5, H=5`, `W=4`, `1,024` signatures) suitable for fast tests.
    pub fn compact_l2() -> Self {
        Self {
            levels: vec![
                HssLevelParam {
                    lms: LmsAlgorithm::LmsSha256M32H5,
                    lmots: LmotsAlgorithm::LmotsSha256N32W4,
                },
                HssLevelParam {
                    lms: LmsAlgorithm::LmsSha256M32H5,
                    lmots: LmotsAlgorithm::LmotsSha256N32W4,
                },
            ],
        }
    }

    /// Total number of one-time signatures supported across the full HSS hierarchy.
    pub fn total_capacity(&self) -> u64 {
        let total_bits: u32 = self
            .levels
            .iter()
            .map(|lvl| u32::from(lvl.lms.height()))
            .sum();
        1u64 << total_bits
    }

    /// Human-readable standards description string.
    pub fn algorithm_label(&self) -> String {
        let parts: Vec<String> = self
            .levels
            .iter()
            .map(|lvl| format!("{}/{}", lvl.lms.name(), lvl.lmots.name()))
            .collect();
        format!("RFC8554-HSS-L{}({})", self.levels.len(), parts.join(" -> "))
    }

    fn decompose_index(&self, global_q: u64) -> Result<Vec<u32>, String> {
        if global_q >= self.total_capacity() {
            return Err("HSS leaf index exceeds total capacity".to_string());
        }
        let mut rem = global_q;
        let mut indices = vec![0u32; self.levels.len()];
        for (slot, lvl) in indices.iter_mut().rev().zip(self.levels.iter().rev()) {
            let h = u32::from(lvl.lms.height());
            let mask = (1u64 << h) - 1;
            *slot = (rem & mask) as u32;
            rem >>= h;
        }
        Ok(indices)
    }
}

fn coef(bytes: &[u8], i: usize, w: u8) -> u8 {
    let w_usize = usize::from(w);
    let byte_idx = (i * w_usize) / 8;
    let elems_per_byte = 8 / w_usize;
    let pos_in_byte = i % elems_per_byte;
    let shift = 8 - (w_usize * pos_in_byte + w_usize);
    let mask = ((1u16 << w) - 1) as u8;
    (bytes[byte_idx] >> shift) & mask
}

fn lmots_checksum(q_hash: &[u8], alg: LmotsAlgorithm) -> u16 {
    let w = alg.w();
    let u = (8 * alg.n()) / usize::from(w);
    let max_digit = (1u16 << w) - 1;
    let mut sum: u16 = 0;
    for i in 0..u {
        sum = sum.wrapping_add(max_digit - u16::from(coef(q_hash, i, w)));
    }
    sum << alg.ls()
}

fn lmots_chain_step_input(
    tree_id: &[u8; TREE_ID_LEN],
    q: u32,
    i: u16,
    j: u8,
    val: &[u8],
    buf: &mut [u8; 55],
) -> usize {
    let n = val.len();
    buf[0..16].copy_from_slice(tree_id);
    buf[16..20].copy_from_slice(&q.to_be_bytes());
    buf[20..22].copy_from_slice(&i.to_be_bytes());
    buf[22] = j;
    buf[23..23 + n].copy_from_slice(val);
    23 + n
}

fn lmots_derive_x_i(
    alg: LmotsAlgorithm,
    tree_id: &[u8; TREE_ID_LEN],
    q: u32,
    i: u16,
    seed: &[u8],
) -> DigestBuf {
    let mut buf = [0u8; 55];
    let len = lmots_chain_step_input(tree_id, q, i, 0xff, seed, &mut buf);
    hash_single(alg.hash(), &buf[..len])
}

fn lmots_public_key_k(
    alg: LmotsAlgorithm,
    tree_id: &[u8; TREE_ID_LEN],
    q: u32,
    seed: &[u8],
) -> DigestBuf {
    let hash = alg.hash();
    let n = alg.n();
    let p = alg.p();
    let max_step = ((1u16 << alg.w()) - 1) as u8;

    let mut agg = HashState::new(hash);
    agg.update(tree_id);
    agg.update(&q.to_be_bytes());
    agg.update(&D_PBLC);

    let mut buf = [0u8; 55];
    buf[0..16].copy_from_slice(tree_id);
    buf[16..20].copy_from_slice(&q.to_be_bytes());
    let input_len = 23 + n;

    match hash {
        LmsHashAlgorithm::Sha256M32 | LmsHashAlgorithm::Sha256M24 => {
            for i in 0..p {
                let i_u16 = i as u16;
                buf[20..22].copy_from_slice(&i_u16.to_be_bytes());
                buf[22] = 0xff;
                buf[23..input_len].copy_from_slice(seed);
                let mut tmp: [u8; 32] = Sha256::digest(&buf[..input_len]).into();

                for j in 0..max_step {
                    buf[22] = j;
                    buf[23..input_len].copy_from_slice(&tmp[..n]);
                    tmp = Sha256::digest(&buf[..input_len]).into();
                }
                agg.update(&tmp[..n]);
            }
        }
        LmsHashAlgorithm::Shake256M32 | LmsHashAlgorithm::Shake256M24 => {
            let mut tmp = [0u8; 32];
            for i in 0..p {
                let i_u16 = i as u16;
                buf[20..22].copy_from_slice(&i_u16.to_be_bytes());
                buf[22] = 0xff;
                buf[23..input_len].copy_from_slice(seed);
                let mut h = Shake256::default();
                Update::update(&mut h, &buf[..input_len]);
                h.finalize_xof().read(&mut tmp[..n]);

                for j in 0..max_step {
                    buf[22] = j;
                    buf[23..input_len].copy_from_slice(&tmp[..n]);
                    let mut h = Shake256::default();
                    Update::update(&mut h, &buf[..input_len]);
                    h.finalize_xof().read(&mut tmp[..n]);
                }
                agg.update(&tmp[..n]);
            }
        }
    }
    agg.finalize()
}

fn lmots_sign_wire(
    alg: LmotsAlgorithm,
    tree_id: &[u8; TREE_ID_LEN],
    leaf_q: u32,
    seed: &[u8],
    randomizer: &[u8],
    message: &[u8],
) -> Result<Vec<u8>, String> {
    let hash = alg.hash();
    let digest_len = alg.n();
    if seed.len() != digest_len || randomizer.len() != digest_len {
        return Err("Invalid LM-OTS seed or randomizer length".to_string());
    }

    let mut q_hasher = HashState::new(hash);
    q_hasher.update(tree_id);
    q_hasher.update(&leaf_q.to_be_bytes());
    q_hasher.update(&D_MESG);
    q_hasher.update(randomizer);
    q_hasher.update(message);
    let q_digest = q_hasher.finalize();

    let cksm = lmots_checksum(q_digest.as_slice(), alg);
    let mut digest_with_cksm = [0u8; 34];
    digest_with_cksm[..digest_len].copy_from_slice(q_digest.as_slice());
    digest_with_cksm[digest_len..digest_len + 2].copy_from_slice(&cksm.to_be_bytes());

    let mut out = Vec::with_capacity(alg.sig_len());
    out.extend_from_slice(&alg.typecode().to_be_bytes());
    out.extend_from_slice(randomizer);

    let chain_count = alg.p();
    let width = alg.w();
    let mut buf = [0u8; 55];
    buf[0..16].copy_from_slice(tree_id);
    buf[16..20].copy_from_slice(&leaf_q.to_be_bytes());
    let input_len = 23 + digest_len;

    for chain_idx in 0..chain_count {
        let chain_u16 = chain_idx as u16;
        let steps = coef(&digest_with_cksm[..digest_len + 2], chain_idx, width);
        let mut tmp = lmots_derive_x_i(alg, tree_id, leaf_q, chain_u16, seed);
        buf[20..22].copy_from_slice(&chain_u16.to_be_bytes());
        for step in 0..steps {
            buf[22] = step;
            buf[23..input_len].copy_from_slice(tmp.as_slice());
            tmp = hash_single(hash, &buf[..input_len]);
        }
        out.extend_from_slice(tmp.as_slice());
    }
    Ok(out)
}

fn lmots_recover_public_key_k(
    expected_alg: LmotsAlgorithm,
    tree_id: &[u8; TREE_ID_LEN],
    leaf_q: u32,
    message: &[u8],
    sig_bytes: &[u8],
) -> Option<DigestBuf> {
    if sig_bytes.len() != expected_alg.sig_len() {
        return None;
    }
    let sig_type = u32::from_be_bytes(sig_bytes[0..4].try_into().ok()?);
    if sig_type != expected_alg.typecode() {
        return None;
    }
    let hash = expected_alg.hash();
    let digest_len = expected_alg.n();
    let randomizer = &sig_bytes[4..4 + digest_len];

    let mut q_hasher = HashState::new(hash);
    q_hasher.update(tree_id);
    q_hasher.update(&leaf_q.to_be_bytes());
    q_hasher.update(&D_MESG);
    q_hasher.update(randomizer);
    q_hasher.update(message);
    let q_digest = q_hasher.finalize();

    let cksm = lmots_checksum(q_digest.as_slice(), expected_alg);
    let mut digest_with_cksm = [0u8; 34];
    digest_with_cksm[..digest_len].copy_from_slice(q_digest.as_slice());
    digest_with_cksm[digest_len..digest_len + 2].copy_from_slice(&cksm.to_be_bytes());

    let chain_count = expected_alg.p();
    let width = expected_alg.w();
    let max_step = ((1u16 << width) - 1) as u8;

    let mut agg = HashState::new(hash);
    agg.update(tree_id);
    agg.update(&leaf_q.to_be_bytes());
    agg.update(&D_PBLC);

    let mut buf = [0u8; 55];
    buf[0..16].copy_from_slice(tree_id);
    buf[16..20].copy_from_slice(&leaf_q.to_be_bytes());
    let input_len = 23 + digest_len;

    let mut offset = 4 + digest_len;
    for chain_idx in 0..chain_count {
        let chain_u16 = chain_idx as u16;
        let steps = coef(&digest_with_cksm[..digest_len + 2], chain_idx, width);
        let mut tmp = DigestBuf::from_slice(&sig_bytes[offset..offset + digest_len]).ok()?;
        offset += digest_len;
        buf[20..22].copy_from_slice(&chain_u16.to_be_bytes());
        for step in steps..max_step {
            buf[22] = step;
            buf[23..input_len].copy_from_slice(tmp.as_slice());
            tmp = hash_single(hash, &buf[..input_len]);
        }
        agg.update(tmp.as_slice());
    }
    Some(agg.finalize())
}

/// Parsed RFC 8554 LMS public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedLmsPublicKey {
    pub lms: LmsAlgorithm,
    pub lmots: LmotsAlgorithm,
    pub tree_id: [u8; TREE_ID_LEN],
    pub root: Vec<u8>,
}

impl ParsedLmsPublicKey {
    /// Parse an LMS public key from the front of `bytes`, returning the key and consumed byte count.
    pub fn parse_prefix(bytes: &[u8]) -> Option<(Self, usize)> {
        if bytes.len() < 24 {
            return None;
        }
        let lms_code = u32::from_be_bytes(bytes[0..4].try_into().ok()?);
        let lmots_code = u32::from_be_bytes(bytes[4..8].try_into().ok()?);
        let lms = LmsAlgorithm::from_typecode(lms_code)?;
        let lmots = LmotsAlgorithm::from_typecode(lmots_code)?;
        if lms.hash() != lmots.hash() {
            return None;
        }
        let total = lms.pub_len();
        if bytes.len() < total {
            return None;
        }
        let tree_id: [u8; TREE_ID_LEN] = bytes[8..24].try_into().ok()?;
        let root = bytes[24..total].to_vec();
        Some((
            Self {
                lms,
                lmots,
                tree_id,
                root,
            },
            total,
        ))
    }

    /// Encode this LMS public key in RFC 8554 big-endian wire format.
    pub fn to_wire(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.lms.pub_len());
        out.extend_from_slice(&self.lms.typecode().to_be_bytes());
        out.extend_from_slice(&self.lmots.typecode().to_be_bytes());
        out.extend_from_slice(&self.tree_id);
        out.extend_from_slice(&self.root);
        out
    }
}

/// Parsed RFC 8554 HSS public key (`u32(L) || LMS_PK_0`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHssPublicKey {
    pub levels: usize,
    pub top: ParsedLmsPublicKey,
}

impl ParsedHssPublicKey {
    /// Parse an exact RFC 8554 HSS public key byte buffer.
    pub fn from_wire(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 4 {
            return None;
        }
        let levels = u32::from_be_bytes(bytes[0..4].try_into().ok()?) as usize;
        if levels == 0 || levels > MAX_HSS_VERIFY_LEVELS {
            return None;
        }
        let (top, consumed) = ParsedLmsPublicKey::parse_prefix(&bytes[4..])?;
        if 4 + consumed != bytes.len() {
            return None;
        }
        Some(Self { levels, top })
    }

    /// Encode this HSS public key in RFC 8554 big-endian wire format.
    pub fn to_wire(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.top.lms.pub_len());
        out.extend_from_slice(&(self.levels as u32).to_be_bytes());
        out.extend_from_slice(&self.top.to_wire());
        out
    }
}

fn verify_lms_prefix(
    pub_key: &ParsedLmsPublicKey,
    message: &[u8],
    sig_stream: &[u8],
) -> Option<usize> {
    if sig_stream.len() < 8 {
        return None;
    }
    let q = u32::from_be_bytes(sig_stream[0..4].try_into().ok()?);
    if q >= pub_key.lms.leaf_count() {
        return None;
    }
    let ots_len = pub_key.lmots.sig_len();
    let lms_type_offset = 4 + ots_len;
    let h = usize::from(pub_key.lms.height());
    let m = pub_key.lms.m();
    let total_sig_len = lms_type_offset + 4 + h * m;
    if sig_stream.len() < total_sig_len {
        return None;
    }

    let sig_lms_code =
        u32::from_be_bytes(sig_stream[lms_type_offset..lms_type_offset + 4].try_into().ok()?);
    if sig_lms_code != pub_key.lms.typecode() {
        return None;
    }

    let kc = lmots_recover_public_key_k(
        pub_key.lmots,
        &pub_key.tree_id,
        q,
        message,
        &sig_stream[4..lms_type_offset],
    )?;

    let hash = pub_key.lms.hash();
    let mut node_num = pub_key.lms.leaf_count() + q;
    let mut leaf_buf = [0u8; 54];
    leaf_buf[0..16].copy_from_slice(&pub_key.tree_id);
    leaf_buf[16..20].copy_from_slice(&node_num.to_be_bytes());
    leaf_buf[20..22].copy_from_slice(&D_LEAF);
    leaf_buf[22..22 + m].copy_from_slice(kc.as_slice());
    let mut cur = hash_single(hash, &leaf_buf[..22 + m]);

    let mut intr_buf = [0u8; 86];
    intr_buf[0..16].copy_from_slice(&pub_key.tree_id);
    intr_buf[20..22].copy_from_slice(&D_INTR);

    let mut path_offset = lms_type_offset + 4;
    for _ in 0..h {
        let sib = &sig_stream[path_offset..path_offset + m];
        path_offset += m;
        let parent = node_num / 2;
        intr_buf[16..20].copy_from_slice(&parent.to_be_bytes());
        if node_num % 2 == 1 {
            intr_buf[22..22 + m].copy_from_slice(sib);
            intr_buf[22 + m..22 + 2 * m].copy_from_slice(cur.as_slice());
        } else {
            intr_buf[22..22 + m].copy_from_slice(cur.as_slice());
            intr_buf[22 + m..22 + 2 * m].copy_from_slice(sib);
        }
        cur = hash_single(hash, &intr_buf[..22 + 2 * m]);
        node_num = parent;
    }

    ct_eq(cur.as_slice(), &pub_key.root).then_some(total_sig_len)
}

/// Verify a single-level RFC 8554 / SP 800-208 LMS signature against raw LMS public key wire bytes.
pub fn verify_lms_signature(lms_pub_wire: &[u8], message: &[u8], lms_sig_wire: &[u8]) -> bool {
    let Some((pub_key, consumed)) = ParsedLmsPublicKey::parse_prefix(lms_pub_wire) else {
        return false;
    };
    if consumed != lms_pub_wire.len() {
        return false;
    }
    verify_lms_prefix(&pub_key, message, lms_sig_wire) == Some(lms_sig_wire.len())
}

/// Verify a standard RFC 8554 / NIST SP 800-208 / RFC 9858 HSS signature against raw HSS public key wire bytes.
pub fn verify_hss_signature(hss_pub_wire: &[u8], message: &[u8], hss_sig_wire: &[u8]) -> bool {
    let Some(hss_pub) = ParsedHssPublicKey::from_wire(hss_pub_wire) else {
        return false;
    };
    if hss_sig_wire.len() < 4 {
        return false;
    }
    let Ok(nspk_bytes) = hss_sig_wire[0..4].try_into() else {
        return false;
    };
    let nspk = u32::from_be_bytes(nspk_bytes) as usize;
    if nspk + 1 != hss_pub.levels {
        return false;
    }

    let mut cursor = 4usize;
    let mut current_key = hss_pub.top;
    for _ in 0..nspk {
        let sig_start = cursor;
        let sig_len = expected_lms_sig_len(current_key.lms, current_key.lmots);
        let Some(sig_end) = sig_start.checked_add(sig_len) else {
            return false;
        };
        if sig_end > hss_sig_wire.len() {
            return false;
        }
        let pub_start = sig_end;
        let Some((next_key, pub_len)) =
            ParsedLmsPublicKey::parse_prefix(&hss_sig_wire[pub_start..])
        else {
            return false;
        };
        let pub_end = pub_start + pub_len;
        let pub_wire = &hss_sig_wire[pub_start..pub_end];
        if verify_lms_prefix(&current_key, pub_wire, &hss_sig_wire[sig_start..sig_end])
            != Some(sig_len)
        {
            return false;
        }
        current_key = next_key;
        cursor = pub_end;
    }

    let Some(final_len) = verify_lms_prefix(&current_key, message, &hss_sig_wire[cursor..]) else {
        return false;
    };
    cursor + final_len == hss_sig_wire.len()
}

const fn expected_lms_sig_len(lms: LmsAlgorithm, lmots: LmotsAlgorithm) -> usize {
    4 + lmots.sig_len() + 4 + (lms.height() as usize) * lms.m()
}

/// In-memory LMS Merkle tree built deterministically via RFC 8554 Appendix A.
pub struct LmsTree {
    pub param: HssLevelParam,
    pub tree_id: [u8; TREE_ID_LEN],
    seed: DigestBuf,
    nodes: Vec<DigestBuf>,
}

impl fmt::Debug for LmsTree {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LmsTree")
            .field("param", &self.param)
            .field("tree_id", &hex::encode(self.tree_id))
            .field("seed", &"[REDACTED]")
            .field("root", &hex::encode(self.root()))
            .finish_non_exhaustive()
    }
}

impl LmsTree {
    /// Generate a complete LMS Merkle tree from `(seed, I)` per RFC 8554 Appendix A.
    pub fn from_seed(
        param: HssLevelParam,
        seed: &[u8],
        tree_id: [u8; TREE_ID_LEN],
    ) -> Result<Self, String> {
        let m = param.lms.m();
        if seed.len() != m {
            return Err(format!("Expected {m}-byte LMS seed, got {}", seed.len()));
        }
        let seed_buf = DigestBuf::from_slice(seed)?;
        let leaf_count = param.lms.leaf_count() as usize;
        let mut nodes = vec![DigestBuf::zero(m); 2 * leaf_count];
        let hash = param.lms.hash();

        let workers = if leaf_count >= 128 {
            std::thread::available_parallelism()
                .map_or(1, std::num::NonZeroUsize::get)
                .min(leaf_count / 32)
                .max(1)
        } else {
            1
        };

        let leaf_slice = &mut nodes[leaf_count..2 * leaf_count];
        if workers <= 1 {
            let mut leaf_buf = [0u8; 54];
            leaf_buf[0..16].copy_from_slice(&tree_id);
            leaf_buf[20..22].copy_from_slice(&D_LEAF);
            for (q, slot) in leaf_slice.iter_mut().enumerate() {
                let r = (leaf_count + q) as u32;
                let k_ots = lmots_public_key_k(param.lmots, &tree_id, q as u32, seed);
                leaf_buf[16..20].copy_from_slice(&r.to_be_bytes());
                leaf_buf[22..22 + m].copy_from_slice(k_ots.as_slice());
                *slot = hash_single(hash, &leaf_buf[..22 + m]);
            }
        } else {
            let chunk_size = leaf_count.div_ceil(workers);
            std::thread::scope(|scope| {
                for (chunk_idx, chunk) in leaf_slice.chunks_mut(chunk_size).enumerate() {
                    let start_q = chunk_idx * chunk_size;
                    scope.spawn(move || {
                        let mut leaf_buf = [0u8; 54];
                        leaf_buf[0..16].copy_from_slice(&tree_id);
                        leaf_buf[20..22].copy_from_slice(&D_LEAF);
                        for (offset, slot) in chunk.iter_mut().enumerate() {
                            let q = start_q + offset;
                            let r = (leaf_count + q) as u32;
                            let k_ots = lmots_public_key_k(param.lmots, &tree_id, q as u32, seed);
                            leaf_buf[16..20].copy_from_slice(&r.to_be_bytes());
                            leaf_buf[22..22 + m].copy_from_slice(k_ots.as_slice());
                            *slot = hash_single(hash, &leaf_buf[..22 + m]);
                        }
                    });
                }
            });
        }

        let mut intr_buf = [0u8; 86];
        intr_buf[0..16].copy_from_slice(&tree_id);
        intr_buf[20..22].copy_from_slice(&D_INTR);
        for r in (1..leaf_count).rev() {
            intr_buf[16..20].copy_from_slice(&(r as u32).to_be_bytes());
            intr_buf[22..22 + m].copy_from_slice(nodes[2 * r].as_slice());
            intr_buf[22 + m..22 + 2 * m].copy_from_slice(nodes[2 * r + 1].as_slice());
            nodes[r] = hash_single(hash, &intr_buf[..22 + 2 * m]);
        }

        Ok(Self {
            param,
            tree_id,
            seed: seed_buf,
            nodes,
        })
    }

    fn from_cached_nodes(
        param: HssLevelParam,
        seed: &[u8],
        tree_id: [u8; TREE_ID_LEN],
        raw_nodes: &[u8],
    ) -> Result<Self, String> {
        let m = param.lms.m();
        let leaf_count = param.lms.leaf_count() as usize;
        let expected_nodes = 2 * leaf_count - 1;
        if raw_nodes.len() != expected_nodes * m {
            return Err("Cached Merkle tree length mismatch".to_string());
        }
        let seed_buf = DigestBuf::from_slice(seed)?;
        let mut nodes = vec![DigestBuf::zero(m); 2 * leaf_count];
        for (idx, slot) in nodes.iter_mut().enumerate().skip(1) {
            let start = (idx - 1) * m;
            *slot = DigestBuf::from_slice(&raw_nodes[start..start + m])?;
        }
        Ok(Self {
            param,
            tree_id,
            seed: seed_buf,
            nodes,
        })
    }

    fn encode_nodes_bytes(&self) -> Vec<u8> {
        let m = self.param.lms.m();
        let mut out = Vec::with_capacity((self.nodes.len() - 1) * m);
        for node in self.nodes.iter().skip(1) {
            out.extend_from_slice(node.as_slice());
        }
        out
    }

    /// Root digest `T[1]` of this Merkle tree.
    pub fn root(&self) -> &[u8] {
        self.nodes[1].as_slice()
    }

    /// Parsed LMS public key for this tree.
    pub fn public_key(&self) -> ParsedLmsPublicKey {
        ParsedLmsPublicKey {
            lms: self.param.lms,
            lmots: self.param.lmots,
            tree_id: self.tree_id,
            root: self.root().to_vec(),
        }
    }

    /// Sign `message` with leaf `q` and explicit randomizer `c` (deterministic for KATs & internal delegation).
    pub fn sign_with_c(&self, q: u32, message: &[u8], c: &[u8]) -> Result<Vec<u8>, String> {
        let leaf_count = self.param.lms.leaf_count();
        if q >= leaf_count {
            return Err("LMS leaf index out of range".to_string());
        }
        let ots_sig = lmots_sign_wire(
            self.param.lmots,
            &self.tree_id,
            q,
            self.seed.as_slice(),
            c,
            message,
        )?;
        let h = usize::from(self.param.lms.height());
        let m = self.param.lms.m();
        let mut out = Vec::with_capacity(4 + ots_sig.len() + 4 + h * m);
        out.extend_from_slice(&q.to_be_bytes());
        out.extend_from_slice(&ots_sig);
        out.extend_from_slice(&self.param.lms.typecode().to_be_bytes());

        let mut node_idx = (leaf_count + q) as usize;
        for _ in 0..h {
            out.extend_from_slice(self.nodes[node_idx ^ 1].as_slice());
            node_idx /= 2;
        }
        Ok(out)
    }

    /// Sign `message` with leaf `q` using a fresh OS-random `C`.
    pub fn sign_random_c(&self, q: u32, message: &[u8]) -> Result<Vec<u8>, String> {
        let mut c = [0u8; 32];
        let n = self.param.lmots.n();
        rand_core::RngCore::try_fill_bytes(&mut rand_core::OsRng, &mut c[..n])
            .map_err(|e| format!("OS RNG failure: {e}"))?;
        self.sign_with_c(q, message, &c[..n])
    }
}

fn derive_level_seed_and_id(
    master_seed: &[u8; 32],
    top_tree_id: &[u8; TREE_ID_LEN],
    level: usize,
    ancestors: &[u32],
    param: HssLevelParam,
) -> (DigestBuf, [u8; TREE_ID_LEN]) {
    let n = param.lms.m();
    if level == 0 {
        let mut bytes = [0u8; 32];
        bytes[..n].copy_from_slice(&master_seed[..n]);
        return (DigestBuf { len: n, bytes }, *top_tree_id);
    }

    let hash = param.lms.hash();
    let mut seed_hasher = HashState::new(hash);
    seed_hasher.update(b"ket-hss-child-seed-v1:");
    seed_hasher.update(master_seed);
    seed_hasher.update(&(level as u32).to_be_bytes());
    for &a in ancestors {
        seed_hasher.update(&a.to_be_bytes());
    }
    seed_hasher.update(&param.lms.typecode().to_be_bytes());
    seed_hasher.update(&param.lmots.typecode().to_be_bytes());
    let child_seed = seed_hasher.finalize();

    let mut id_hasher = HashState::new(hash);
    id_hasher.update(b"ket-hss-child-id-v1:");
    id_hasher.update(master_seed);
    id_hasher.update(top_tree_id);
    id_hasher.update(&(level as u32).to_be_bytes());
    for &a in ancestors {
        id_hasher.update(&a.to_be_bytes());
    }
    id_hasher.update(&param.lms.typecode().to_be_bytes());
    id_hasher.update(&param.lmots.typecode().to_be_bytes());
    let id_digest = id_hasher.finalize();
    let mut child_id = [0u8; TREE_ID_LEN];
    child_id.copy_from_slice(&id_digest.as_slice()[..TREE_ID_LEN]);
    (child_seed, child_id)
}

fn derive_delegation_c(
    master_seed: &[u8; 32],
    parent_id: &[u8; TREE_ID_LEN],
    parent_level: usize,
    parent_q: u32,
    child_pub_wire: &[u8],
    parent_lmots: LmotsAlgorithm,
) -> DigestBuf {
    let mut h = HashState::new(parent_lmots.hash());
    h.update(b"ket-hss-delegation-c-v1:");
    h.update(master_seed);
    h.update(parent_id);
    h.update(&(parent_level as u32).to_be_bytes());
    h.update(&parent_q.to_be_bytes());
    h.update(child_pub_wire);
    h.finalize()
}

/// Public key metadata + standard RFC 8554 HSS wire-format public key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LmsReleasePublicKey {
    pub key_id: String,
    pub algorithm: String,
    pub levels: usize,
    pub heights: Vec<u8>,
    pub lms_types: Vec<String>,
    pub lmots_types: Vec<String>,
    pub total_capacity: u64,
    /// Standard RFC 8554 big-endian HSS public key (`u32(L) || LMS_PK_0`) encoded as hex.
    pub hss_public_key_hex: String,
    /// Top-level Merkle root `T[1]` encoded as hex.
    pub root_hex: String,
}

impl LmsReleasePublicKey {
    /// Decode and validate the embedded RFC 8554 HSS public key wire bytes.
    pub fn decode_wire(&self) -> Result<Vec<u8>, String> {
        let bytes = hex::decode(&self.hss_public_key_hex)
            .map_err(|e| format!("Invalid hssPublicKeyHex: {e}"))?;
        let parsed = ParsedHssPublicKey::from_wire(&bytes)
            .ok_or_else(|| "Invalid RFC 8554 HSS public key wire encoding".to_string())?;
        if parsed.levels != self.levels {
            return Err("HSS public key level count mismatch".to_string());
        }
        if hex::encode(&parsed.top.root) != self.root_hex {
            return Err("HSS public key rootHex mismatch".to_string());
        }
        Ok(bytes)
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CachedHssLevel {
    ancestors: Vec<u32>,
    public_key_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    parent_sig_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tree_nodes_b64: Option<String>,
}

/// Persistent stateful RFC 8554 / NIST SP 800-208 LMS/HSS release signing keypair.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LmsReleaseKeyPair {
    pub public: LmsReleasePublicKey,
    params: HssParams,
    master_seed_hex: String,
    top_tree_id_hex: String,
    pub next_leaf_index: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    cached_levels: Vec<CachedHssLevel>,
}

impl fmt::Debug for LmsReleaseKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LmsReleaseKeyPair")
            .field("public", &self.public)
            .field("params", &self.params)
            .field("master_seed_hex", &"[REDACTED]")
            .field("top_tree_id_hex", &self.top_tree_id_hex)
            .field("next_leaf_index", &self.next_leaf_index)
            .finish_non_exhaustive()
    }
}

/// Frozen release manifest attested by an LMS/HSS release signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseManifest {
    pub release_tag: String,
    pub frontier_id: String,
    pub graph_sha512: String,
    pub log_tip_sha512: String,
    pub issued_at_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha512_sums_sha512: Option<String>,
}

/// Detached RFC 8554 HSS release attestation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LmsReleaseAttestation {
    pub algorithm: String,
    pub key_id: String,
    pub leaf_index: u64,
    pub manifest: ReleaseManifest,
    /// Standard RFC 8554 big-endian HSS signature wire bytes encoded as lowercase hex.
    pub hss_signature_hex: String,
}

/// Canonical payload signed by the previous release key during key rotation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseRotationPayload {
    pub previous_key_id: String,
    pub previous_hss_public_key_hex: String,
    pub new_key_id: String,
    pub new_hss_public_key_hex: String,
    pub rotated_at_unix: u64,
}

/// Signed rotation attestation binding a successor release trust root to its predecessor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseRotationAttestation {
    pub algorithm: String,
    pub leaf_index: u64,
    pub payload: ReleaseRotationPayload,
    pub hss_signature_hex: String,
}

/// Canonical payload for emergency release trust-root recovery.
///
/// Used when the currently pinned active LMS/HSS key is exhausted or compromised and cannot sign
/// a rotation attestation. Requires dual independent ML-DSA-87 signatures (`approver_id != author_id`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseRootRecoveryPayload {
    pub superseded_key_ids: Vec<String>,
    pub new_key_id: String,
    pub new_hss_public_key_hex: String,
    pub reason: String,
    pub rotated_at_unix: u64,
    pub author_id: String,
    pub approver_id: String,
}

/// Dual-signed capability-authorized recovery proof for rotating an active release trust root
/// without an LMS/HSS predecessor signature (`approver_id != author_id`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseRootRecoveryAuthorization {
    pub payload: ReleaseRootRecoveryPayload,
    pub author_signature_b64: String,
    pub approver_signature_b64: String,
}

/// Lifecycle state of a release trust root pinned in `.ket/config.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ReleaseTrustRootStatus {
    Active,
    Archived,
    Revoked,
}

/// Release trust root pinned in `.ket/config.json` for offline release verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseTrustRoot {
    pub key_id: String,
    pub algorithm: String,
    pub levels: usize,
    pub heights: Vec<u8>,
    pub total_capacity: u64,
    pub hss_public_key_hex: String,
    pub root_hex: String,
    pub status: ReleaseTrustRootStatus,
    pub created_at_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotated_at_unix: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superseded_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotation_attestation: Option<ReleaseRotationAttestation>,
}

impl ReleaseTrustRoot {
    /// Construct an active trust root record from a release public key.
    pub fn active_from_public(
        public: &LmsReleasePublicKey,
        created_at_unix: u64,
        rotation_attestation: Option<ReleaseRotationAttestation>,
    ) -> Result<Self, String> {
        let _ = public.decode_wire()?;
        Ok(Self {
            key_id: public.key_id.clone(),
            algorithm: public.algorithm.clone(),
            levels: public.levels,
            heights: public.heights.clone(),
            total_capacity: public.total_capacity,
            hss_public_key_hex: public.hss_public_key_hex.clone(),
            root_hex: public.root_hex.clone(),
            status: ReleaseTrustRootStatus::Active,
            created_at_unix,
            rotated_at_unix: None,
            superseded_by: None,
            rotation_attestation,
        })
    }

    /// Decode the pinned RFC 8554 HSS public key wire bytes.
    pub fn decode_wire(&self) -> Result<Vec<u8>, String> {
        let bytes = hex::decode(&self.hss_public_key_hex)
            .map_err(|e| format!("Invalid pinned hssPublicKeyHex: {e}"))?;
        let parsed = ParsedHssPublicKey::from_wire(&bytes)
            .ok_or_else(|| "Invalid pinned RFC 8554 HSS public key".to_string())?;
        if parsed.levels != self.levels || hex::encode(&parsed.top.root) != self.root_hex {
            return Err("Pinned trust root metadata disagrees with wire key".to_string());
        }
        Ok(bytes)
    }
}

/// Generate a fresh random release key identifier (`ket-release-<12-hex-chars>`).
pub fn generate_release_key_id() -> Result<String, String> {
    let mut nonce = [0u8; 6];
    rand_core::RngCore::try_fill_bytes(&mut rand_core::OsRng, &mut nonce)
        .map_err(|e| format!("OS RNG failure: {e}"))?;
    Ok(format!("ket-release-{}", hex::encode(nonce)))
}

/// Canonical domain-separated message bytes signed by RFC 8554 HSS for a release manifest.
pub fn canonical_release_manifest_bytes(manifest: &ReleaseManifest) -> Result<Vec<u8>, String> {
    let mut out = b"ket-release-manifest-v2:".to_vec();
    let body = serde_json::to_vec(manifest).map_err(|e| e.to_string())?;
    out.extend_from_slice(&body);
    Ok(out)
}

/// Canonical domain-separated message bytes signed by RFC 8554 HSS for a key rotation attestation.
pub fn canonical_rotation_payload_bytes(payload: &ReleaseRotationPayload) -> Result<Vec<u8>, String> {
    let mut out = b"ket-release-rotation-v1:".to_vec();
    let body = serde_json::to_vec(payload).map_err(|e| e.to_string())?;
    out.extend_from_slice(&body);
    Ok(out)
}

/// Canonical domain-separated message bytes dual-signed by policy principals for emergency root recovery.
pub fn canonical_release_root_recovery_bytes(
    payload: &ReleaseRootRecoveryPayload,
) -> Result<Vec<u8>, String> {
    let mut out = b"ket-release-root-recovery-v1:".to_vec();
    let body = serde_json::to_vec(payload).map_err(|e| e.to_string())?;
    out.extend_from_slice(&body);
    Ok(out)
}

impl LmsReleaseKeyPair {
    /// Generate a new stateful RFC 8554 HSS release keypair with production defaults
    /// (`L=2`, `LMS_SHA256_M32_H10` / `LMOTS_SHA256_N32_W4`, 1,048,576 signatures).
    pub fn generate(key_id: impl Into<String>) -> Result<Self, String> {
        Self::generate_with_params(key_id, HssParams::production_default())
    }

    /// Generate a new stateful RFC 8554 / SP 800-208 HSS release keypair with explicit parameters.
    pub fn generate_with_params(
        key_id: impl Into<String>,
        params: HssParams,
    ) -> Result<Self, String> {
        let key_id = key_id.into();
        if key_id.trim().is_empty() {
            return Err("Release key ID must not be empty".to_string());
        }
        let params = HssParams::new(params.levels)?;
        let mut master_seed = [0u8; 32];
        let mut top_tree_id = [0u8; TREE_ID_LEN];
        rand_core::RngCore::try_fill_bytes(&mut rand_core::OsRng, &mut master_seed)
            .map_err(|e| format!("OS RNG failure: {e}"))?;
        rand_core::RngCore::try_fill_bytes(&mut rand_core::OsRng, &mut top_tree_id)
            .map_err(|e| format!("OS RNG failure: {e}"))?;

        Self::from_master_secret(key_id, params, master_seed, top_tree_id)
    }

    fn from_master_secret(
        key_id: String,
        params: HssParams,
        master_seed: [u8; 32],
        top_tree_id: [u8; TREE_ID_LEN],
    ) -> Result<Self, String> {
        let initial_indices = params.decompose_index(0)?;
        let mut trees: Vec<LmsTree> = Vec::with_capacity(params.levels.len());
        let mut cached_levels = Vec::with_capacity(params.levels.len());

        for (lvl, &param) in params.levels.iter().enumerate() {
            let ancestors = initial_indices[..lvl].to_vec();
            let (seed, tree_id) =
                derive_level_seed_and_id(&master_seed, &top_tree_id, lvl, &ancestors, param);
            let tree = LmsTree::from_seed(param, seed.as_slice(), tree_id)?;
            let pub_wire = tree.public_key().to_wire();
            let parent_sig_hex = if lvl == 0 {
                None
            } else {
                let parent_tree = &trees[lvl - 1];
                let parent_q = initial_indices[lvl - 1];
                let c = derive_delegation_c(
                    &master_seed,
                    &parent_tree.tree_id,
                    lvl - 1,
                    parent_q,
                    &pub_wire,
                    parent_tree.param.lmots,
                );
                let sig = parent_tree.sign_with_c(parent_q, &pub_wire, c.as_slice())?;
                Some(hex::encode(sig))
            };
            let tree_nodes_b64 = (param.lms.height() <= MAX_CACHED_TREE_HEIGHT)
                .then(|| B64.encode(tree.encode_nodes_bytes()));
            cached_levels.push(CachedHssLevel {
                ancestors,
                public_key_hex: hex::encode(&pub_wire),
                parent_sig_hex,
                tree_nodes_b64,
            });
            trees.push(tree);
        }

        let top_pub = trees[0].public_key();
        let hss_pub = ParsedHssPublicKey {
            levels: params.levels.len(),
            top: top_pub.clone(),
        };
        let hss_pub_wire = hss_pub.to_wire();
        let public = LmsReleasePublicKey {
            key_id,
            algorithm: params.algorithm_label(),
            levels: params.levels.len(),
            heights: params.levels.iter().map(|l| l.lms.height()).collect(),
            lms_types: params
                .levels
                .iter()
                .map(|l| l.lms.name().to_string())
                .collect(),
            lmots_types: params
                .levels
                .iter()
                .map(|l| l.lmots.name().to_string())
                .collect(),
            total_capacity: params.total_capacity(),
            hss_public_key_hex: hex::encode(hss_pub_wire),
            root_hex: hex::encode(top_pub.root),
        };

        Ok(Self {
            public,
            params,
            master_seed_hex: hex::encode(master_seed),
            top_tree_id_hex: hex::encode(top_tree_id),
            next_leaf_index: 0,
            cached_levels,
        })
    }

    /// Total signing capacity across all HSS levels.
    pub const fn total_capacity(&self) -> u64 {
        self.public.total_capacity
    }

    /// Number of one-time leaves already reserved/consumed.
    pub const fn used_leaves(&self) -> u64 {
        self.next_leaf_index
    }

    /// Remaining one-time leaves before key exhaustion.
    pub const fn remaining_leaves(&self) -> u64 {
        self.public.total_capacity.saturating_sub(self.next_leaf_index)
    }

    /// Returns true once all one-time leaves in this HSS hierarchy have been consumed.
    pub const fn is_exhausted(&self) -> bool {
        self.next_leaf_index >= self.public.total_capacity
    }

    /// Return a low-capacity or exhaustion warning when remaining leaves fall at or below the threshold.
    pub fn low_leaf_warning(
        &self,
        warn_threshold_leaves: Option<u64>,
        warn_threshold_percent: Option<u8>,
    ) -> Option<String> {
        let total = self.total_capacity();
        let remaining = self.remaining_leaves();
        if remaining == 0 {
            return Some(format!(
                "EXHAUSTED: release key '{}' has 0/{total} leaves remaining. Run `ket release rotate` immediately.",
                self.public.key_id
            ));
        }
        let leaf_thresh = warn_threshold_leaves.unwrap_or(DEFAULT_LOW_LEAF_THRESHOLD);
        let pct_thresh = u64::from(warn_threshold_percent.unwrap_or(DEFAULT_LOW_LEAF_PERCENT).min(100));
        let below_count = remaining <= leaf_thresh;
        let below_pct = u128::from(remaining).saturating_mul(100)
            <= u128::from(total).saturating_mul(u128::from(pct_thresh));
        if below_count || below_pct {
            let pct = (u128::from(remaining) * 100) / u128::from(total.max(1));
            Some(format!(
                "WARNING: release key '{}' is low on capacity ({remaining}/{total} leaves remaining, ~{pct}%). Schedule `ket release rotate`.",
                self.public.key_id
            ))
        } else {
            None
        }
    }

    /// Configured HSS parameters for this keypair.
    pub const fn params(&self) -> &HssParams {
        &self.params
    }

    /// Load an existing stateful HSS/LMS keypair from disk without creating a new one,
    /// reconciling its leaf counter against the sibling `.lock` WAL reservation journal.
    pub fn load(state_path: &Path) -> Result<Self, String> {
        let mut lock = WorkspaceLock::release_key(state_path)?;
        Self::read_state_reconciled(state_path, &mut lock)
    }

    /// Load an existing stateful HSS/LMS keypair from disk or generate and persist a production default keypair.
    pub fn load_or_create(state_path: &Path, key_id: impl Into<String>) -> Result<Self, String> {
        Self::load_or_create_with_params(state_path, key_id, HssParams::production_default())
    }

    /// Load an existing stateful HSS/LMS keypair from disk or generate and persist one with custom parameters,
    /// reconciling any existing state against the sibling `.lock` WAL reservation journal.
    pub fn load_or_create_with_params(
        state_path: &Path,
        key_id: impl Into<String>,
        params: HssParams,
    ) -> Result<Self, String> {
        let mut lock = WorkspaceLock::release_key(state_path)?;
        if state_path.try_exists().map_err(|e| e.to_string())? {
            return Self::read_state_reconciled(state_path, &mut lock);
        }
        let kp = Self::generate_with_params(key_id, params)?;
        kp.write_state(state_path, false)?;
        Ok(kp)
    }

    /// Create and persist a brand-new keypair at `state_path`, refusing to overwrite unless `replace` is true.
    pub fn create_persisted(
        state_path: &Path,
        key_id: impl Into<String>,
        params: HssParams,
        replace: bool,
    ) -> Result<Self, String> {
        let _lock = WorkspaceLock::release_key(state_path)?;
        let exists = state_path.try_exists().map_err(|e| e.to_string())?;
        if exists && !replace {
            return Err(format!(
                "Release key already exists at {}. Pass a different --key-file or use `ket release rotate`.",
                state_path.display()
            ));
        }
        let kp = Self::generate_with_params(key_id, params)?;
        kp.write_state(state_path, replace)?;
        Ok(kp)
    }

    fn read_state(path: &Path) -> Result<Self, String> {
        let kp: Self = schema::read(path)?;
        kp.validate_loaded_state()?;
        Ok(kp)
    }

    fn read_state_reconciled(path: &Path, lock: &mut WorkspaceLock) -> Result<Self, String> {
        let mut kp = Self::read_state(path)?;
        let reserved = lock.reserved_through(&kp.public.hss_public_key_hex)?;
        kp.next_leaf_index = kp.next_leaf_index.max(reserved);
        Ok(kp)
    }

    fn validate_loaded_state(&self) -> Result<(), String> {
        let hss_wire = self.public.decode_wire()?;
        let hss_pub = ParsedHssPublicKey::from_wire(&hss_wire)
            .ok_or_else(|| "Invalid RFC 8554 HSS public key wire encoding".to_string())?;
        if self.params.levels.len() != self.public.levels
            || self.params.total_capacity() != self.public.total_capacity
        {
            return Err("LMS/HSS parameters disagree with public key metadata".to_string());
        }
        let (master_seed, top_tree_id) = self.master_secrets()?;
        if hss_pub.top.tree_id != top_tree_id {
            return Err("LMS/HSS top tree ID disagrees with public key".to_string());
        }
        if !self.cached_levels.is_empty() {
            if self.cached_levels.len() != self.params.levels.len() {
                return Err("Cached HSS level count disagrees with configured levels".to_string());
            }
            let mut prev_pub_wire: Option<Vec<u8>> = None;
            for (lvl, cached) in self.cached_levels.iter().enumerate() {
                let param = self.params.levels[lvl];
                let pub_wire = hex::decode(&cached.public_key_hex)
                    .map_err(|e| format!("Invalid cached level-{lvl} public key hex: {e}"))?;
                let (parsed_pub, consumed) = ParsedLmsPublicKey::parse_prefix(&pub_wire)
                    .ok_or_else(|| format!("Invalid cached level-{lvl} LMS public key"))?;
                if consumed != pub_wire.len()
                    || parsed_pub.lms != param.lms
                    || parsed_pub.lmots != param.lmots
                {
                    return Err(format!(
                        "Cached level-{lvl} LMS public key disagrees with configured parameters"
                    ));
                }
                if lvl == 0 && pub_wire != hss_pub.top.to_wire() {
                    return Err(
                        "Cached level-0 LMS public key does not match pinned HSS public key"
                            .to_string(),
                    );
                }
                if let Some(ref nodes_b64) = cached.tree_nodes_b64 {
                    let raw = B64
                        .decode(nodes_b64)
                        .map_err(|e| format!("Invalid cached level-{lvl} tree nodes: {e}"))?;
                    let (seed, tree_id) = derive_level_seed_and_id(
                        &master_seed,
                        &top_tree_id,
                        lvl,
                        &cached.ancestors,
                        param,
                    );
                    let restored =
                        LmsTree::from_cached_nodes(param, seed.as_slice(), tree_id, &raw)?;
                    if !ct_eq(restored.root(), &parsed_pub.root) {
                        return Err(format!(
                            "Cached level-{lvl} Merkle tree root does not match pinned public key"
                        ));
                    }
                    if lvl == 0 && !ct_eq(restored.root(), &hss_pub.top.root) {
                        return Err(
                            "Cached level-0 Merkle tree root does not match pinned HSS root"
                                .to_string(),
                        );
                    }
                }
                if lvl > 0 {
                    if let (Some(ref prev_wire), Some(ref sig_hex)) =
                        (&prev_pub_wire, &cached.parent_sig_hex)
                    {
                        let sig_bytes = hex::decode(sig_hex).map_err(|e| {
                            format!("Invalid cached level-{lvl} parent signature hex: {e}")
                        })?;
                        if !verify_lms_signature(prev_wire, &pub_wire, &sig_bytes) {
                            return Err(format!(
                                "Cached level-{lvl} parent delegation signature failed verification"
                            ));
                        }
                    }
                }
                prev_pub_wire = Some(pub_wire);
            }
        }
        Ok(())
    }

    fn write_state(&self, path: &Path, replace: bool) -> Result<(), String> {
        persistence::write_private(path, schema::encode(self)?.as_bytes(), replace)
    }

    fn check_identity(&self, other: &Self) -> Result<(), String> {
        if self.master_seed_hex != other.master_seed_hex
            || self.top_tree_id_hex != other.top_tree_id_hex
            || self.public != other.public
        {
            return Err("LMS/HSS release key changed on disk".into());
        }
        Ok(())
    }

    /// Refuse to overwrite a newer counter or WAL reservation with a stale copy.
    pub fn persist_atomic(&self, state_path: &Path) -> Result<(), String> {
        let mut lock = WorkspaceLock::release_key(state_path)?;
        let exists = state_path.try_exists().map_err(|e| e.to_string())?;
        let journal_key = &self.public.hss_public_key_hex;
        let reserved = lock.reserved_through(journal_key)?;
        if exists {
            let current = Self::read_state(state_path)?;
            self.check_identity(&current)?;
            let floor = current.next_leaf_index.max(reserved);
            if self.next_leaf_index < floor {
                return Err("Cannot roll back LMS/HSS leaf counter".into());
            }
        } else if self.next_leaf_index < reserved {
            return Err("Cannot roll back LMS/HSS leaf counter".into());
        }
        if self.next_leaf_index > reserved {
            lock.record_reservation(journal_key, self.next_leaf_index)?;
        }
        self.write_state(state_path, exists)
    }

    /// Atomically reserve the next one-time leaf on disk BEFORE signing `manifest`.
    pub fn sign_release_persisted(
        &mut self,
        state_path: &Path,
        manifest: ReleaseManifest,
    ) -> Result<LmsReleaseAttestation, String> {
        let message = canonical_release_manifest_bytes(&manifest)?;
        let (q, hss_sig_wire) = self.sign_message_persisted(state_path, &message)?;
        Ok(LmsReleaseAttestation {
            algorithm: self.public.algorithm.clone(),
            key_id: self.public.key_id.clone(),
            leaf_index: q,
            manifest,
            hss_signature_hex: hex::encode(hss_sig_wire),
        })
    }

    /// Atomically reserve the next one-time leaf on disk BEFORE signing a rotation payload.
    pub fn sign_rotation_persisted(
        &mut self,
        state_path: &Path,
        payload: ReleaseRotationPayload,
    ) -> Result<ReleaseRotationAttestation, String> {
        if payload.previous_key_id != self.public.key_id
            || payload.previous_hss_public_key_hex != self.public.hss_public_key_hex
        {
            return Err("Rotation payload predecessor does not match active release key".to_string());
        }
        let message = canonical_rotation_payload_bytes(&payload)?;
        let (q, hss_sig_wire) = self.sign_message_persisted(state_path, &message)?;
        Ok(ReleaseRotationAttestation {
            algorithm: self.public.algorithm.clone(),
            leaf_index: q,
            payload,
            hss_signature_hex: hex::encode(hss_sig_wire),
        })
    }

    /// Atomically reserve a leaf under exclusive lock + WAL journal + atomic rename BEFORE signing raw bytes.
    pub fn sign_message_persisted(
        &mut self,
        state_path: &Path,
        message: &[u8],
    ) -> Result<(u64, Vec<u8>), String> {
        let mut lock = WorkspaceLock::release_key(state_path)?;
        let current = Self::read_state(state_path)?;
        self.check_identity(&current)?;
        let journal_key = self.public.hss_public_key_hex.clone();
        let q = current
            .next_leaf_index
            .max(self.next_leaf_index)
            .max(lock.reserved_through(&journal_key)?);
        if q >= self.public.total_capacity {
            return Err(
                "LMS/HSS stateful release keypair exhausted; rotate to a new key with `ket release rotate`"
                    .to_string(),
            );
        }
        self.cached_levels = current.cached_levels;
        let (trees, new_cache) = self.prepare_trees_for_index(q)?;
        let hss_wire = self.public.decode_wire()?;
        let expected_top_hex = ParsedHssPublicKey::from_wire(&hss_wire)
            .map(|p| hex::encode(p.top.to_wire()))
            .ok_or_else(|| "Invalid RFC 8554 HSS public key wire encoding".to_string())?;
        if new_cache
            .first()
            .is_some_and(|c| c.public_key_hex == expected_top_hex)
        {
            self.cached_levels.clone_from(&new_cache);
        } else {
            self.cached_levels.clear();
        }
        self.next_leaf_index = q + 1;
        lock.record_reservation(&journal_key, self.next_leaf_index)?;
        self.write_state(state_path, true)?;
        drop(lock);
        let sig = self.assemble_hss_signature(q, message, &trees, &new_cache)?;
        Ok((q, sig))
    }

    /// Consume the next one-time leaf in memory and sign a frozen release manifest (test-only).
    #[cfg(test)]
    pub(crate) fn sign_release(
        &mut self,
        manifest: ReleaseManifest,
    ) -> Result<LmsReleaseAttestation, String> {
        let message = canonical_release_manifest_bytes(&manifest)?;
        let (q, hss_sig_wire) = self.sign_message(&message)?;
        Ok(LmsReleaseAttestation {
            algorithm: self.public.algorithm.clone(),
            key_id: self.public.key_id.clone(),
            leaf_index: q,
            manifest,
            hss_signature_hex: hex::encode(hss_sig_wire),
        })
    }

    /// Consume the next one-time leaf in memory and produce a standard RFC 8554 HSS signature (test-only).
    #[cfg(test)]
    pub(crate) fn sign_message(&mut self, message: &[u8]) -> Result<(u64, Vec<u8>), String> {
        let q = self.next_leaf_index;
        if q >= self.public.total_capacity {
            return Err(
                "LMS/HSS stateful release keypair exhausted; rotate to a new key with `ket release rotate`"
                    .to_string(),
            );
        }
        let (trees, new_cache) = self.prepare_trees_for_index(q)?;
        self.cached_levels.clone_from(&new_cache);
        self.next_leaf_index = q + 1;
        let sig = self.assemble_hss_signature(q, message, &trees, &new_cache)?;
        Ok((q, sig))
    }

    fn master_secrets(&self) -> Result<([u8; 32], [u8; TREE_ID_LEN]), String> {
        let seed_vec = hex::decode(&self.master_seed_hex).map_err(|e| e.to_string())?;
        let master_seed: [u8; 32] = seed_vec
            .try_into()
            .map_err(|_| "Corrupt HSS master seed length".to_string())?;
        let id_vec = hex::decode(&self.top_tree_id_hex).map_err(|e| e.to_string())?;
        let top_tree_id: [u8; TREE_ID_LEN] = id_vec
            .try_into()
            .map_err(|_| "Corrupt HSS top tree identifier length".to_string())?;
        Ok((master_seed, top_tree_id))
    }

    fn prepare_trees_for_index(
        &self,
        global_q: u64,
    ) -> Result<(Vec<LmsTree>, Vec<CachedHssLevel>), String> {
        let (master_seed, top_tree_id) = self.master_secrets()?;
        let indices = self.params.decompose_index(global_q)?;
        let mut trees: Vec<LmsTree> = Vec::with_capacity(self.params.levels.len());
        let mut new_cache: Vec<CachedHssLevel> = Vec::with_capacity(self.params.levels.len());

        for (lvl, &param) in self.params.levels.iter().enumerate() {
            let ancestors = &indices[..lvl];
            let (seed, tree_id) =
                derive_level_seed_and_id(&master_seed, &top_tree_id, lvl, ancestors, param);
            let existing = self
                .cached_levels
                .get(lvl)
                .filter(|c| c.ancestors.as_slice() == ancestors);

            let tree = if let Some(cached) = existing {
                if let Some(ref nodes_b64) = cached.tree_nodes_b64 {
                    if let Ok(raw) = B64.decode(nodes_b64) {
                        if let Ok(restored) =
                            LmsTree::from_cached_nodes(param, seed.as_slice(), tree_id, &raw)
                        {
                            restored
                        } else {
                            LmsTree::from_seed(param, seed.as_slice(), tree_id)?
                        }
                    } else {
                        LmsTree::from_seed(param, seed.as_slice(), tree_id)?
                    }
                } else {
                    LmsTree::from_seed(param, seed.as_slice(), tree_id)?
                }
            } else {
                LmsTree::from_seed(param, seed.as_slice(), tree_id)?
            };

            let pub_wire = tree.public_key().to_wire();
            let pub_hex = hex::encode(&pub_wire);

            let parent_sig_hex = if lvl == 0 {
                None
            } else if let Some(cached) = existing.filter(|c| {
                c.public_key_hex == pub_hex && c.parent_sig_hex.is_some()
            }) {
                cached.parent_sig_hex.clone()
            } else {
                let parent_tree = &trees[lvl - 1];
                let parent_q = indices[lvl - 1];
                let c = derive_delegation_c(
                    &master_seed,
                    &parent_tree.tree_id,
                    lvl - 1,
                    parent_q,
                    &pub_wire,
                    parent_tree.param.lmots,
                );
                let sig = parent_tree.sign_with_c(parent_q, &pub_wire, c.as_slice())?;
                Some(hex::encode(sig))
            };

            let tree_nodes_b64 = if let Some(cached) = existing.filter(|c| {
                c.public_key_hex == pub_hex && c.tree_nodes_b64.is_some()
            }) {
                cached.tree_nodes_b64.clone()
            } else if param.lms.height() <= MAX_CACHED_TREE_HEIGHT {
                Some(B64.encode(tree.encode_nodes_bytes()))
            } else {
                None
            };

            new_cache.push(CachedHssLevel {
                ancestors: ancestors.to_vec(),
                public_key_hex: pub_hex,
                parent_sig_hex,
                tree_nodes_b64,
            });
            trees.push(tree);
        }

        Ok((trees, new_cache))
    }

    fn assemble_hss_signature(
        &self,
        global_q: u64,
        message: &[u8],
        trees: &[LmsTree],
        delegation_cache: &[CachedHssLevel],
    ) -> Result<Vec<u8>, String> {
        let indices = self.params.decompose_index(global_q)?;
        let levels = self.params.levels.len();
        let nspk = (levels - 1) as u32;
        let mut wire = Vec::new();
        wire.extend_from_slice(&nspk.to_be_bytes());

        for lvl in 1..levels {
            let cached = delegation_cache
                .get(lvl)
                .ok_or_else(|| "Missing cached HSS delegation state".to_string())?;
            let sig_hex = cached
                .parent_sig_hex
                .as_deref()
                .ok_or_else(|| "Missing cached parent delegation signature".to_string())?;
            let sig_bytes = hex::decode(sig_hex).map_err(|e| e.to_string())?;
            let pub_bytes = hex::decode(&cached.public_key_hex).map_err(|e| e.to_string())?;
            wire.extend_from_slice(&sig_bytes);
            wire.extend_from_slice(&pub_bytes);
        }

        let bottom_tree = trees
            .last()
            .ok_or_else(|| "Missing bottom HSS tree".to_string())?;
        let bottom_q = *indices
            .last()
            .ok_or_else(|| "Missing bottom leaf index".to_string())?;
        let final_sig = bottom_tree.sign_random_c(bottom_q, message)?;
        wire.extend_from_slice(&final_sig);
        let pub_wire = self.public.decode_wire()?;
        if !verify_hss_signature(&pub_wire, message, &wire) {
            return Err(
                "Generated LMS/HSS signature failed self-verification against pinned public key (leaf remains burned)"
                    .to_string(),
            );
        }
        Ok(wire)
    }
}

/// Offline RFC 8554 / NIST SP 800-208 verification of a release attestation against an explicit public key.
pub fn verify_lms_release_attestation(
    public_key: &LmsReleasePublicKey,
    att: &LmsReleaseAttestation,
) -> bool {
    if att.key_id != public_key.key_id {
        return false;
    }
    if att.leaf_index >= public_key.total_capacity {
        return false;
    }
    let Ok(pub_wire) = public_key.decode_wire() else {
        return false;
    };
    let Ok(sig_wire) = hex::decode(&att.hss_signature_hex) else {
        return false;
    };
    let Ok(message) = canonical_release_manifest_bytes(&att.manifest) else {
        return false;
    };
    verify_hss_signature(&pub_wire, &message, &sig_wire)
}

/// Offline RFC 8554 / NIST SP 800-208 verification of a release attestation against a pinned trust root.
/// Active and Archived trust roots are accepted; Revoked roots fail closed.
pub fn verify_lms_release_against_trust_root(
    root: &ReleaseTrustRoot,
    att: &LmsReleaseAttestation,
) -> Result<(), String> {
    if root.key_id != att.key_id {
        return Err(format!(
            "Trust root '{}' does not match attestation keyId '{}'",
            root.key_id, att.key_id
        ));
    }
    if root.status == ReleaseTrustRootStatus::Revoked {
        return Err(format!(
            "Release trust root '{}' is REVOKED and cannot verify releases",
            root.key_id
        ));
    }
    if att.leaf_index >= root.total_capacity {
        return Err(format!(
            "Attestation leafIndex {} exceeds trust root capacity {}",
            att.leaf_index, root.total_capacity
        ));
    }
    let pub_wire = root.decode_wire()?;
    let sig_wire = hex::decode(&att.hss_signature_hex)
        .map_err(|e| format!("Invalid hssSignatureHex: {e}"))?;
    let message = canonical_release_manifest_bytes(&att.manifest)?;
    if verify_hss_signature(&pub_wire, &message, &sig_wire) {
        Ok(())
    } else {
        Err(format!(
            "RFC 8554 HSS signature verification failed for key '{}'",
            root.key_id
        ))
    }
}

/// Verify a release attestation against a set of pinned trust roots from `.ket/config.json`.
pub fn verify_lms_release_against_pinned_roots<'a>(
    roots: &'a [ReleaseTrustRoot],
    att: &LmsReleaseAttestation,
) -> Result<&'a ReleaseTrustRoot, String> {
    let root = roots
        .iter()
        .find(|r| r.key_id == att.key_id)
        .ok_or_else(|| {
            format!(
                "Untrusted release key '{}': no matching pinned trust root in .ket/config.json",
                att.key_id
            )
        })?;
    verify_lms_release_against_trust_root(root, att)?;
    Ok(root)
}

/// Verify a signed key-rotation attestation against the predecessor's RFC 8554 HSS public key hex.
pub fn verify_release_rotation_attestation(
    previous_hss_public_key_hex: &str,
    att: &ReleaseRotationAttestation,
) -> bool {
    if att.payload.previous_hss_public_key_hex != previous_hss_public_key_hex {
        return false;
    }
    let Ok(pub_wire) = hex::decode(previous_hss_public_key_hex) else {
        return false;
    };
    let Ok(sig_wire) = hex::decode(&att.hss_signature_hex) else {
        return false;
    };
    let Ok(message) = canonical_rotation_payload_bytes(&att.payload) else {
        return false;
    };
    verify_hss_signature(&pub_wire, &message, &sig_wire)
}
