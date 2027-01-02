//! Versioned binary transport for batches of small content-addressed chunks.
//! The index contains a raw SHA-512 and little-endian exclusive end offset per entry.

use std::{collections::BTreeMap, ops::Range};

pub const SMALL: usize = 256 * 1024;
pub const MAX_PACK: usize = 8 * 1024 * 1024;
pub const ENTRY: usize = 68;
pub const HEADER: usize = 8;
pub const MAX_COUNT: usize = 8192;
pub type Index = BTreeMap<String, Range<usize>>;

pub fn encode(chunks: &[(String, Vec<u8>)]) -> Result<Vec<u8>, String> {
    let mut bytes = b"KCP1".to_vec();
    bytes.extend_from_slice(
        &u32::try_from(chunks.len())
            .map_err(|e| e.to_string())?
            .to_le_bytes(),
    );
    let mut end = HEADER + chunks.len() * ENTRY;
    for (hash, data) in chunks {
        ket_lang::validate_sha512_hex(hash)?;
        bytes.extend(hex::decode(hash).map_err(|e| e.to_string())?);
        end += data.len();
        bytes.extend_from_slice(&u32::try_from(end).map_err(|e| e.to_string())?.to_le_bytes());
    }
    for (_, data) in chunks {
        bytes.extend_from_slice(data);
    }
    Ok(bytes)
}

pub fn index(bytes: &[u8], total: usize) -> Result<Index, String> {
    if !bytes.starts_with(b"KCP1") || bytes.len() < HEADER || total > MAX_PACK {
        return Err("invalid pack header".into());
    }
    let count = u32::from_le_bytes(bytes[4..8].try_into().unwrap()) as usize;
    if !(1..=MAX_COUNT).contains(&count) {
        return Err("invalid pack count".into());
    }
    let mut offset = HEADER + count * ENTRY;
    let entries = bytes.get(HEADER..offset).ok_or("truncated pack index")?;
    let mut index = Index::new();
    for entry in entries.as_chunks::<ENTRY>().0 {
        let hash = hex::encode(&entry[..64]);
        let end = u32::from_le_bytes(entry[64..].try_into().unwrap()) as usize;
        if end < offset
            || end > total
            || end - offset >= SMALL
            || index
                .insert(format!("chunk-{hash}.bin"), offset..end)
                .is_some()
        {
            return Err("invalid pack entry".into());
        }
        offset = end;
    }
    if offset != total {
        return Err("incorrect pack length".into());
    }
    Ok(index)
}

pub fn verify(bytes: &[u8]) -> Result<Index, String> {
    let entries = index(bytes, bytes.len())?;
    for (key, range) in &entries {
        if format!("chunk-{}.bin", ket_lang::sha512_hex(&bytes[range.clone()])) != *key {
            return Err("pack SHA-512 mismatch".into());
        }
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_corruption_truncation_duplicate_and_offset_overflow() {
        let chunk = (ket_lang::sha512_hex(b"abc"), b"abc".to_vec());
        let mut bytes = encode(std::slice::from_ref(&chunk)).unwrap();
        assert!(verify(&bytes).is_ok());
        for n in 0..bytes.len() {
            assert!(verify(&bytes[..n]).is_err());
        }
        assert!(verify(&encode(&[chunk.clone(), chunk]).unwrap()).is_err());
        *bytes.last_mut().unwrap() ^= 1;
        assert!(verify(&bytes).is_err());
        bytes[72..76].fill(255);
        assert!(index(&bytes, bytes.len()).is_err());
    }
}
