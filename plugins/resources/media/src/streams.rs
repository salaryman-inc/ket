pub(super) fn le(b: &[u8], i: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(i..i + 4)?.try_into().ok()?))
}
pub(super) fn be(b: &[u8], i: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(i..i + 4)?.try_into().ok()?))
}
pub(super) fn wav(b: &[u8], size: usize) -> Option<(usize, usize, usize, u32, u16)> {
    if !b.starts_with(b"RIFF") || b.get(8..12)? != b"WAVE" || le(b, 4)? as usize + 8 != size {
        return None;
    }
    let mut i = 12;
    let mut fmt = None;
    while i < b.len() {
        let len = le(b, i + 4)? as usize;
        match b.get(i..i + 4)? {
            b"fmt " if len >= 16 => {
                let channels = le(b, i + 8)? as u16;
                let channels = if matches!(channels, 1 | 3 | 65534) {
                    (le(b, i + 8)? >> 16) as u16
                } else {
                    return None;
                };
                let rate = le(b, i + 12)?;
                let frame = (le(b, i + 20)? & 65535) as usize;
                if frame == 0 || rate == 0 || channels == 0 {
                    return None;
                }
                fmt = Some((frame, rate, channels));
            }
            b"data" => {
                let (frame, rate, channels) = fmt?;
                if len == 0 || !len.is_multiple_of(frame) || i + 8 + len > size {
                    return None;
                }
                return Some((i + 8, len, frame, rate, channels));
            }
            _ => (),
        }
        i += 8 + len + len % 2;
    }
    None
}

fn atom<'a>(mut b: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    while !b.is_empty() {
        let n = be(b, 0)? as usize;
        if n < 8 {
            return None;
        }
        if b.get(4..8)? == name {
            return b.get(8..n);
        }
        b = b.get(n..)?;
    }
    None
}

fn gops(b: &[u8]) -> Option<Vec<usize>> {
    let mut stbl = b;
    for key in [b"moov", b"trak", b"mdia", b"minf", b"stbl"] {
        stbl = atom(stbl, key)?;
    }
    let sync = atom(stbl, b"stss")?;
    let map = atom(stbl, b"stsc")?;
    let sizes = atom(stbl, b"stsz")?;
    let offsets = atom(stbl, b"stco")?;
    let mut cuts = vec![];
    let mut sample = 1;
    let mut run = 0;
    let mut key = 0;
    let uniform = be(sizes, 4)?;
    for chunk in 1..=be(offsets, 4)? as usize {
        if run + 1 < be(map, 4)? as usize && be(map, 20 + 12 * run)? as usize == chunk {
            run += 1;
        }
        let mut pos = be(offsets, 4 + 4 * chunk)? as usize;
        for _ in 0..be(map, 12 + 12 * run)? {
            if sample > 1_000_000 || key >= be(sync, 4)? as usize {
                return Some(cuts);
            }
            if sample == be(sync, 8 + 4 * key)? as usize {
                cuts.push(pos);
                key += 1;
            }
            pos += if uniform == 0 {
                be(sizes, 8 + 4 * sample)?
            } else {
                uniform
            } as usize;
            sample += 1;
        }
    }
    Some(cuts)
}

fn flac_header(b: &[u8]) -> bool {
    if b.len() < 6
        || b[0] != 255
        || b[1] & 0xfe != 0xf8
        || b[2] >> 4 == 0
        || b[2] & 15 == 15
        || b[3] & 1 != 0
    {
        return false;
    }
    let n = b[4].leading_ones() as usize;
    if n == 1 || n > 7 {
        return false;
    }
    let end = 4
        + n.max(1)
        + match b[2] >> 4 {
            6 => 1,
            7 => 2,
            _ => 0,
        }
        + match b[2] & 15 {
            12 => 1,
            13 | 14 => 2,
            _ => 0,
        };
    if b.len() <= end {
        return false;
    }
    let mut crc = 0u8;
    for v in &b[..=end] {
        crc ^= v;
        for _ in 0..8 {
            crc = (crc << 1) ^ if crc & 128 == 0 { 0 } else { 7 }
        }
    }
    crc == 0
}

pub(super) fn cuts(b: &[u8], size: usize) -> Option<Vec<usize>> {
    let ends = if let Some((start, len, frame, _, _)) = wav(b, size) {
        let mut ends = vec![start];
        let mut hash = 0u64;
        for (i, bytes) in b
            .get(start..)?
            .chunks_exact(frame)
            .take(len / frame)
            .enumerate()
        {
            for byte in bytes {
                hash = (hash << 1)
                    .wrapping_add((u64::from(*byte) + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15));
            }
            let pos = start + (i + 1) * frame;
            if pos - ends.last()? >= 16384
                && (hash.trailing_zeros() >= 15 || bytes.iter().all(|x| *x == 0))
            {
                ends.push(pos);
            }
        }
        if size > b.len() {
            ends.extend(
                (start + len.min(b.len() - start) / frame * frame..start + len)
                    .step_by(frame * (65536 / frame).max(1)),
            );
        }
        ends
    } else if b.starts_with(b"fLaC") {
        (4..b.len())
            .filter(|&i| flac_header(&b[i..]))
            .take(4097)
            .collect()
    } else if b.starts_with(&[26, 69, 223, 163]) {
        b.windows(4)
            .enumerate()
            .filter_map(|(i, w)| (w == [31, 67, 182, 117]).then_some(i))
            .take(4097)
            .collect()
    } else if b.get(4..8)? == b"ftyp" {
        gops(b)?
    } else {
        return None;
    };
    normalize(ends, size)
}

pub(super) fn index_cuts(index: &[u8], size: usize) -> Option<Vec<usize>> {
    normalize(gops(index)?, size)
}

fn normalize(mut ends: Vec<usize>, size: usize) -> Option<Vec<usize>> {
    if ends.is_empty() || ends.len() > 4096 || !ends.is_sorted() || *ends.last()? > size {
        return None;
    }
    ends.dedup();
    if ends.last() != Some(&size) {
        ends.push(size);
    }
    let mut output = vec![];
    let mut start = 0;
    for end in ends {
        while end - start > 1 << 20 {
            start += 1 << 20;
            output.push(start);
            if output.len() > 4096 {
                return None;
            }
        }
        output.push(end);
        start = end;
    }
    Some(output)
}
