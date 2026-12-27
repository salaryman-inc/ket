//! Content-Length framed JSON-RPC 2.0 LSP stdio transport.

use serde_json::Value;
use std::io::{self, BufRead, Read, Write};

/// Maximum accepted LSP JSON-RPC payload size (32 MiB).
pub(crate) const MAX_MESSAGE_BYTES: usize = 32 * 1024 * 1024;
/// Maximum accepted byte length of a single LSP header line (8 KiB).
pub(crate) const MAX_HEADER_LINE_BYTES: usize = 8 * 1024;
/// Maximum accepted total byte length of an LSP header block (64 KiB).
pub(crate) const MAX_HEADER_BLOCK_BYTES: usize = 64 * 1024;
/// Maximum accepted number of header lines per LSP frame.
pub(crate) const MAX_HEADER_LINES: usize = 64;

const INITIAL_BODY_CAPACITY: usize = 64 * 1024;

fn read_bounded_header_line(reader: &mut impl BufRead, buf: &mut Vec<u8>) -> io::Result<usize> {
    buf.clear();
    let limit = (MAX_HEADER_LINE_BYTES + 1) as u64;
    let n = reader.by_ref().take(limit).read_until(b'\n', buf)?;
    if n > MAX_HEADER_LINE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("LSP header line exceeds maximum allowed {MAX_HEADER_LINE_BYTES} bytes"),
        ));
    }
    Ok(n)
}

fn parse_content_length(raw_value: &str) -> io::Result<usize> {
    let trimmed = raw_value.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Invalid Content-Length header value: {trimmed:?}"),
        ));
    }
    let parsed = trimmed.parse::<u64>().map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Invalid Content-Length: {e}"),
        )
    })?;
    if parsed > MAX_MESSAGE_BYTES as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "LSP Content-Length {parsed} exceeds maximum allowed {MAX_MESSAGE_BYTES} bytes"
            ),
        ));
    }
    usize::try_from(parsed).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "LSP Content-Length {parsed} exceeds maximum allowed {MAX_MESSAGE_BYTES} bytes"
            ),
        )
    })
}

/// Read a single `Content-Length:` framed JSON-RPC message. Returns `Ok(None)` on clean EOF.
pub(crate) fn read_message(reader: &mut impl BufRead) -> io::Result<Option<Value>> {
    let mut content_length: Option<usize> = None;
    let mut header_buf = Vec::new();
    let mut saw_any = false;
    let mut total_header_bytes = 0usize;
    let mut header_lines = 0usize;

    loop {
        let n = read_bounded_header_line(reader, &mut header_buf)?;
        if n == 0 {
            if !saw_any {
                return Ok(None);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "Unexpected EOF while reading LSP headers",
            ));
        }
        saw_any = true;
        if !header_buf.ends_with(b"\n") {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "Unexpected EOF before end of LSP header line",
            ));
        }
        total_header_bytes = total_header_bytes.saturating_add(n);
        header_lines += 1;
        if total_header_bytes > MAX_HEADER_BLOCK_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("LSP header block exceeds maximum allowed {MAX_HEADER_BLOCK_BYTES} bytes"),
            ));
        }
        if header_lines > MAX_HEADER_LINES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("LSP header block exceeds maximum allowed {MAX_HEADER_LINES} lines"),
            ));
        }

        let header_line = std::str::from_utf8(&header_buf).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Invalid UTF-8 in LSP header: {e}"),
            )
        })?;
        let trimmed = header_line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if trimmed.bytes().any(|b| b.is_ascii_control()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Control character in LSP header",
            ));
        }
        let Some((name, value)) = trimmed.split_once(':') else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Malformed LSP header line: missing ':'",
            ));
        };
        let name = name.trim();
        if name.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Malformed LSP header line: empty header name",
            ));
        }
        if name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Duplicate Content-Length header",
                ));
            }
            content_length = Some(parse_content_length(value)?);
        }
    }

    let len = content_length.ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "Missing Content-Length header")
    })?;
    if len > MAX_MESSAGE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("LSP Content-Length {len} exceeds maximum allowed {MAX_MESSAGE_BYTES} bytes"),
        ));
    }

    let mut buf = Vec::with_capacity(len.min(INITIAL_BODY_CAPACITY));
    reader.by_ref().take(len as u64).read_to_end(&mut buf)?;
    if buf.len() != len {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!(
                "Unexpected EOF reading LSP body: expected {len} bytes, got {}",
                buf.len()
            ),
        ));
    }
    let msg: Value = serde_json::from_slice(&buf).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Invalid JSON-RPC payload: {e}"),
        )
    })?;
    Ok(Some(msg))
}

/// Write a single `Content-Length:` framed JSON-RPC message and flush.
pub(crate) fn write_message(writer: &mut impl Write, message: &Value) -> io::Result<()> {
    let body = serde_json::to_vec(message)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    write!(writer, "Content-Length: {}\r\n\r\n", body.len())?;
    writer.write_all(&body)?;
    writer.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::io::Cursor;

    #[test]
    fn round_trips_content_length_framed_messages() {
        let mut wire = Vec::new();
        let msg = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}});
        write_message(&mut wire, &msg).unwrap();
        let mut cursor = Cursor::new(wire);
        let decoded = read_message(&mut cursor).unwrap().unwrap();
        assert_eq!(decoded, msg);
        assert!(read_message(&mut cursor).unwrap().is_none());
    }

    #[test]
    fn rejects_content_length_above_32_mib_cap_without_allocating() {
        for bad_len in [
            (MAX_MESSAGE_BYTES + 1).to_string(),
            (usize::MAX).to_string(),
            "999999999999999999999999999999".to_string(),
        ] {
            let frame = format!("Content-Length: {bad_len}\r\n\r\n{{}}");
            let mut cursor = Cursor::new(frame.into_bytes());
            let err = read_message(&mut cursor).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData, "len={bad_len}");
        }
    }

    #[test]
    fn rejects_malformed_and_duplicate_content_length_headers() {
        for bad_frame in [
            "Content-Length: -1\r\n\r\n{}",
            "Content-Length: +2\r\n\r\n{}",
            "Content-Length: abc\r\n\r\n{}",
            "Content-Length: \r\n\r\n{}",
            "Content-Length: 2\r\nContent-Length: 2\r\n\r\n{}",
            "NoColonHeader\r\nContent-Length: 2\r\n\r\n{}",
            ": empty-name\r\nContent-Length: 2\r\n\r\n{}",
            "Content-Type: application/vscode-jsonrpc\r\n\r\n{}",
        ] {
            let mut cursor = Cursor::new(bad_frame.as_bytes());
            let err = read_message(&mut cursor).unwrap_err();
            assert_eq!(
                err.kind(),
                io::ErrorKind::InvalidData,
                "frame={bad_frame:?}"
            );
        }
    }

    #[test]
    fn rejects_oversized_header_line_without_oom() {
        let huge = "X-Huge: ".to_string() + &"a".repeat(MAX_HEADER_LINE_BYTES * 2) + "\r\n\r\n";
        let mut cursor = Cursor::new(huge.into_bytes());
        let err = read_message(&mut cursor).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("header line exceeds"), "{err}");
    }

    #[test]
    fn rejects_oversized_header_line_without_newline() {
        let huge = vec![b'a'; MAX_HEADER_LINE_BYTES + 64];
        let mut cursor = Cursor::new(huge);
        let err = read_message(&mut cursor).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("header line exceeds"), "{err}");
    }

    #[test]
    fn rejects_too_many_header_lines_and_oversized_header_block() {
        use std::fmt::Write as _;

        let mut many_lines = String::new();
        for i in 0..=MAX_HEADER_LINES {
            let _ = write!(many_lines, "X-H-{i}: v\r\n");
        }
        many_lines.push_str("Content-Length: 2\r\n\r\n{}");
        let mut cursor = Cursor::new(many_lines.into_bytes());
        let err = read_message(&mut cursor).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("header block exceeds"), "{err}");

        let mut big_block = String::new();
        let line_val = "x".repeat(4000);
        for i in 0..20 {
            let _ = write!(big_block, "X-Pad-{i}: {line_val}\r\n");
        }
        big_block.push_str("Content-Length: 2\r\n\r\n{}");
        let mut cursor = Cursor::new(big_block.into_bytes());
        let err = read_message(&mut cursor).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("header block exceeds"), "{err}");
    }

    #[test]
    fn rejects_truncated_body_within_cap_without_preallocating_full_cap() {
        let frame = format!("Content-Length: {MAX_MESSAGE_BYTES}\r\n\r\n{{");
        let mut cursor = Cursor::new(frame.into_bytes());
        let err = read_message(&mut cursor).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }
}
