//! Minimal HTTP/2 (h2c, prior-knowledge) client over a Unix socket.
//!
//! `lanternd` (radiance IPC) only speaks unencrypted HTTP/2 on
//! `/var/run/lantern/lanternd.sock`. This module implements just enough of
//! RFC 7540 for one request/response per connection (GET/POST + JSON body),
//! using only the standard library so both `vpn-core` and the privileged
//! `linux-daemon` can share it.

#![allow(dead_code)]

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const FRAME_DATA: u8 = 0x00;
const FRAME_HEADERS: u8 = 0x01;
const FRAME_RST_STREAM: u8 = 0x03;
const FRAME_SETTINGS: u8 = 0x04;
const FRAME_PING: u8 = 0x06;
const FRAME_GOAWAY: u8 = 0x07;
const FRAME_CONTINUATION: u8 = 0x09;

const FLAG_END_STREAM: u8 = 0x01;
const FLAG_ACK: u8 = 0x01;
const FLAG_END_HEADERS: u8 = 0x04;

const MAX_FRAME: usize = 16 * 1024;
const WINDOW: u32 = 8 * 1024 * 1024;

fn write_frame(
    stream: &mut UnixStream,
    typ: u8,
    flags: u8,
    sid: u32,
    payload: &[u8],
) -> std::io::Result<()> {
    let len = payload.len();
    let hdr = [
        ((len >> 16) & 0xff) as u8,
        ((len >> 8) & 0xff) as u8,
        (len & 0xff) as u8,
        typ,
        flags,
        ((sid >> 24) & 0x7f) as u8,
        ((sid >> 16) & 0xff) as u8,
        ((sid >> 8) & 0xff) as u8,
        (sid & 0xff) as u8,
    ];
    stream.write_all(&hdr)?;
    if !payload.is_empty() {
        stream.write_all(payload)?;
    }
    Ok(())
}

fn read_frame(stream: &mut UnixStream) -> Result<(u8, u8, u32, Vec<u8>), String> {
    let mut hdr = [0u8; 9];
    stream
        .read_exact(&mut hdr)
        .map_err(|e| format!("h2 read frame header: {e}"))?;
    let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
    let typ = hdr[3];
    let flags = hdr[4];
    let sid = u32::from_be_bytes([hdr[5] & 0x7f, hdr[6], hdr[7], hdr[8]]);
    let mut payload = vec![0u8; len];
    if len > 0 {
        stream
            .read_exact(&mut payload)
            .map_err(|e| format!("h2 read frame payload: {e}"))?;
    }
    Ok((typ, flags, sid, payload))
}

fn put_varint(out: &mut Vec<u8>, mut value: usize, prefix_bits: u8, prefix_mask: u8) {
    let max = (1usize << prefix_bits) - 1;
    if value < max {
        out.push(prefix_mask | value as u8);
        return;
    }
    out.push(prefix_mask | max as u8);
    value -= max;
    while value >= 128 {
        out.push(((value & 0x7f) | 0x80) as u8);
        value >>= 7;
    }
    out.push(value as u8);
}

fn put_string(out: &mut Vec<u8>, s: &str) {
    // Literal string, no Huffman encoding (H bit = 0).
    put_varint(out, s.len(), 7, 0x00);
    out.extend_from_slice(s.as_bytes());
}

fn put_literal_header(out: &mut Vec<u8>, name: &str, value: &str) {
    // Literal header field without indexing, new name (0000 0000).
    out.push(0x00);
    put_string(out, name);
    put_string(out, value);
}

/// Perform one h2c request against a Unix socket and return the response body.
/// `timeout_secs` applies to socket reads (use a long timeout for /vpn/connect,
/// which only answers once the tunnel is up or has failed).
pub fn request(
    socket: &str,
    method: &str,
    path: &str,
    body: Option<&str>,
    timeout_secs: u64,
) -> Result<String, String> {
    let mut stream = UnixStream::connect(socket)
        .map_err(|e| format!("lanternd socket unreachable at {socket}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(timeout_secs.max(1))));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

    stream
        .write_all(PREFACE)
        .map_err(|e| format!("h2 preface: {e}"))?;

    // SETTINGS: INITIAL_WINDOW_SIZE = 8 MiB (per-stream window for responses).
    let mut settings = Vec::with_capacity(6);
    settings.extend_from_slice(&[0x00, 0x04]);
    settings.extend_from_slice(&WINDOW.to_be_bytes());
    write_frame(&mut stream, FRAME_SETTINGS, 0, 0, &settings)
        .map_err(|e| format!("h2 settings: {e}"))?;

    // WINDOW_UPDATE on stream 0: connection window is 65535 by default.
    write_frame(&mut stream, 0x08, 0, 0, &WINDOW.to_be_bytes())
        .map_err(|e| format!("h2 window update: {e}"))?;

    let mut headers = Vec::new();
    put_literal_header(&mut headers, ":method", method);
    put_literal_header(&mut headers, ":scheme", "http");
    put_literal_header(&mut headers, ":authority", "localhost");
    put_literal_header(&mut headers, ":path", path);
    if body.is_some() {
        put_literal_header(&mut headers, "content-type", "application/json");
    }
    let flags = if body.is_none() {
        FLAG_END_HEADERS | FLAG_END_STREAM
    } else {
        FLAG_END_HEADERS
    };
    write_frame(&mut stream, FRAME_HEADERS, flags, 1, &headers)
        .map_err(|e| format!("h2 headers: {e}"))?;

    if let Some(b) = body {
        let bytes = b.as_bytes();
        if bytes.is_empty() {
            write_frame(&mut stream, FRAME_DATA, FLAG_END_STREAM, 1, &[])
                .map_err(|e| format!("h2 body: {e}"))?;
        } else {
            let mut offset = 0;
            while offset < bytes.len() {
                let end = (offset + MAX_FRAME).min(bytes.len());
                let last = end == bytes.len();
                write_frame(
                    &mut stream,
                    FRAME_DATA,
                    if last { FLAG_END_STREAM } else { 0 },
                    1,
                    &bytes[offset..end],
                )
                .map_err(|e| format!("h2 body: {e}"))?;
                offset = end;
            }
        }
    }

    let mut response = Vec::new();
    loop {
        let (typ, rflags, sid, payload) = read_frame(&mut stream)?;
        match typ {
            FRAME_SETTINGS => {
                if sid == 0 && (rflags & FLAG_ACK) == 0 {
                    let _ = write_frame(&mut stream, FRAME_SETTINGS, FLAG_ACK, 0, &[]);
                }
            }
            FRAME_PING => {
                if (rflags & FLAG_ACK) == 0 {
                    let _ = write_frame(&mut stream, FRAME_PING, FLAG_ACK, 0, &payload);
                }
            }
            FRAME_HEADERS => {
                if sid == 1 && (rflags & FLAG_END_STREAM) != 0 {
                    break;
                }
            }
            FRAME_CONTINUATION => {}
            FRAME_DATA => {
                if sid == 1 {
                    if !payload.is_empty() {
                        response.extend_from_slice(&payload);
                    }
                    if (rflags & FLAG_END_STREAM) != 0 {
                        break;
                    }
                }
            }
            FRAME_RST_STREAM => {
                if sid == 1 {
                    let code = payload
                        .get(..4)
                        .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
                        .unwrap_or(0);
                    return Err(format!("h2 stream reset by lanternd (code {code})"));
                }
            }
            FRAME_GOAWAY => {
                let debug = if payload.len() > 8 {
                    String::from_utf8_lossy(&payload[8..]).to_string()
                } else {
                    String::new()
                };
                if response.is_empty() {
                    return Err(format!("h2 goaway from lanternd: {debug}"));
                }
                break;
            }
            _ => {}
        }
    }
    Ok(String::from_utf8_lossy(&response).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mock_server_roundtrip_when_configured() {
        let Ok(sock) = std::env::var("LANTERN_H2_TEST_SOCK") else {
            return;
        };
        let out = request(&sock, "GET", "/vpn/status", None, 5).unwrap();
        assert!(out.contains("connected"), "got: {out}");
        let out = request(
            &sock,
            "POST",
            "/echo",
            Some(r#"{"hello":"world"}"#),
            5,
        )
        .unwrap();
        assert!(out.contains("world"), "got: {out}");
        let out = request(&sock, "GET", "/big", None, 5).unwrap();
        assert_eq!(out.len(), 200_000);
    }
}
