use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use velvetlock_crypto::hex_encode;
use velvetlock_crypto::wire::Frame;

use crate::state::RelayState;
use crate::ws::{websocket_accept_key, TransportWriter, WsReader};

const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;

#[derive(Clone)]
pub struct HttpConfig {
    pub web_dir: PathBuf,
    pub fridge_dir: PathBuf,
    pub spec_dir: PathBuf,
}

pub fn handle_http_or_ws(mut stream: TcpStream, state: Arc<RelayState>, cfg: Arc<HttpConfig>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));

    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    let header_end = loop {
        match stream.read(&mut chunk) {
            Ok(0) => return,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = find_header_end(&buf) {
                    break pos;
                }
                if buf.len() > MAX_HTTP_HEADER_BYTES {
                    let _ = send_text(&mut stream, 431, "Request Header Fields Too Large", "Header too large");
                    return;
                }
            }
            Err(_) => return,
        }
    };

    let header_bytes = &buf[..header_end];
    let leftover = buf[header_end + 4..].to_vec();

    let header_str = match std::str::from_utf8(header_bytes) {
        Ok(s) => s,
        Err(_) => {
            let _ = send_text(&mut stream, 400, "Bad Request", "Invalid UTF-8 headers");
            return;
        }
    };

    let mut lines = header_str.split("\r\n");
    let request_line = match lines.next() {
        Some(l) => l,
        None => return,
    };
    let mut parts = request_line.split_whitespace();
    let method = match parts.next() {
        Some(m) => m,
        None => return,
    };
    let raw_target = match parts.next() {
        Some(t) => t,
        None => return,
    };
    let path = raw_target.split('?').next().unwrap_or("/");

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    // Check WebSocket upgrade on `/ws`
    let is_ws_upgrade = headers
        .get("upgrade")
        .map(|v| v.to_ascii_lowercase().contains("websocket"))
        .unwrap_or(false);

    if path == "/ws" && is_ws_upgrade {
        let ws_key = match headers.get("sec-websocket-key") {
            Some(k) if !k.is_empty() => k,
            _ => {
                let _ = send_text(&mut stream, 400, "Bad Request", "Missing Sec-WebSocket-Key");
                return;
            }
        };
        let accept = websocket_accept_key(ws_key);
        let handshake = format!(
            "HTTP/1.1 101 Switching Protocols\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        if stream.write_all(handshake.as_bytes()).is_err() || stream.flush().is_err() {
            return;
        }

        // Remove short HTTP read timeout for long-lived WebSocket connection
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(None);
        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

        let write_stream = match stream.try_clone() {
            Ok(s) => s,
            Err(_) => return,
        };
        let conn_id = state.alloc_conn_id();
        let writer = Arc::new(Mutex::new(TransportWriter::Ws(write_stream)));
        let mut reader = WsReader::new(stream, leftover);

        while let Ok(Some(payload)) = reader.read_binary_message(&writer) {
            if let Ok(frame) = Frame::decode(&payload) {
                state.handle_frame(conn_id, &writer, frame);
            }
        }
        state.unregister_conn(conn_id);
        return;
    }

    if method == "OPTIONS" {
        let resp = "HTTP/1.1 204 No Content\r\n\
                    Access-Control-Allow-Origin: *\r\n\
                    Access-Control-Allow-Methods: GET, HEAD, OPTIONS\r\n\
                    Cache-Control: no-store\r\n\
                    Content-Length: 0\r\n\
                    Connection: close\r\n\r\n";
        let _ = stream.write_all(resp.as_bytes());
        return;
    }

    if method != "GET" && method != "HEAD" {
        let _ = send_text(&mut stream, 405, "Method Not Allowed", "Method Not Allowed");
        return;
    }
    let head_only = method == "HEAD";

    match path {
        "/health" => {
            let body = format!(
                "{{\"status\":\"ok\",\"relay_pub\":\"{}\",\"zero_logs\":true}}",
                hex_encode(&state.relay_pub())
            );
            let _ = send_response(
                &mut stream,
                200,
                "OK",
                "application/json; charset=utf-8",
                body.as_bytes(),
                head_only,
            );
        }
        "/spec/stickers.json" => {
            let file_path = cfg.spec_dir.join("stickers.json");
            serve_file(&mut stream, &file_path, head_only);
        }
        "/fridge" | "/fridge/" | "/fridge.html" => {
            let file_path = cfg.fridge_dir.join("fridge-ui.html");
            serve_file(&mut stream, &file_path, head_only);
        }
        p if p.starts_with("/fridge/") => {
            let rel = &p["/fridge/".len()..];
            if let Some(target) = safe_join(&cfg.fridge_dir, rel) {
                serve_file(&mut stream, &target, head_only);
            } else {
                let _ = send_text(&mut stream, 403, "Forbidden", "Forbidden");
            }
        }
        "/" => {
            let file_path = cfg.web_dir.join("index.html");
            serve_file(&mut stream, &file_path, head_only);
        }
        other => {
            let rel = other.trim_start_matches('/');
            if let Some(target) = safe_join(&cfg.web_dir, rel) {
                serve_file(&mut stream, &target, head_only);
            } else {
                let _ = send_text(&mut stream, 403, "Forbidden", "Forbidden");
            }
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn safe_join(base: &Path, rel: &str) -> Option<PathBuf> {
    if rel.is_empty() || rel.contains('\\') || rel.contains('\0') {
        return None;
    }
    let mut out = base.to_path_buf();
    for comp in Path::new(rel).components() {
        match comp {
            Component::Normal(part) => out.push(part),
            _ => return None,
        }
    }
    Some(out)
}

fn mime_type_for(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("html") | Some("htm") => "text/html; charset=utf-8",
        Some("js") | Some("mjs") => "application/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("json") => "application/json; charset=utf-8",
        Some("wasm") => "application/wasm",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg") | Some("jpeg") => "image/jpeg",
        Some("ico") => "image/x-icon",
        Some("txt") => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn serve_file(stream: &mut TcpStream, path: &Path, head_only: bool) {
    match fs::read(path) {
        Ok(data) => {
            let mime = mime_type_for(path);
            let _ = send_response(stream, 200, "OK", mime, &data, head_only);
        }
        Err(_) => {
            let _ = send_text(stream, 404, "Not Found", "Not Found");
        }
    }
}

fn send_text(stream: &mut TcpStream, code: u16, reason: &str, body: &str) -> std::io::Result<()> {
    send_response(
        stream,
        code,
        reason,
        "text/plain; charset=utf-8",
        body.as_bytes(),
        false,
    )
}

fn send_response(
    stream: &mut TcpStream,
    code: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
    head_only: bool,
) -> std::io::Result<()> {
    let header = format!(
        "HTTP/1.1 {code} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Cache-Control: no-store\r\n\
         X-Frame-Options: SAMEORIGIN\r\n\
         Referrer-Policy: no-referrer\r\n\
         Access-Control-Allow-Origin: *\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes())?;
    if !head_only {
        stream.write_all(body)?;
    }
    stream.flush()
}
