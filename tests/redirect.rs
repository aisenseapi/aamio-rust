//! A redirect is an answer and is never followed (the health and security check
//! of 28 November 2026). ureq followed five and sent the headers along, X-Read,
//! the capability to read a thread, and X-Scope among them, to wherever the
//! answer pointed. Two servers on this machine: one answers every request with
//! a redirect, the other is where it points and writes down every request that
//! reaches it. Nothing beyond 127.0.0.1.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread;

use aamio::*;

/// What a server saw of each request: its first line and the X-Read header.
type Seen = Arc<Mutex<Vec<(String, Option<String>)>>>;

/// A server that answers every request with `status` and `extra` headers, and writes down what it saw.
fn serve(status: &'static str, extra: String, body: &'static str) -> (String, Seen) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let seen: Seen = Arc::new(Mutex::new(Vec::new()));
    let kept = seen.clone();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = match stream {
                Ok(s) => s,
                Err(_) => break,
            };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            if reader.read_line(&mut line).is_err() || line.is_empty() {
                continue;
            }
            let mut length = 0usize;
            let mut read = None;
            loop {
                let mut header = String::new();
                if reader.read_line(&mut header).is_err() || header.trim().is_empty() {
                    break;
                }
                let lower = header.to_ascii_lowercase();
                if let Some(value) = lower.strip_prefix("content-length:") {
                    length = value.trim().parse().unwrap_or(0);
                }
                if lower.starts_with("x-read:") {
                    read = Some(header[7..].trim().to_string());
                }
            }
            if length > 0 {
                let mut sink = vec![0u8; length];
                let _ = reader.read_exact(&mut sink);
            }
            kept.lock().unwrap().push((line.trim().to_string(), read));
            let answer = format!("HTTP/1.1 {}\r\n{}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", status, extra, body.len(), body);
            let _ = stream.write_all(answer.as_bytes());
        }
    });
    (base, seen)
}

#[test]
fn a_redirect_is_an_answer_and_nothing_goes_where_it_points() {
    for status in ["301 Moved Permanently", "302 Found", "303 See Other", "307 Temporary Redirect", "308 Permanent Redirect"] {
        for method in ["GET", "POST"] {
            let (elsewhere, seen_elsewhere) = serve("200 OK", String::new(), r#"{"messages":[]}"#);
            let (base, seen_here) = serve(status, format!("Location: {}/abcdefghijklmnopqrst?after=0\r\n", elsewhere), r#"{"error":"moved"}"#);
            let client = Client::new(Some(&base), None);
            let body: Option<&[u8]> = if method == "POST" { Some(br#"{"hello":true}"#) } else { None };
            let answer = client.call(method, &format!("{}/abcdefghijklmnopqrst?after=0", base), body, &[("X-Read", "a-read-key-for-the-test-only"), ("X-Scope", "a-scope-key-for-the-test-only")]);
            let code: u16 = status[..3].parse().unwrap();
            assert_eq!(answer.status, code, "{} {}: the redirect is the answer, as the service gave it: {}", method, status, answer.text);
            assert_eq!(seen_here.lock().unwrap().len(), 1, "{} {}: one request, to the host this client was given", method, status);
            assert!(seen_elsewhere.lock().unwrap().is_empty(), "{} {}: nothing reached where the redirect pointed: {:?}", method, status, seen_elsewhere.lock().unwrap());
        }
    }
}

#[test]
fn an_answer_that_is_no_redirect_comes_as_before() {
    let (base, seen) = serve("200 OK", String::new(), r#"{"messages":[]}"#);
    let client = Client::new(Some(&base), None);
    let answer = client.call("GET", &format!("{}/abcdefghijklmnopqrst?after=0", base), None, &[("X-Read", "a-read-key-for-the-test-only")]);
    assert_eq!(answer.status, 200);
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0], ("GET /abcdefghijklmnopqrst?after=0 HTTP/1.1".to_string(), Some("a-read-key-for-the-test-only".to_string())));
}
