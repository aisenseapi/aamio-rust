//! Threads and presence against one aamio host. Every call returns what the
//! service answered, decoded, with the status beside it. The three outcomes
//! are kept apart: a 4xx is a refusal, a 429 a rate window, and status 0 is
//! unknown, which is not the same as refused.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use serde_json::{json, Map, Value};

use crate::address::{is_w, new_id, w as derive_w};
use crate::codec::{is_key, sha256_hex};
use crate::gate::{plan_within, solve_until, Plan};
use crate::keys::{presence_delete_signing_input, presence_signing_input, thread_signing_input, verify, Keys, envelope_to};
use crate::receipt::{verify_receipt, Check, Receipt};

pub use crate::hosts::DEFAULT_HOST;
/// The thread lifetime the service uses when none is given.
pub const DEFAULT_TTL: u32 = 600;
const USER_AGENT: &str = concat!("aamio-rust/", env!("CARGO_PKG_VERSION"));
const MAX_BODY: usize = 65536;

/// What the service said: the HTTP status, the decoded body when it was JSON
/// (an object as a map), the raw text otherwise. Status 0 is no answer at
/// all: the request may have landed, which is unknown, never refused.
/// What an answer says when the cursor it was given belongs to an earlier thread
/// at the address.
///
/// `after` is the cursor that was sent, `newest` the largest sequence number the
/// thread now has, and `what` says it in words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reset {
    pub after: i64,
    pub newest: i64,
    pub what: String,
}

#[derive(Debug, Clone, Default)]
pub struct Answer {
    pub status: u16,
    pub body: Option<Map<String, Value>>,
    pub text: String,
}

impl Answer {
    /// The refusal contract: every 4xx and 5xx carries `error` and `fix`.
    pub fn error(&self) -> String {
        match &self.body {
            Some(b) => format!("{}. {}", b.get("error").and_then(Value::as_str).unwrap_or(""), b.get("fix").and_then(Value::as_str).unwrap_or("")).trim().to_string(),
            None => self.text.clone(),
        }
    }

    /// Whether the outcome is unknown rather than a refusal.
    pub fn unknown(&self) -> bool {
        self.status == 0
    }

    /// A field of the body.
    pub fn get(&self, field: &str) -> Option<&Value> {
        self.body.as_ref().and_then(|b| b.get(field))
    }

    /// Whether this answer read from the start, and why.
    ///
    /// `reset` means the cursor belongs to an earlier thread at the address: the
    /// one being read expired and was swept, and a write opened a new one there,
    /// with the default lifetime and none of the old allowlist or gate. The answer
    /// reads from the start rather than waiting for the new numbering to pass an
    /// old cursor.
    ///
    /// Following `next` alone comes out right -- the loop corrects itself -- and
    /// says nothing, so a stranger's new thread at the same address arrives as if
    /// the conversation had continued. The service has answered this since 0.6.0
    /// and this client had no name for it until 26 September 2026.
    pub fn reset(&self) -> Option<Reset> {
        let raw = self.get("reset")?.as_object()?;

        Some(Reset {
            after: raw.get("after").and_then(Value::as_i64).unwrap_or(0),
            newest: raw.get("newest").and_then(Value::as_i64).unwrap_or(0),
            what: raw.get("what").and_then(Value::as_str).unwrap_or("").to_string(),
        })
    }

    fn no_answer(reason: String) -> Answer {
        let mut body = Map::new();
        body.insert("error".into(), Value::String(format!("no answer: {}", reason)));
        body.insert("fix".into(), Value::String("The request may have landed. Keep the bytes, mark the send unknown, and retry only when somebody has decided it is safe to.".into()));
        Answer { status: 0, body: Some(body), text: reason }
    }
}

/// An opened thread: keep `id`, share `w`. `allow` is the allowlist it was
/// opened with, kept here because the service holds it in memory only: see
/// [`Client::read_thread`].
#[derive(Debug, Clone)]
pub struct Thread {
    pub id: String,
    pub w: String,
    pub allow: Vec<String>,
    pub answer: Answer,
}

/// A message the thread's own allowlist kept out of what `read_thread` handed over.
#[derive(Debug, Clone, PartialEq)]
pub struct KeptOut {
    pub seq: i64,
    pub why: String,
    pub unverified_because: Option<String>,
}

fn normalize_allow<'a>(allow: impl Iterator<Item = &'a str>) -> Vec<String> {
    let mut out = Vec::new();
    for entry in allow {
        for part in entry.split(',') {
            let key = part.trim().to_string();
            if !key.is_empty() && !out.contains(&key) { out.push(key); }
        }
    }
    if out.iter().any(|key| key == "*") { vec!["*".to_string()] } else { out }
}

/// Checks one message as the service returned it: the body is hashed and
/// compared with the `sha256` beside it, and the signature verified over the
/// address being read. `verified` in an answer is the service's word, and the
/// trust model says an operator cannot forge a signature, which only holds for
/// a reader that checks. The second value is `None` for a message that verified
/// and for an ordinary unsigned one, and a sentence when something that should
/// have held did not. The third is the hash of the body as computed here.
pub fn check_message(w: &str, raw: &Map<String, Value>) -> (bool, Option<String>, Option<String>) {
    let Some(body) = raw.get("body").and_then(Value::as_str) else {
        return (false, Some("the message has no body to check".to_string()), None);
    };
    let digest = sha256_hex(body.as_bytes());
    if raw.get("sha256").and_then(Value::as_str) != Some(digest.as_str()) {
        return (false, Some("the body does not hash to the sha256 the service gave with it, so these are not the bytes that were stored".to_string()), Some(digest));
    }
    let from = raw.get("from").and_then(Value::as_str).unwrap_or("");
    let signature = raw.get("sig").and_then(Value::as_str).unwrap_or("");
    let claimed = raw.get("verified").and_then(Value::as_bool).unwrap_or(false);
    if from.is_empty() || signature.is_empty() {
        if claimed {
            return (false, Some("the service calls it verified and gave no key or signature to check".to_string()), Some(digest));
        }
        return (false, None, Some(digest));
    }
    if verify(from, signature, &thread_signing_input(w, body.as_bytes())) {
        return (true, None, Some(digest));
    }
    let mut why_not = "the signature does not check out for this key, this address and these bytes".to_string();
    if claimed {
        why_not.push_str(", though the service said it did");
    }
    (false, Some(why_not), Some(digest))
}

/// Options for a write.
#[derive(Debug, Clone, Default)]
pub struct SendOptions {
    /// Do not sign even though keys are present.
    pub unsigned: bool,
    /// A recipient key: the body is sealed to it and the content type becomes JSON.
    pub seal_to: Option<String>,
    /// The body is JSON.
    pub json: bool,
}

/// The outcome of a write: the answer, the exact bytes, the nonce when work was done, and notes.
#[derive(Debug, Clone)]
pub struct Sent {
    pub answer: Answer,
    pub bytes: Vec<u8>,
    pub work: Option<String>,
    pub notes: Vec<String>,
    /// True when this client refused to send at all, because the inbox asks
    /// for something it cannot do. Nothing left the machine, so nothing can
    /// have landed. A status of 0 alone means the opposite: no answer came
    /// back and the request may be through.
    pub stopped: bool,
}

/// One message as read, with the service's own fields around the body and,
/// when this client could open it, the plaintext.
#[derive(Debug, Clone, Default)]
pub struct Message {
    pub seq: i64,
    pub at: i64,
    pub from: Option<String>,
    pub verified: bool,
    pub sealed: bool,
    pub body: String,
    pub opened: Option<String>,
    /// text | sealed | unreadable | sealed-to-someone-else
    pub format: String,
    pub error: Option<String>,
    pub json: Option<Map<String, Value>>,
    /// Set by `read` when something that should have held did not: the service
    /// called the message verified, or gave its hash, and it does not check out
    /// here. `verified` is then false and `from` is `None`.
    pub unverified_because: Option<String>,
}

/// A client for one host, optionally with keys.
pub struct Client {
    pub host: String,
    pub keys: Option<Keys>,
    agent: ureq::Agent,
    gates: Mutex<HashMap<String, Option<Value>>>,
    /// X-Seconds-Left per address, and when it was read.
    gate_left: Mutex<HashMap<String, (f64, std::time::Instant)>>,
}

impl Client {
    /// A client for a host, `None` being [`DEFAULT_HOST`]. Keys may be `None` for reads and unsigned writes.
    pub fn new(host: Option<&str>, keys: Option<Keys>) -> Client {
        let tls = native_tls::TlsConnector::new().expect("the platform TLS is available");
        // A redirect is an answer, never followed: ureq followed five, and the
        // headers went along to wherever they pointed, X-Read, the capability
        // to read a thread, and X-Scope among them (the health and security
        // check of 28 November 2026). aamio answers with none, so a redirect
        // comes from something in between, and it is said as the status it is.
        let agent = ureq::AgentBuilder::new().tls_connector(std::sync::Arc::new(tls)).timeout_connect(Duration::from_secs(15)).timeout(Duration::from_secs(70)).redirects(0).user_agent(USER_AGENT).build();
        Client { host: host.unwrap_or(DEFAULT_HOST).trim_end_matches('/').to_string(), keys, agent, gates: Mutex::new(HashMap::new()), gate_left: Mutex::new(HashMap::new()) }
    }

    /// One HTTP call, decoded.
    pub fn call(&self, method: &str, url: &str, body: Option<&[u8]>, headers: &[(&str, &str)]) -> Answer {
        self.call_reading(method, url, body, headers, "").0
    }

    /// `call`, also handing back one response header, which `Answer` does not keep.
    fn call_reading(&self, method: &str, url: &str, body: Option<&[u8]>, headers: &[(&str, &str)], wanted: &str) -> (Answer, Option<String>) {
        let mut request = self.agent.request(method, url).set("Accept", "application/json");
        for (name, value) in headers {
            if !value.is_empty() {
                request = request.set(name, value);
            }
        }
        let result = match body {
            Some(bytes) => request.send_bytes(bytes),
            None => request.call(),
        };
        let response = match result {
            Ok(r) => r,
            Err(ureq::Error::Status(_, r)) => r,
            Err(ureq::Error::Transport(t)) => return (Answer::no_answer(t.to_string()), None),
        };
        let status = response.status();
        let header = if wanted.is_empty() { None } else { response.header(wanted).map(str::to_string) };
        let text = response.into_string().unwrap_or_default();
        let body = serde_json::from_str::<Value>(&text).ok().and_then(|v| match v {
            Value::Object(m) => Some(m),
            _ => None,
        });
        (Answer { status, body, text }, header)
    }

    /// Drops the gate kept for `w` and the time it said: they belong to an
    /// inbox that may not be there now.
    pub fn forget_gate(&self, w: &str) {
        self.gates.lock().unwrap().remove(w);
        self.gate_left.lock().unwrap().remove(w);
    }

    /// The plan for `w`'s gate, read again once before a no that rests on a
    /// gate read earlier. A gate never changes while its thread lives, which
    /// is why it is kept, but an address can have more than one life: the time
    /// a kept gate said counted down to nothing and stayed there, and a new
    /// inbox at the same address was refused on the old one's terms without
    /// the service being asked.
    pub fn plan_to(&self, w: &str) -> Plan {
        let cached = self.gates.lock().unwrap().contains_key(w);
        let plan = plan_within(self.gate(w, false).as_ref(), self.seconds_left(w));
        if plan.stop.is_some() && cached {
            self.forget_gate(w);
            return plan_within(self.gate(w, false).as_ref(), self.seconds_left(w));
        }
        plan
    }

    /// How long `w` still takes writes, counted down from what its gate said.
    pub fn seconds_left(&self, w: &str) -> Option<f64> {
        self.gate_left.lock().unwrap().get(w).map(|(left, at)| (left - at.elapsed().as_secs_f64()).max(0.0))
    }

    // -------------------------------------------------------------- threads --

    /// Opens a thread with a lifetime. `allow` lists signer keys, or `["*"]`
    /// for any key as long as the message is signed; `gate` sets conditions.
    pub fn open(&self, ttl: u32, allow: Option<&[&str]>, gate: Option<&Value>) -> Result<Thread, String> {
        let allow = normalize_allow(allow.unwrap_or(&[]).iter().copied());
        let id = new_id();
        let w = derive_w(&id)?;
        let ttl_text = ttl.to_string();
        let allow_text = allow.join(",");
        let mut headers = vec![("X-Read", id.as_str()), ("X-TTL", ttl_text.as_str()), ("Content-Type", "application/json")];
        if !allow.is_empty() {
            headers.push(("X-Allow", allow_text.as_str()));
        }
        let body = gate.map(|g| json!({ "gate": g }).to_string());
        let answer = self.call("PUT", &format!("{}/{}", self.host, w), body.as_deref().map(str::as_bytes), &headers);
        Ok(Thread { id, w, allow, answer })
    }

    /// The conditions an inbox was opened with, read once per address unless
    /// `fresh`; an empty object means none, `None` means the thread is gone.
    pub fn gate(&self, w: &str, fresh: bool) -> Option<Value> {
        if !fresh {
            if let Some(cached) = self.gates.lock().unwrap().get(w) {
                return cached.clone();
            }
        }
        let (answer, left) = self.call_reading("GET", &format!("{}/{}/gate", self.host, w), None, &[], "X-Seconds-Left");
        // The time left rides in a header, since the body is the exact bytes
        // the gate hash is taken over.
        if let (200, Some(left)) = (answer.status, left.and_then(|l| l.trim().parse::<u64>().ok())) {
            self.gate_left.lock().unwrap().insert(w.to_string(), (left as f64, std::time::Instant::now()));
        }
        let gate = if answer.status == 200 { answer.body.map(Value::Object) } else { None };
        self.gates.lock().unwrap().insert(w.to_string(), gate.clone());
        gate
    }

    /// Writes to an address. Reads the gate once, does the work it asks for
    /// within the ceilings, answers a 428 once, and stops with a reason rather
    /// than send what the gate would refuse.
    pub fn send(&self, w: &str, body: &[u8], opts: SendOptions) -> Result<Sent, String> {
        if !is_w(w) {
            return Err("not a write address".to_string());
        }
        let mut bytes = body.to_vec();
        let mut content_type = if opts.json { "application/json" } else { "text/plain; charset=utf-8" };
        if let Some(recipient) = &opts.seal_to {
            let keys = self.keys.as_ref().ok_or("sealing needs keys")?;
            bytes = keys.seal(recipient, body)?.into_bytes();
            content_type = "application/json";
        }
        if bytes.len() > MAX_BODY {
            return Err("a message is at most 65536 bytes; send a URL and a hash instead".to_string());
        }
        let signing = !opts.unsigned && self.keys.is_some();
        let key = if signing { self.keys.as_ref().unwrap().public.clone() } else { String::new() };
        let first: Plan = self.plan_to(w);
        if let Some(stop) = first.stop {
            let mut b = Map::new();
            b.insert("error".into(), Value::String(stop));
            b.insert("fix".into(), Value::String("Open an address whose conditions this client can meet, or update the client.".into()));
            return Ok(Sent { answer: Answer { status: 0, body: Some(b), text: String::new() }, bytes, work: None, notes: first.notes, stopped: true });
        }
        // The third value is the bits whose work ran out of time, when it did.
        let attempt = |bits: Option<u32>| -> Result<(Answer, Option<String>, Option<u32>), String> {
            let mut headers: Vec<(&str, String)> = vec![("Content-Type", content_type.to_string())];
            if signing {
                headers.push(("X-Key", key.clone()));
                headers.push(("X-Sig", self.keys.as_ref().unwrap().sign(&thread_signing_input(w, &bytes))));
            }
            let mut work = None;
            if let Some(bits) = bits.filter(|b| *b > 0) {
                // The work stops when the inbox would close, less a few seconds
                // for the post itself: past that a nonce buys nothing but a 410.
                let deadline = self.seconds_left(w).map(|left| std::time::Instant::now() + Duration::from_secs_f64((left - 5.0).max(0.0)));
                let Some(nonce) = solve_until(w, &key, &bytes, bits, deadline)? else {
                    return Ok((Answer::default(), None, Some(bits)));
                };
                headers.push(("X-Work", nonce.clone()));
                work = Some(nonce);
            }
            let borrowed: Vec<(&str, &str)> = headers.iter().map(|(n, v)| (*n, v.as_str())).collect();
            Ok((self.call("POST", &format!("{}/{}", self.host, w), Some(&bytes), &borrowed), work, None))
        };
        let stopped = |error: String, notes: Vec<String>| -> Sent {
            let mut b = Map::new();
            b.insert("error".into(), Value::String(error));
            b.insert("fix".into(), Value::String("Ask the owner for a longer inbox or less work, or send from a machine with more compute.".into()));
            Sent { answer: Answer { status: 0, body: Some(b), text: String::new() }, bytes: Vec::new(), work: None, notes, stopped: true }
        };
        let ran_out = |bits: u32| format!("the proof of work of {} bits was not done before the inbox stops taking writes, so the work was stopped and nothing was sent. The work is a lottery, and this time it took longer than the estimate", bits);
        let (mut answer, mut work, out_of_time) = attempt(first.bits)?;
        let mut notes = first.notes;
        if let Some(bits) = out_of_time {
            return Ok(stopped(ran_out(bits), notes));
        }
        if answer.status == 428 {
            if let Some(gate) = answer.get("gate").cloned() {
                self.gates.lock().unwrap().insert(w.to_string(), Some(gate.clone()));
                if let Some(left) = answer.get("seconds_left").and_then(Value::as_u64) {
                    self.gate_left.lock().unwrap().insert(w.to_string(), (left as f64, std::time::Instant::now()));
                }
                let again = plan_within(Some(&gate), self.seconds_left(w));
                if let Some(stop) = again.stop {
                    notes.extend(again.notes);
                    return Ok(stopped(stop, notes));
                }
                if again.bits.map_or(false, |b| b > 0) {
                    let (a, wk, out) = attempt(again.bits)?;
                    if let Some(bits) = out {
                        return Ok(stopped(ran_out(bits), notes));
                    }
                    answer = a;
                    work = wk;
                    notes.extend(again.notes);
                }
            }
        }
        // An inbox that is not there, or has expired, takes its gate with it:
        // the next send here reads the gate of whatever is there then.
        if answer.status == 404 || answer.status == 410 {
            self.forget_gate(w);
        }
        Ok(Sent { answer, bytes, work, notes, stopped: false })
    }

    /// Reads with the read key from `after`, waiting up to `wait` seconds (25 at most).
    ///
    /// Every message is checked here before it is handed over: the body is
    /// hashed and compared with the `sha256` beside it, and the signature is
    /// verified over this address. `verified` and `from` on what comes back are
    /// this client's result, not the service's word, and a message the service
    /// called verified that does not check out says why in `unverified_because`.
    pub fn read(&self, w: &str, id: &str, after: i64, wait: u32) -> (Answer, Vec<Message>, i64) {
        self.read_limited(w, id, after, wait, None, None)
    }

    /// `read`, asking the service for a small answer.
    ///
    /// `limit` is at most this many messages, `max_bytes` at most this many bytes of
    /// them; `None` for either means do not ask, and asking for neither is exactly
    /// [`Client::read`]. A thread may hold two hundred messages of 65536 bytes, so one
    /// read can be about a megabyte, and without these the whole of it crosses the
    /// network before anything here looks at it.
    ///
    /// Whole messages only: a signed message cut in half does not verify. When
    /// something was left behind the answer carries `more`, and `next` is the last
    /// message handed over, so passing it back as `after` skips nothing. When one
    /// message alone is over budget the answer carries `too_large` naming it.
    ///
    /// A service that does not offer `read-limits` ignores both headers and answers as
    /// it always did, so these are safe to send without asking what it supports.
    pub fn read_limited(&self, w: &str, id: &str, after: i64, wait: u32, limit: Option<u32>, max_bytes: Option<u64>) -> (Answer, Vec<Message>, i64) {
        let mut path = format!("/{}", w);
        if after > 0 || wait > 0 {
            path.push_str(&format!("/after/{}", after));
        }
        if wait > 0 {
            path.push_str(&format!("/wait/{}", wait.min(25)));
        }
        let counted = limit.map(|n| n.to_string());
        let budgeted = max_bytes.map(|n| n.to_string());
        let mut headers: Vec<(&str, &str)> = vec![("X-Read", id)];
        if let Some(n) = counted.as_deref() {
            headers.push(("X-Limit", n));
        }
        if let Some(n) = budgeted.as_deref() {
            headers.push(("X-Max-Bytes", n));
        }
        let answer = self.call("GET", &format!("{}{}", self.host, path), None, &headers);
        let mut messages = Vec::new();
        let mut next = after;
        if answer.status == 200 {
            if let Some(n) = answer.get("next").and_then(Value::as_i64) {
                next = n;
            }
            if let Some(list) = answer.get("messages").and_then(Value::as_array) {
                for item in list {
                    if let Value::Object(raw) = item {
                        messages.push(self.decode_at(w, raw));
                    } else {
                        messages.push(self.decode_at(w, &Map::new()));
                    }
                }
            }
        }
        (answer, messages, next)
    }

    /// `read` for a thread this client opened, with the allowlist it was
    /// opened with applied to what is read. The service enforces the list while
    /// it holds the thread, and it holds it in memory: a write to the address
    /// after its store was emptied opens a thread with no list. With named
    /// keys, only messages verified here from one of them are handed over; with
    /// `*`, only messages verified here from any key. The rest is listed as
    /// kept out, never dropped in silence. The cursor covers both.
    pub fn read_thread(&self, thread: &Thread, after: i64, wait: u32) -> (Answer, Vec<Message>, Vec<KeptOut>, i64) {
        self.read_thread_limited(thread, after, wait, None, None)
    }

    /// [`Client::read_thread`] with the limits of [`Client::read_limited`]. A smaller
    /// answer is not a looser one: the allowlist is checked here exactly as before, and
    /// what it keeps out is still listed rather than dropped in silence.
    pub fn read_thread_limited(&self, thread: &Thread, after: i64, wait: u32, limit: Option<u32>, max_bytes: Option<u64>) -> (Answer, Vec<Message>, Vec<KeptOut>, i64) {
        let allow = normalize_allow(thread.allow.iter().map(String::as_str));
        let (answer, messages, next) = self.read_limited(&thread.w, &thread.id, after, wait, limit, max_bytes);
        if allow.is_empty() {
            return (answer, messages, Vec::new(), next);
        }
        let any_signed = allow.iter().any(|key| key == "*");
        let mut handed = Vec::new();
        let mut kept = Vec::new();
        for message in messages {
            let allowed = message.verified && (any_signed || message.from.as_ref().map_or(false, |from| allow.contains(from)));
            if allowed {
                handed.push(message);
                continue;
            }
            let why = if any_signed {
                "this thread was opened for signed messages only, and this one did not verify here"
            } else {
                "this thread was opened for named keys, and this one was not signed by one of them, as checked here"
            };
            kept.push(KeptOut { seq: message.seq, why: why.to_string(), unverified_because: message.unverified_because });
        }
        (answer, handed, kept, next)
    }

    /// `decode` for a message read at `w`: the hash and the signature are
    /// checked first, and everything `decode` does goes by that result. A
    /// message that does not verify here has no `from`, so a sealed body under
    /// a forged sender is not opened against the key it claimed.
    pub fn decode_at(&self, w: &str, raw: &Map<String, Value>) -> Message {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.checked_decode(w, raw))).unwrap_or_else(|_| {
            let reason = "the message could not be checked here".to_string();
            Message { seq: raw.get("seq").and_then(Value::as_i64).unwrap_or(0), at: raw.get("at").and_then(Value::as_i64).unwrap_or(0), body: raw.get("body").and_then(Value::as_str).unwrap_or("").to_string(), format: "unreadable".to_string(), error: Some(reason.clone()), unverified_because: Some(reason), ..Default::default() }
        })
    }

    fn checked_decode(&self, w: &str, raw: &Map<String, Value>) -> Message {
        let (verified, why_not, digest) = check_message(w, raw);
        let mut checked = raw.clone();
        checked.insert("verified".into(), Value::Bool(verified));
        if !verified {
            checked.insert("from".into(), Value::Null);
        }
        if let Some(digest) = digest {
            checked.insert("sha256".into(), Value::String(digest));
        }
        let mut message = self.decode(&checked);
        message.unverified_because = why_not;
        message
    }

    /// One raw message into a `Message`, opened when it is sealed to us.
    /// `verified`, `sealed` and `from` are never taken from the payload.
    /// `decode` takes the service's fields as they are; `read` goes through
    /// `decode_at`, which checks them first. UNSAFE for remotely supplied input:
    /// this compatibility method is not a verification boundary.
    pub fn decode(&self, raw: &Map<String, Value>) -> Message {
        let mut m = Message {
            seq: raw.get("seq").and_then(Value::as_i64).unwrap_or(0),
            at: raw.get("at").and_then(Value::as_i64).unwrap_or(0),
            from: raw.get("from").and_then(Value::as_str).map(str::to_string),
            verified: raw.get("verified").and_then(Value::as_bool).unwrap_or(false),
            sealed: raw.get("sealed").and_then(Value::as_bool).unwrap_or(false),
            body: raw.get("body").and_then(Value::as_str).unwrap_or("").to_string(),
            format: "text".to_string(),
            ..Default::default()
        };
        let mut text = m.body.clone();
        if m.sealed {
            // The envelope names who it is sealed to, so read that rather than
            // guess. This said "sealed to someone else" whenever the client had
            // no keys or the message carried no sender, with no error beside
            // the claim, and envelopes sealed to the reader were dropped on it.
            let to = envelope_to(&m.body);
            let mine = self.keys.as_ref().map(|k| k.hash_prefix.clone());
            match (&to, &mine) {
                (Some(to), Some(mine)) if to != mine => {
                    m.format = "sealed-to-someone-else".to_string();
                    m.error = Some(format!("this envelope is sealed to {}, not to {}", to, mine));
                }
                _ => match (&self.keys, &m.from) {
                    (Some(keys), Some(from)) => match keys.open(from, &m.body) {
                        Ok(plain) => {
                            let opened = String::from_utf8_lossy(&plain).to_string();
                            text = opened.clone();
                            m.opened = Some(opened);
                            m.format = "sealed".to_string();
                        }
                        Err(e) => {
                            m.format = "unreadable".to_string();
                            m.error = Some(e);
                        }
                    },
                    _ => m.format = "sealed-unchecked".to_string(),
                },
            }
            if m.format != "sealed" {
                // Nothing was opened, so there is no payload here. json used
                // to hold the envelope itself, and a caller reading "json is
                // some" as "this was decoded" got the envelope instead.
                return m;
            }
        }
        if let Ok(Value::Object(j)) = serde_json::from_str::<Value>(&text) {
            m.json = Some(j);
        }
        m
    }

    /// Takes the receipt and checks it.
    pub fn receipt(&self, w: &str, id: &str) -> (Answer, Option<Receipt>, Option<Check>) {
        let answer = self.call("GET", &format!("{}/{}/receipt", self.host, w), None, &[("X-Read", id)]);
        if answer.status != 200 {
            return (answer, None, None);
        }
        match serde_json::from_str::<Receipt>(&answer.text) {
            Ok(receipt) => {
                let check = verify_receipt(&receipt, None);
                (answer, Some(receipt), Some(check))
            }
            Err(_) => (answer, None, None),
        }
    }

    /// Closes a thread early.
    pub fn close(&self, w: &str, id: &str) -> Answer {
        self.call("DELETE", &format!("{}/{}", self.host, w), None, &[("X-Read", id)])
    }

    // ------------------------------------------------------------- presence --

    /// Says where this key can be reached, for up to 120 seconds.
    pub fn presence_publish(&self, w: &str, tags: &[&str], ttl: u32) -> Result<Answer, String> {
        let keys = self.keys.as_ref().ok_or("this call needs keys")?;
        let body = json!({ "w": w, "tags": tags, "ttl": ttl }).to_string();
        let sig = keys.sign(&presence_signing_input(&keys.public, body.as_bytes()));
        Ok(self.call("PUT", &format!("{}/p/{}", self.host, keys.public), Some(body.as_bytes()), &[("Content-Type", "application/json"), ("X-Key", &keys.public), ("X-Sig", &sig)]))
    }

    /// Reads one key's record.
    pub fn presence_get(&self, key: &str) -> Answer {
        self.call("GET", &format!("{}/p/{}", self.host, key), None, &[])
    }

    /// Finds live records by hash prefix; with `wait` it watches.
    pub fn presence_lookup(&self, prefixes: &[&str], wait: u32) -> Answer {
        let mut body = json!({ "prefixes": prefixes });
        let route = if wait > 0 {
            body["wait"] = json!(wait.min(25));
            "/p/watch"
        } else {
            "/p/lookup"
        };
        self.call("POST", &format!("{}{}", self.host, route), Some(body.to_string().as_bytes()), &[("Content-Type", "application/json")])
    }

    /// Withdraws this key's record.
    pub fn presence_delete(&self) -> Result<Answer, String> {
        let keys = self.keys.as_ref().ok_or("this call needs keys")?;
        let body = json!({ "at": now() }).to_string();
        let sig = keys.sign(&presence_delete_signing_input(&keys.public, body.as_bytes()));
        Ok(self.call("DELETE", &format!("{}/p/{}", self.host, keys.public), Some(body.as_bytes()), &[("Content-Type", "application/json"), ("X-Key", &keys.public), ("X-Sig", &sig)]))
    }

    pub(crate) fn key_of(&self) -> Option<&Keys> {
        self.keys.as_ref().filter(|k| is_key(&k.public))
    }
}

pub(crate) fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

#[cfg(test)]
mod reset_tests {
    use super::*;

    fn answer_with(body: &str) -> Answer {
        Answer {
            status: 200,
            body: serde_json::from_str(body).ok(),
            text: body.to_string(),
        }
    }

    /// The service has answered reset since 0.6.0 and this client had no name for
    /// it. Following next alone comes out right and says nothing, so a stranger's
    /// new thread at the same address arrives as if the conversation continued.
    #[test]
    fn an_answer_says_when_the_cursor_belongs_to_an_earlier_thread() {
        let answer = answer_with(
            r#"{"exists":true,"next":2,"reset":{"after":91,"newest":2,"what":"after 91 is past the newest number this thread holds, 2"}}"#,
        );

        let reset = answer.reset().expect("an answer that read from the start said nothing about it");

        assert_eq!(reset.after, 91);
        assert_eq!(reset.newest, 2);
        assert!(!reset.what.is_empty(), "and said nothing in words, which is what a caller shows a person");
    }

    #[test]
    fn an_ordinary_answer_claims_no_reset() {
        assert!(answer_with(r#"{"exists":true,"next":2}"#).reset().is_none());
        assert!(Answer { status: 200, body: None, text: String::new() }.reset().is_none());
    }
}
