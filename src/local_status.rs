//! Read a private local-status.json observation from an explicit local home.
//! The file is unsigned. Never use it to authorise work or prove delivery.

use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, Visitor};
use serde_json::{json, Map, Value};
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_BYTES: usize = 4096;
const MAX_COUNT: u64 = (1 << 53) - 1;
const VALID_FOR: u64 = 30;
// The snapshot, sends, one medium: no object lies deeper than that.
const MAX_DEPTH: u8 = 3;
const GROUPS: [(&str, [&str; 2]); 5] = [
    ("pokes", ["live", "unanswered"]),
    ("outbox", ["pending", "unknown"]),
    ("transports", ["up", "down"]),
    ("carry", ["awaiting_receipt", "unknown"]),
    ("wake", ["active", "uncertain"]),
];
const MEDIA: [&str; 9] = [
    "lan",
    "tcp",
    "serial",
    "bt",
    "ble",
    "sim-radio",
    "earshot",
    "qrcast",
    "other",
];
const SEND_FIELDS: [&str; 6] = [
    "confirmed",
    "queued",
    "handed_over",
    "unknown",
    "bytes",
    "confirmed_ms",
];

/// Read a v1 or v2 snapshot without creating or locking the home.
/// The steady clock is the one the contract names: on Windows the performance
/// counter over its frequency, on 64-bit Linux CLOCK_MONOTONIC. Elsewhere a
/// running owner reads as unknown/clock_changed. See read_at.
pub fn read(home: impl AsRef<Path>) -> Value {
    read_with(home.as_ref(), || {
        Some((
            SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs(),
            monotonic_s()?,
        ))
    })
}

/// Read with explicit Unix seconds and monotonic seconds. Both clocks must
/// share the writer's origins. A process-relative timer is unsuitable.
pub fn read_at(home: impl AsRef<Path>, wall_s: u64, steady_s: u64) -> Value {
    read_with(home.as_ref(), || Some((wall_s, steady_s)))
}

fn read_with(home: &Path, clocks: impl FnOnce() -> Option<(u64, u64)>) -> Value {
    let unreadable = || json!({"state":"unknown","reason":"unreadable"});
    // A home spelled as a network path is refused here, before anything is
    // opened: the reader never goes to the network for it.
    if home.as_os_str().is_empty() || foreign_home(home) {
        return unreadable();
    }
    let path = home.join("local-status.json");
    let bytes = match open_snapshot(&path) {
        Ok(data) => data,
        // The name is not there, or a directory on the way to it is not. A
        // home that is itself a file is the second (a review of 14 December
        // 2026): no snapshot on every system, where Linux said unreadable.
        Err(e) if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory) => {
            return json!({"state":"unknown","reason":"no_snapshot"});
        }
        Err(_) => return unreadable(),
    };
    if bytes.len() > MAX_BYTES {
        return unreadable();
    }
    let mut document = serde_json::Deserializer::from_slice(&bytes);
    let parsed = Strict(MAX_DEPTH)
        .deserialize(&mut document)
        .and_then(|v| document.end().map(|()| v));
    let mut row = match parsed {
        Ok(v) if valid(&v) => v,
        _ => return unreadable(),
    };

    let mut header = json!({
        "observed_at": row["observed_at"],
        "generation": row["generation"],
        "sequence": row["sequence"],
    });
    if row["owner"] == "stopped" {
        header["state"] = json!("stopped");
        return header;
    }
    let ages = clocks().and_then(|(wall, steady)| {
        Some((
            wall.checked_sub(row["observed_at"].as_u64()?)?,
            steady.checked_sub(row["steady_s"].as_u64()?)?,
        ))
    });
    let reason = match ages {
        Some((a, b)) if a.abs_diff(b) <= 2 => {
            if a < VALID_FOR && b < VALID_FOR {
                row["state"] = json!("current");
                return row;
            }
            "stale"
        }
        _ => "clock_changed",
    };
    header["state"] = json!("unknown");
    header["reason"] = json!(reason);
    header
}

/// A home that is spelled as a network path, or as a device that is no disk,
/// told from its spelling alone. A drive letter that is mapped to a share
/// looks like any other and is not told apart here. Before a review of 14
/// December 2026 the first component of the path was asked instead, which
/// let \??\UNC\host\share through to the network.
#[cfg(windows)]
fn foreign_home(home: &Path) -> bool {
    let path = home.to_string_lossy().replace('/', "\\");
    for prefix in ["\\\\?\\", "\\\\.\\", "\\??\\"] {
        if let Some(rest) = path.strip_prefix(prefix) {
            // Under these, a drive letter and a volume by its GUID are disks
            // of this machine. UNC\host\share is a network path spelled the
            // long way, and pipe\, NUL and the rest are no homes.
            let rest = rest.as_bytes();
            let letter = rest.len() >= 2
                && rest[0].is_ascii_alphabetic()
                && rest[1] == b':'
                && (rest.len() == 2 || rest[2] == b'\\');
            let volume = rest.len() >= 7 && rest[..7].eq_ignore_ascii_case(b"Volume{");
            return !letter && !volume;
        }
    }
    path.starts_with("\\\\")
}

/// No spelling of a path names another machine here: //home is /home.
#[cfg(not(windows))]
fn foreign_home(_: &Path) -> bool {
    false
}

fn open_snapshot(path: &Path) -> io::Result<Vec<u8>> {
    fn attempt(path: &Path) -> io::Result<Vec<u8>> {
        // What is at the name is looked at first, so that a device or a pipe
        // is never opened at all.
        if !fs::symlink_metadata(path)?.is_file() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut data = Vec::new();
        open_checked(path)?
            .take(MAX_BYTES as u64 + 1)
            .read_to_end(&mut data)?;
        Ok(data)
    }
    #[cfg(windows)]
    {
        // A replacing writer may briefly prevent an open on Windows.
        for _ in 0..5 {
            match attempt(path) {
                Err(e) if matches!(e.raw_os_error(), Some(5 | 32 | 33)) => {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                result => return result,
            }
        }
    }
    attempt(path)
}

/// Open the name itself and answer for what was opened: a regular file, or
/// an error. The name may have changed since it was looked at, so the open
/// follows no link and waits for no pipe, and the open file is asked what it
/// is (a review of 14 December 2026: only the name was asked before).
fn open_checked(path: &Path) -> io::Result<File> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(file)
}

fn counters(v: &Value, names: &[&str], max: u64) -> bool {
    v.as_object().is_some_and(|obj| obj.len() == names.len())
        && names
            .iter()
            .all(|&k| v[k].as_u64().is_some_and(|n| n <= max))
}

fn valid(v: &Value) -> bool {
    let Some(obj) = v.as_object() else {
        return false;
    };
    let fields = match v["version"].as_u64() {
        Some(1) => 14,
        Some(2) => {
            let Some(sends) = v["sends"].as_object() else {
                return false;
            };
            if sends.is_empty()
                || !sends.iter().all(|(medium, numbers)| {
                    MEDIA.contains(&medium.as_str())
                        && counters(numbers, &SEND_FIELDS, i64::MAX as u64)
                })
            {
                return false;
            }
            15
        }
        _ => return false,
    };
    let listeners = &v["listeners"];
    obj.len() == fields
        && v["generation"].as_str().is_some_and(|s| {
            s.len() == 16 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
        && ["sequence", "observed_at", "steady_s"]
            .iter()
            .all(|&k| v[k].as_u64().is_some_and(|n| n <= MAX_COUNT))
        && v["valid_for_s"].as_u64() == Some(VALID_FOR)
        && matches!(v["owner"].as_str(), Some("running" | "stopped"))
        && matches!(
            v["presence"].as_str(),
            Some("off" | "published" | "failed" | "unknown")
        )
        && listeners.as_object().is_some_and(|o| o.len() == 2)
        && matches!(
            listeners["board"].as_str(),
            Some("off" | "listening" | "retrying")
        )
        && matches!(listeners["lan"].as_str(), Some("off" | "requested"))
        && GROUPS.iter().all(|(group, keys)| {
            obj.get(*group)
                .is_some_and(|g| g.is_null() || g == "error" || counters(g, keys, MAX_COUNT))
        })
}

// Plain Value deserialization silently replaces duplicate fields. Check each
// decoded key before insertion. Only objects, strings, unsigned integers and
// null occur in this format, so all other token types fail by default: an
// array, true, a decimal, and every number with a minus sign, -0 as much as
// -1 (a review of 14 December 2026; -0 used to be rewritten to 0 first).
//
// The number it carries is how many more levels of objects may open. The
// format has three, and without the count the file chose how deep the
// reader's stack went: 127 nested objects in four kilobytes took a quarter
// of a megabyte of it, and a thread with less ended the whole process.
struct Strict(u8);

impl<'de> DeserializeSeed<'de> for Strict {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        struct Fields(u8);
        impl<'de> Visitor<'de> for Fields {
            type Value = Value;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a status field")
            }
            fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
                Ok(Value::Null)
            }
            fn visit_str<E: de::Error>(self, s: &str) -> Result<Value, E> {
                Ok(Value::from(s))
            }
            fn visit_u64<E: de::Error>(self, n: u64) -> Result<Value, E> {
                Ok(Value::from(n))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
                let Some(deeper) = self.0.checked_sub(1) else {
                    return Err(de::Error::custom("nested too deeply"));
                };
                let mut obj = Map::new();
                while let Some(k) = map.next_key::<String>()? {
                    if obj.contains_key(&k) {
                        return Err(de::Error::custom("duplicate field"));
                    }
                    let v = map.next_value_seed(Strict(deeper))?;
                    obj.insert(k, v);
                }
                Ok(Value::Object(obj))
            }
        }
        d.deserialize_any(Fields(self.0))
    }
}

#[cfg(windows)]
fn monotonic_s() -> Option<u64> {
    #[link(name = "kernel32")]
    extern "system" {
        fn QueryPerformanceFrequency(value: *mut i64) -> i32;
        fn QueryPerformanceCounter(value: *mut i64) -> i32;
    }
    let (mut frequency, mut ticks) = (0, 0);
    // SAFETY: LARGE_INTEGER is a signed 64-bit integer. Each pointer is
    // writable and aligned for the call. Neither function retains it.
    let ok = unsafe {
        QueryPerformanceFrequency(&mut frequency) != 0 && QueryPerformanceCounter(&mut ticks) != 0
    };
    (ok && frequency > 0 && ticks >= 0).then(|| (ticks / frequency) as u64)
}

#[cfg(all(target_os = "linux", target_pointer_width = "64"))]
fn monotonic_s() -> Option<u64> {
    #[repr(C)]
    struct Timespec {
        seconds: i64,
        nanoseconds: i64,
    }
    extern "C" {
        fn clock_gettime(id: i32, result: *mut Timespec) -> i32;
    }
    const CLOCK_MONOTONIC: i32 = 1;
    let mut t = Timespec {
        seconds: 0,
        nanoseconds: 0,
    };
    // SAFETY: Linux LP64 timespec has two signed 64-bit fields. The caller
    // owns a valid, aligned output buffer for the duration of clock_gettime.
    let result = unsafe { clock_gettime(CLOCK_MONOTONIC, &mut t) };
    (result == 0 && t.seconds >= 0).then_some(t.seconds as u64)
}

#[cfg(not(any(windows, all(target_os = "linux", target_pointer_width = "64"))))]
fn monotonic_s() -> Option<u64> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    // A home on this machine is read however it is spelled, and a home
    // spelled as a network path is told by its spelling, with nothing opened
    // (a review of 14 December 2026).
    #[cfg(windows)]
    #[test]
    fn a_network_home_is_told_by_its_spelling() {
        for local in [
            r"C:\home",
            "C:",
            "home",
            r".\home",
            r"\home",
            "C://home",
            r"\\?\C:\home",
            r"\\?\c:",
            r"\\.\C:\home",
            r"\??\C:\home",
            "//?/C:/home",
            r"\\?\Volume{12345678-1234-1234-1234-123456789abc}\home",
        ] {
            assert!(!foreign_home(Path::new(local)), "{local}");
        }
        for foreign in [
            r"\\host\share\home",
            "//host/share/home",
            r"\/host\share\home",
            r"\\?\UNC\host\share\home",
            r"\\?\unc\host\share\home",
            r"\\.\UNC\host\share\home",
            r"\??\UNC\host\share\home",
            "//?/UNC/host/share/home",
            r"\\?\GLOBALROOT\Device\Mup\host\share\home",
            r"\\.\pipe\name",
            r"\\?\pipe\name",
            r"\??\pipe\name",
            r"\\.\NUL",
            r"\??\NUL",
            r"\\.\PhysicalDrive0",
            r"\\?\C",
            r"\\?\CC:\home",
        ] {
            assert!(foreign_home(Path::new(foreign)), "{foreign}");
        }
    }

    // The open answers for what it opened, for the moment when the name has
    // changed since it was looked at: a link is not followed, and a pipe is
    // neither waited for nor taken for a file.
    #[cfg(any(unix, windows))]
    #[test]
    fn the_open_follows_no_link_and_waits_for_no_pipe() {
        #[cfg(unix)]
        use std::os::unix::fs::symlink as link_file;
        #[cfg(windows)]
        use std::os::windows::fs::symlink_file as link_file;

        let folder =
            std::env::temp_dir().join(format!("aamio-status-open-{:032x}", rand::random::<u128>()));
        fs::create_dir(&folder).unwrap();
        let (file, link, pipe) = (folder.join("file"), folder.join("link"), folder.join("pipe"));
        fs::write(&file, b"{}").unwrap();
        assert!(open_checked(&file).is_ok());
        match link_file(&file, &link) {
            Ok(()) => assert!(open_checked(&link).is_err(), "a link was followed"),
            Err(e) => eprintln!("skipped the link: none can be made here ({e})"),
        }
        #[cfg(unix)]
        {
            let made = std::process::Command::new("mkfifo").arg(&pipe).status();
            if made.map(|status| status.success()).unwrap_or(false) {
                let (tell, told) = std::sync::mpsc::channel();
                let waiting = pipe.clone();
                std::thread::spawn(move || tell.send(open_checked(&waiting).is_err()));
                let refused = told
                    .recv_timeout(std::time::Duration::from_secs(5))
                    .expect("the open waits on a pipe");
                assert!(refused, "a pipe was taken for a file");
            } else {
                eprintln!("skipped the pipe: mkfifo made none in {}", folder.display());
            }
        }
        for path in [&file, &link, &pipe] {
            let _ = fs::remove_file(path);
        }
        let _ = fs::remove_dir(&folder);
    }
}
