#![cfg(not(target_family = "wasm"))]

use aamio::local_status::{read, read_at};
use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

struct Home(PathBuf);

impl Home {
    fn new() -> Home {
        let path =
            std::env::temp_dir().join(format!("aamio-status-{:032x}", rand::random::<u128>()));
        fs::create_dir(&path).unwrap();
        Home(path)
    }

    fn snapshot(&self) -> PathBuf {
        self.0.join("local-status.json")
    }

    /// A home with a whole version 1 snapshot in it, as an owner would leave it.
    fn with(owner: &str, observed: u64, steady: u64) -> Home {
        let home = Home::new();
        fs::write(home.snapshot(), snapshot(owner, observed, steady)).unwrap();
        home
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.snapshot());
        let _ = fs::remove_dir(self.snapshot());
        let _ = fs::remove_dir(&self.0);
    }
}

fn snapshot(owner: &str, observed: u64, steady: u64) -> String {
    json!({"version":1,"generation":"f00d10c0de451234","sequence":1,"observed_at":observed,
        "steady_s":steady,"valid_for_s":30,"owner":owner,"listeners":{"board":"off","lan":"off"},
        "presence":"off","pokes":null,"outbox":null,"transports":null,"carry":null,"wake":null})
    .to_string()
}

fn unreadable() -> Value {
    json!({"state":"unknown","reason":"unreadable"})
}

fn no_snapshot() -> Value {
    json!({"state":"unknown","reason":"no_snapshot"})
}

fn vectors() -> Value {
    serde_json::from_str(include_str!("../testdata/local_status_vectors.json")).unwrap()
}

/// The corpus gives some clocks with a fraction. The reader takes whole
/// seconds, and the contract says which: the floor.
fn whole_seconds(clock: &Value) -> u64 {
    clock
        .as_u64()
        .unwrap_or_else(|| clock.as_f64().unwrap().floor() as u64)
}

#[test]
fn shared_reader_vectors_168() {
    let vectors = vectors();
    assert_eq!(vectors["format"], "aamio-local-status-vectors/1");
    let cases = vectors["reader"].as_array().unwrap();
    assert_eq!(cases.len(), 168);
    let mut ran = 0;
    for case in cases {
        let home = Home::new();
        let mut bytes = if case["missing"] == true {
            None
        } else if let Some(hex) = case["input_hex"].as_str() {
            Some(hex::decode(hex).unwrap())
        } else {
            Some(case["input_utf8"].as_str().unwrap().as_bytes().to_vec())
        };
        if let Some(data) = &mut bytes {
            if let Some(n) = case["pad_to_bytes"].as_u64() {
                assert!(n as usize >= data.len());
                data.resize(n as usize, b' ');
            }
            fs::write(home.snapshot(), data).unwrap();
        }
        let actual = read_at(
            &home.0,
            whole_seconds(&case["wall_s"]),
            whole_seconds(&case["steady_s"]),
        );
        let expected: Value =
            serde_json::from_str(case["expected_utf8"].as_str().unwrap()).unwrap();
        assert_eq!(actual, expected, "{}", case["id"]);
        assert_eq!(
            fs::read_dir(&home.0).unwrap().count(),
            usize::from(bytes.is_some())
        );
        if let Some(data) = bytes {
            assert_eq!(fs::read(home.snapshot()).unwrap(), data);
        }
        ran += 1;
    }
    assert_eq!(ran, 168);
}

#[test]
fn no_home_creation_or_directory_read() {
    let home = Home::new();
    let absent = home.0.join("missing");
    assert_eq!(read(&absent), no_snapshot());
    assert!(!absent.exists());
    fs::create_dir(home.snapshot()).unwrap();
    assert_eq!(read(&home.0), unreadable());
}

// What is missing and what is unreadable, as the contract tells them apart
// (a review of 14 December 2026). A home that is itself a file has no
// directory on the way to the name: no snapshot, on every system. On Linux
// it used to be unreadable.
#[test]
fn a_home_that_is_a_file_has_no_snapshot() {
    let home = Home::with("stopped", 1800000000, 87000);
    assert_eq!(read(home.snapshot()), no_snapshot());
    assert_eq!(read_at(home.snapshot(), 1800000000, 87000), no_snapshot());
    assert_eq!(read(&home.0)["state"], "stopped");
}

// A count has no minus sign: -0 is no more a count than -1 (a review of 14
// December 2026). -0 used to be read as 0, by a pass over the bytes that
// rewrote it before the document was parsed.
#[test]
fn a_number_with_a_minus_sign_is_no_count() {
    let home = Home::new();
    let vectors = vectors();
    let case = vectors["reader"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["id"] == "v1_current")
        .unwrap();
    let raw = case["input_utf8"].as_str().unwrap();
    let sample = |number: &str| {
        fs::write(
            home.snapshot(),
            raw.replace("\"sequence\":4", &format!("\"sequence\":{number}")),
        )
        .unwrap();
        read_at(
            &home.0,
            case["wall_s"].as_u64().unwrap(),
            case["steady_s"].as_u64().unwrap(),
        )
    };
    assert_eq!(sample("0")["sequence"], 0);
    assert_eq!(sample("0")["state"], "current");
    for token in [
        "-0", "-1", "-4", "-0.0", "-0e0", "-00", "1e-0", "\"-0\"", "0.00001e-999", "- 0", "--0",
        "4-0",
    ] {
        assert_eq!(sample(token), unreadable(), "{token}");
    }
    let nested = raw.replace("\"live\":3", "\"live\":-0");
    assert_ne!(nested, raw);
    fs::write(home.snapshot(), nested).unwrap();
    assert_eq!(read_at(&home.0, 1800000000, 87000), unreadable());
}

// The file does not choose how deep the reader's stack goes (a review of 14
// December 2026). The format has three levels of objects, and a fourth is
// refused where it opens. Before, 127 nested objects in four kilobytes took
// a quarter of a megabyte of stack, and on a thread with less the process
// ended instead of reading unreadable. This thread has 64 kilobytes.
#[test]
fn deep_nesting_is_unreadable_on_a_small_stack() {
    let valid = snapshot("running", 1800000000, 87000);
    let inputs = [
        format!("{}0{}", "{\"a\":".repeat(127), "}".repeat(127)),
        "{\"a\":".repeat(800),
        valid.replace(
            "\"pokes\":null",
            &format!("\"pokes\":{}1{}", "{\"live\":".repeat(126), "}".repeat(126)),
        ),
        format!("{}{}", "[".repeat(2000), "]".repeat(2000)),
        valid.replace(
            "\"carry\":null",
            "\"carry\":{\"awaiting_receipt\":{\"unknown\":{\"unknown\":{}}},\"unknown\":0}",
        ),
    ];
    // The homes are made here, so that the small stack holds the reader alone.
    let mut homes = Vec::new();
    for input in inputs.iter().chain([&valid]) {
        // Small enough to be parsed: none is refused for its size.
        assert!(input.len() <= 4096);
        let home = Home::new();
        fs::write(home.snapshot(), input).unwrap();
        homes.push(home);
    }
    let paths: Vec<PathBuf> = homes.iter().map(|home| home.0.clone()).collect();
    let readings = std::thread::Builder::new()
        .stack_size(64 * 1024)
        .spawn(move || {
            let mut readings = Vec::new();
            for path in &paths {
                readings.push(read_at(path, 1800000000, 87000));
            }
            readings
        })
        .unwrap()
        .join()
        .expect("the reader's thread ended");
    assert_eq!(readings.len(), 6);
    for reading in &readings[..5] {
        assert_eq!(*reading, unreadable());
    }
    // And the same thread reads a good snapshot.
    assert_eq!(readings[5]["state"], "current");
}

// A link at the name is not followed, wherever it points: to a good
// snapshot or to nothing. A home that is reached through a link is a home
// like any other.
#[cfg(any(unix, windows))]
#[test]
fn a_link_at_the_name_is_unreadable() {
    #[cfg(unix)]
    use std::os::unix::fs::{symlink as link_file, symlink as link_dir};
    #[cfg(windows)]
    use std::os::windows::fs::{symlink_dir as link_dir, symlink_file as link_file};

    let real = Home::with("stopped", 1800000000, 87000);
    for target in [real.snapshot(), real.0.join("not-there")] {
        let home = Home::new();
        if let Err(e) = link_file(&target, home.snapshot()) {
            eprintln!("skipped: no symbolic link can be made here ({e})");
            return;
        }
        assert_eq!(read(&home.0), unreadable(), "{}", target.display());
    }
    let parent = Home::new();
    let linked = parent.0.join("linked-home");
    link_dir(&real.0, &linked).unwrap();
    assert_eq!(read(&linked)["state"], "stopped");
    let _ = fs::remove_file(&linked);
    let _ = fs::remove_dir(&linked);
}

// A pipe at the name is unreadable, and the reader does not wait for
// someone to write to it.
#[cfg(unix)]
#[test]
fn a_pipe_at_the_name_is_unreadable_at_once() {
    let home = Home::new();
    let made = std::process::Command::new("mkfifo")
        .arg(home.snapshot())
        .status();
    if !made.map(|status| status.success()).unwrap_or(false) {
        eprintln!("skipped: mkfifo made no pipe in {}", home.0.display());
        return;
    }
    let (tell, told) = std::sync::mpsc::channel();
    let path = home.0.clone();
    std::thread::spawn(move || tell.send(read(&path)));
    let reading = told
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("the reader waits on a pipe");
    assert_eq!(reading, unreadable());
}

// A home on this machine is read however it is spelled, and a home spelled
// as a network path is refused before anything is opened (a review of 14
// December 2026). \??\UNC\host\share\home used to be read over the network.
#[cfg(windows)]
#[test]
fn homes_by_their_spelling() {
    let home = Home::with("stopped", 1800000000, 87000);
    let plain = home.0.to_str().unwrap().to_owned();
    let verbatim = fs::canonicalize(&home.0).unwrap();
    assert!(verbatim.to_str().unwrap().starts_with(r"\\?\"));
    for local in [
        plain.clone(),
        plain.replace('\\', "/"),
        verbatim.to_str().unwrap().to_owned(),
        format!(r"\??\{plain}"),
        format!(r"\\.\{plain}"),
        format!(r"{plain}\"),
        plain.replacen(r":\", "://", 1).replace('\\', "/"),
    ] {
        assert_eq!(read(&local)["state"], "stopped", "{local}");
    }
    // 127.0.0.1 and a share that is not there: were one of these let
    // through, it would be asked for on this machine and answer as missing.
    for foreign in [
        r"\\127.0.0.1\aamio-no-such-share\home",
        "//127.0.0.1/aamio-no-such-share/home",
        r"\\?\UNC\127.0.0.1\aamio-no-such-share\home",
        r"\\.\UNC\127.0.0.1\aamio-no-such-share\home",
        r"\??\UNC\127.0.0.1\aamio-no-such-share\home",
        r"\??\unc\127.0.0.1\aamio-no-such-share\home",
        "//?/UNC/127.0.0.1/aamio-no-such-share/home",
        r"\\.\pipe\aamio-no-such-pipe",
        r"\??\pipe\aamio-no-such-pipe",
        r"\\.\NUL",
    ] {
        assert_eq!(read(foreign), unreadable(), "{foreign}");
    }
}

// Every spelling of a path that the system takes is read: //home is /home.
#[cfg(unix)]
#[test]
fn homes_by_their_spelling() {
    let home = Home::with("stopped", 1800000000, 87000);
    let plain = home.0.to_str().unwrap().to_owned();
    assert!(plain.starts_with('/'));
    for spelled in [plain.clone(), format!("/{plain}"), format!("{plain}/"), format!("{plain}//.")] {
        assert_eq!(read(&spelled)["state"], "stopped", "{spelled}");
    }
    // An address is no path: nothing is there by that name, and nothing is fetched.
    assert_eq!(read("https://example.invalid"), no_snapshot());
}

/// The system's own steady clock, asked without the reader's code.
#[cfg(windows)]
fn system_steady_s() -> u64 {
    #[link(name = "kernel32")]
    extern "system" {
        fn QueryPerformanceFrequency(value: *mut i64) -> i32;
        fn QueryPerformanceCounter(value: *mut i64) -> i32;
    }
    let (mut frequency, mut ticks) = (0i64, 0i64);
    // SAFETY: each call writes one 64-bit integer through a valid pointer.
    let ok = unsafe {
        QueryPerformanceFrequency(&mut frequency) != 0 && QueryPerformanceCounter(&mut ticks) != 0
    };
    assert!(ok && frequency > 0);
    (ticks / frequency) as u64
}

/// The name of a Python's monotonic clock and what an owner on it would
/// write as steady_s, where there is a Python.
fn python_steady_s() -> Result<(String, u64), String> {
    let script = "import time; print(time.get_clock_info('monotonic').implementation); print(int(time.monotonic()))";
    let mut why = String::from("no Python on the path");
    for name in ["python3", "python"] {
        match std::process::Command::new(name).args(["-c", script]).output() {
            Ok(out) if out.status.success() => {
                let text = String::from_utf8_lossy(&out.stdout).into_owned();
                let mut words = text.split_whitespace();
                if let (Some(clock), Some(Ok(seconds))) =
                    (words.next(), words.next().map(str::parse::<u64>))
                {
                    return Ok((clock.to_owned(), seconds));
                }
                why = format!("{name} named no clock");
            }
            Ok(out) => why = format!("{name} ended with {}", out.status),
            Err(e) => why = format!("{name}: {e}"),
        }
    }
    Err(why)
}

// The steady clock is the one the contract names for this system: not this
// process's own, not the wall clock, and not absent. No test read a running
// owner's snapshot by the real clocks before (a review of 14 December
// 2026), so a reader with any of the three passed them all. This one stamps
// a snapshot with the system's own clock, and with a Python's where there is
// one, since Python is what an owner runs on.
#[test]
fn the_steady_clock_is_the_named_one() {
    let home = Home::new();
    let stamp = |steady: u64| {
        let wall = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        fs::write(home.snapshot(), snapshot("running", wall, steady)).unwrap();
        read(&home.0)
    };
    let named = if cfg!(windows) {
        "QueryPerformanceCounter"
    } else if cfg!(all(target_os = "linux", target_pointer_width = "64")) {
        "CLOCK_MONOTONIC"
    } else {
        // No steady clock is named for this system: counts are withheld.
        assert_eq!(stamp(0)["reason"], "clock_changed");
        return;
    };
    #[cfg(windows)]
    assert_eq!(stamp(system_steady_s())["state"], "current", "{named}");
    match python_steady_s() {
        Ok((clock, seconds)) if clock.contains(named) => {
            assert_eq!(stamp(seconds)["state"], "current", "a Python owner's {clock}");
        }
        Ok((clock, _)) => {
            eprintln!("skipped the comparison with Python: its monotonic clock is {clock}, not {named}")
        }
        Err(why) => eprintln!("skipped the comparison with Python: {why}"),
    }
}
