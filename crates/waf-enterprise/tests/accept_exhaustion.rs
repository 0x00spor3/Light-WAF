// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! `waf-enterprise` out of file descriptors, with a connection waiting on each of its three
//! listeners (proxy, metrics, health): none may spin on the failing `accept`, and a SIGTERM must
//! still drain and exit. Linux only: it reads the CPU time of the child from /proc.
#![cfg(target_os = "linux")]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// Open files the child may have, soft and hard (it raises the first to the second).
const NOFILE: usize = 96;

struct Waf(Child);

impl Drop for Waf {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A keep-alive backend: 200 to everything, after 1 s for `/slow`.
fn backend() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            std::thread::spawn(move || {
                let (mut head, mut byte) = (Vec::new(), [0u8; 1]);
                while matches!(stream.read(&mut byte), Ok(1)) {
                    head.push(byte[0]);
                    if head.ends_with(b"\r\n\r\n") {
                        if head.starts_with(b"GET /slow") {
                            std::thread::sleep(Duration::from_secs(1));
                        }
                        head.clear();
                        if stream.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok").is_err() {
                            return;
                        }
                    }
                }
            });
        }
    });
    addr
}

fn free_port() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap()
}

/// Sends a GET and tells whether the first bytes of the answer are a 200.
fn get(stream: &mut TcpStream, path: &str, wait: Duration) -> bool {
    stream.set_read_timeout(Some(wait)).unwrap();
    let mut buf = [0u8; 4096];
    stream.write_all(format!("GET {path} HTTP/1.1\r\nhost: x\r\n\r\n").as_bytes()).is_ok()
        && stream.read(&mut buf).is_ok_and(|n| buf[..n].starts_with(b"HTTP/1.1 200"))
}

/// CPU time used so far by `pid`, user and system, in clock ticks (100 a second).
fn cpu_ticks(pid: u32) -> u64 {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    // Fields 14 and 15; the name (field 2) may hold spaces, so count after its closing bracket.
    let fields: Vec<&str> = stat.rsplit_once(')').unwrap().1.split_whitespace().collect();
    fields[11].parse::<u64>().unwrap() + fields[12].parse::<u64>().unwrap()
}

#[test]
fn out_of_descriptors_no_listener_spins_and_sigterm_drains() {
    let (listen, metrics, health) = (free_port(), free_port(), free_port());
    let tmp = std::env::temp_dir();
    let config = tmp.join(format!("waf-ent-accept-{}.toml", std::process::id()));
    let log = tmp.join(format!("waf-ent-accept-{}.log", std::process::id()));
    std::fs::write(
        &config,
        format!(
            "[proxy]\nlisten = \"{listen}\"\nbackend = \"http://{}\"\n[waf]\nmode = \"blocking\"\n\
             [metrics]\nenabled = true\nlisten = \"{metrics}\"\n",
            backend()
        ),
    )
    .unwrap();
    // `exec`: the pid of the child is the WAF's own.
    let mut waf = Waf(
        Command::new("sh")
            .args(["-c", &format!("ulimit -n {NOFILE}; exec \"$0\" --config \"$1\"")])
            .arg(env!("CARGO_BIN_EXE_waf-enterprise"))
            .arg(&config)
            .env("WAF_HEALTH_LISTEN", health.to_string())
            .env("RUST_LOG", "info")
            .stdout(Stdio::from(std::fs::File::create(&log).unwrap()))
            .spawn()
            .unwrap(),
    );
    let pid = waf.0.id();

    let start = Instant::now();
    let up = |addr, path| TcpStream::connect(addr).is_ok_and(|mut s| get(&mut s, path, Duration::from_secs(2)));
    while !(up(listen, "/") && up(metrics, "/metrics") && up(health, "/healthz")) {
        assert!(start.elapsed() < Duration::from_secs(30), "not started");
        std::thread::sleep(Duration::from_millis(50));
    }
    let mut open = TcpStream::connect(listen).unwrap();
    assert!(get(&mut open, "/", Duration::from_secs(5)));

    let _silent: Vec<_> = (0..NOFILE + 20).map_while(|_| TcpStream::connect(listen).ok()).collect();
    std::thread::sleep(Duration::from_millis(500));
    assert!(waf.0.try_wait().unwrap().is_none(), "the process exited when it ran out of descriptors");
    // One connection in the queue of each of the other two: their `accept` fails too.
    let _waiting = [TcpStream::connect(metrics).unwrap(), TcpStream::connect(health).unwrap()];
    std::thread::sleep(Duration::from_millis(500));

    let before = cpu_ticks(pid);
    std::thread::sleep(Duration::from_secs(2));
    let used = cpu_ticks(pid) - before;
    let text = std::fs::read_to_string(&log).unwrap();
    for listener in ["proxy", "metrics", "health"] {
        assert!(
            text.lines().any(|l| l.contains("cannot accept connections") && l.contains(&format!("\"listener\":\"{listener}\""))),
            "the {listener} listener did not fail, the test proves nothing:\n{text}"
        );
    }
    // A single listener that spins uses a whole CPU: 200 ticks in 2 s.
    assert!(used < 40, "{used} ticks of CPU in 2 s with nothing to do");

    // SIGTERM in the middle of a request, still out of descriptors: the request is answered, the
    // silent connections do not hold the process.
    let slow = std::thread::spawn(move || get(&mut open, "/slow", Duration::from_secs(5)));
    std::thread::sleep(Duration::from_millis(300));
    assert!(Command::new("sh").args(["-c", &format!("kill -TERM {pid}")]).status().unwrap().success());
    let asked = Instant::now();
    let status = loop {
        if let Some(status) = waf.0.try_wait().unwrap() {
            break status;
        }
        assert!(asked.elapsed() < Duration::from_secs(10), "still running 10 s after SIGTERM");
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(slow.join().unwrap(), "the request in flight was not answered");
    assert!(status.success(), "{status}");
    let _ = std::fs::remove_file(&config);
    let _ = std::fs::remove_file(&log);
}
