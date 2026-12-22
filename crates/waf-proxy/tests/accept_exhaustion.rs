// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! The `waf` process out of file descriptors: it must stay up, keep serving the connections it
//! has, and accept again once descriptors are free. It runs as a child, because the limit is per
//! process. Unix only: Windows has no such limit. `waf-enterprise/tests/accept_exhaustion.rs`
//! covers the CPU used meanwhile, the health listener and the shutdown.
#![cfg(unix)]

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

/// A keep-alive backend that answers 200 to everything.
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

/// One GET on an open connection; the whole answer (every body here is short), or `None` when
/// none comes in `wait`.
fn get(stream: &mut TcpStream, path: &str, wait: Duration) -> Option<String> {
    stream.set_read_timeout(Some(wait)).unwrap();
    stream.write_all(format!("GET {path} HTTP/1.1\r\nhost: x\r\n\r\n").as_bytes()).ok()?;
    let mut answer = Vec::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = stream.read(&mut buf).ok().filter(|&n| n > 0)?;
        answer.extend_from_slice(&buf[..n]);
        let text = String::from_utf8_lossy(&answer);
        if let Some((head, body)) = text.split_once("\r\n\r\n") {
            let len = head
                .lines()
                .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>()));
            if body.len() >= len.expect("content-length").unwrap() {
                return Some(text.into_owned());
            }
        }
    }
}

fn get_new(addr: SocketAddr, path: &str, wait: Duration) -> Option<String> {
    get(&mut TcpStream::connect_timeout(&addr, wait).ok()?, path, wait)
}

fn is_200(answer: &Option<String>) -> bool {
    answer.as_deref().is_some_and(|a| a.starts_with("HTTP/1.1 200"))
}

#[test]
fn running_out_of_descriptors_does_not_stop_the_proxy() {
    let (listen, metrics) = (free_port(), free_port());
    let config = std::env::temp_dir().join(format!("waf-accept-{}.toml", std::process::id()));
    std::fs::write(
        &config,
        format!(
            "[proxy]\nlisten = \"{listen}\"\nbackend = \"http://{}\"\n[waf]\nmode = \"blocking\"\n\
             [metrics]\nenabled = true\nlisten = \"{metrics}\"\n",
            backend()
        ),
    )
    .unwrap();
    let mut waf = Waf(
        Command::new("sh")
            .args(["-c", &format!("ulimit -n {NOFILE}; exec \"$0\" --config \"$1\"")])
            .arg(env!("CARGO_BIN_EXE_waf"))
            .arg(&config)
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );

    let start = Instant::now();
    while !is_200(&get_new(listen, "/", Duration::from_secs(2))) {
        assert!(start.elapsed() < Duration::from_secs(30), "the proxy did not start");
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = std::fs::remove_file(&config);
    let mut open = TcpStream::connect(listen).unwrap();
    assert!(is_200(&get(&mut open, "/", Duration::from_secs(5))));

    // Silent connections, more than the descriptors: the last ones wait in the kernel's queue.
    let silent: Vec<_> = (0..NOFILE + 20).map_while(|_| TcpStream::connect(listen).ok()).collect();
    let refused = get_new(listen, "/", Duration::from_secs(1));
    assert!(waf.0.try_wait().unwrap().is_none(), "the proxy exited when it ran out of descriptors");
    assert_eq!(silent.len(), NOFILE + 20);
    assert!(refused.is_none(), "descriptors not exhausted, the test proves nothing: {refused:?}");
    let served = get(&mut open, "/", Duration::from_secs(5));
    assert!(is_200(&served), "an open connection was not served: {served:?}");

    drop(silent);
    let freed = Instant::now();
    while !is_200(&get_new(listen, "/", Duration::from_secs(1))) {
        assert!(freed.elapsed() < Duration::from_secs(10), "no new connection served after the descriptors were freed");
    }
    let text = get_new(metrics, "/metrics", Duration::from_secs(5)).expect("metrics");
    let errors = text
        .lines()
        .find_map(|l| l.strip_prefix("waf_accept_errors_total{reason=\"resources\"} "))
        .expect("series")
        .parse::<u64>()
        .unwrap();
    // At least one second of exhaustion at 20 attempts a second, with a wide margin both ways.
    assert!((5..2000).contains(&errors), "{errors} accept errors");
}
