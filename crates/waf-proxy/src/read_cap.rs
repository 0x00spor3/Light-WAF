// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! A client connection whose reads hand over at most [`READ_CAP`] bytes each.
//!
//! hyper's h1 server hands a request body over as it reads it: each chunk is what one read of the
//! connection returned (or what was left in its read buffer after the head, itself one read). A
//! read fills the whole free space of hyper's read buffer, which grows to `max_buf_size` (408 KiB
//! by default), so without a cap one chunk could be 408 KiB, and the body budget had to charge
//! that much before every read of every h1 body, bytes received or not (AUDIT-MEM D1). Lowering
//! `max_buf_size` instead would also lower the largest request head hyper accepts, which `[limits]`
//! allows to be larger.
//!
//! With the cap, every h1 body chunk is at most `READ_CAP` bytes, so `READ_CAP` is all an h1 body
//! is charged ahead of a read (`body_budget::FRAME_CREDIT_H1`). The head is unaffected: hyper
//! keeps reading until the head is complete or `max_buf_size` is reached, one capped read at a
//! time. h2 reads its frames through the same cap; it needs no credit (its frames are in memory
//! already, `body_budget::FRAME_CREDIT_H2`).
//!
//! The wrapper sits above TLS (it caps the plaintext) and below hyper's protocol sniffing, so it
//! applies to every connection.

use std::io;
use std::pin::Pin;
use std::task::{ready, Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// The most one read hands over, and so the largest h1 body chunk. 64 KiB rather than 16: with 16
/// KiB, large h1 uploads measured 17-29% slower than with no cap (against 6-14% with 64 KiB),
/// while request heads alone still fill the budget from one host with either value (the
/// connection count is what bounds them, not this cap).
pub(crate) const READ_CAP: usize = 64 * 1024;

/// `inner`, with every read capped at [`READ_CAP`] bytes. Writes pass through unchanged.
pub(crate) struct ReadCap<S> {
    inner: S,
}

impl<S> ReadCap<S> {
    pub(crate) fn new(inner: S) -> Self {
        Self { inner }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ReadCap<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if buf.remaining() <= READ_CAP {
            return Pin::new(&mut self.inner).poll_read(cx, buf);
        }
        // A smaller window on the caller's buffer. It must be initialized to be lent as a
        // `ReadBuf` without `unsafe`: hyper hands over uninitialized memory, so this zeroes at
        // most `READ_CAP` bytes per read (less when they were initialized by an earlier read).
        let window = buf.initialize_unfilled_to(READ_CAP);
        let mut capped = ReadBuf::new(window);
        ready!(Pin::new(&mut self.inner).poll_read(cx, &mut capped))?;
        let n = capped.filled().len();
        buf.advance(n);
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ReadCap<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, data)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::convert::Infallible;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use http_body_util::{BodyExt, Full};
    use hyper::body::{Bytes, Incoming};
    use hyper::server::conn::http1;
    use hyper::service::service_fn;
    use hyper::{Request, Response};
    use hyper_util::rt::TokioIo;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    /// The largest chunk hyper's h1 server hands over for a 1 MiB body sent at once, with or
    /// without the cap. The service waits before reading, so the body piles up in the socket
    /// buffer and each read finds more than it can take.
    async fn largest_h1_chunk(capped: bool) -> usize {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let largest = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&largest);
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let svc = service_fn(move |req: Request<Incoming>| {
                let seen = Arc::clone(&seen);
                async move {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    let mut body = req.into_body();
                    while let Some(frame) = body.frame().await {
                        if let Ok(data) = frame.unwrap().into_data() {
                            seen.fetch_max(data.len(), Ordering::Relaxed);
                        }
                    }
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok"))))
                }
            });
            let conn = http1::Builder::new();
            if capped {
                conn.serve_connection(TokioIo::new(ReadCap::new(stream)), svc).await.ok();
            } else {
                conn.serve_connection(TokioIo::new(stream), svc).await.ok();
            }
        });
        let len = 1 << 20;
        let mut client = TcpStream::connect(addr).await.unwrap();
        let head = format!("POST / HTTP/1.1\r\nhost: x\r\ncontent-length: {len}\r\nconnection: close\r\n\r\n");
        client.write_all(head.as_bytes()).await.unwrap();
        client.write_all(&vec![b'a'; len]).await.unwrap();
        let mut answer = Vec::new();
        client.read_to_end(&mut answer).await.unwrap();
        assert!(answer.starts_with(b"HTTP/1.1 200"), "{}", String::from_utf8_lossy(&answer));
        server.await.unwrap();
        largest.load(Ordering::Relaxed)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn every_h1_body_chunk_fits_the_read_cap() {
        let capped = largest_h1_chunk(true).await;
        assert!(capped > 0 && capped <= READ_CAP, "largest chunk {capped} with a cap of {READ_CAP}");
        // The bite: without the cap, hyper hands over chunks as large as its read buffer.
        let uncapped = largest_h1_chunk(false).await;
        assert!(uncapped > READ_CAP, "largest chunk {uncapped} without the cap");
    }

    #[tokio::test]
    async fn every_read_is_capped_and_nothing_is_lost() {
        let (mut client, server) = tokio::io::duplex(4 * READ_CAP);
        let sent: Vec<u8> = (0..3 * READ_CAP + 123).map(|i| (i % 251) as u8).collect();
        client.write_all(&sent).await.unwrap();
        drop(client);
        let mut capped = ReadCap::new(server);
        let mut got = Vec::new();
        let mut buf = vec![0u8; 8 * READ_CAP];
        loop {
            let n = capped.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            assert!(n <= READ_CAP, "one read handed over {n} bytes");
            got.extend_from_slice(&buf[..n]);
        }
        assert_eq!(got, sent);
    }
}
