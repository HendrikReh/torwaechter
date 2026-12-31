//! Opaque CONNECT relays. Keep only the number of bytes accepted by each
//! destination and a bounded description of any socket error.
use crate::policy::Exchange;
use serde::{Deserialize, Serialize};
use std::{
    io::{self, ErrorKind},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf, copy_bidirectional},
    sync::watch,
};

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Setup {
    OriginConnect,
    ClientUpgrade,
    UpgradeFailed,
    ClientHandshake,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Running,
    Draining,
    Expired,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Side {
    Client,
    Origin,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Operation {
    Read,
    Write,
    Flush,
    Shutdown,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Kind {
    Reset,
    Aborted,
    BrokenPipe,
    NotConnected,
    TimedOut,
    UnexpectedEof,
    Other,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct Failure {
    side: Side,
    operation: Operation,
    kind: Kind,
    #[serde(default)]
    pub client_eof: bool,
    #[serde(default)]
    pub origin_eof: bool,
}

impl Failure {
    pub fn reset_side(&self) -> Option<&'static str> {
        if !matches!(self.kind, Kind::Reset) {
            return None;
        }
        Some(match self.side {
            Side::Origin => "origin",
            Side::Client => "client",
        })
    }
}

struct Endpoint<T> {
    stream: T,
    side: Side,
    written: u64,
    live_bytes: Option<Arc<AtomicU64>>,
    eof: bool,
    failure: Option<Failure>,
}

impl<T> Endpoint<T> {
    fn new(stream: T, side: Side, live_bytes: Option<Arc<AtomicU64>>) -> Self {
        Self {
            stream,
            side,
            written: 0,
            live_bytes,
            eof: false,
            failure: None,
        }
    }

    fn observe<V>(
        &mut self,
        operation: Operation,
        result: Poll<io::Result<V>>,
    ) -> Poll<io::Result<V>> {
        if let Poll::Ready(Err(ref err)) = result {
            let kind = match err.kind() {
                ErrorKind::ConnectionReset => Kind::Reset,
                ErrorKind::ConnectionAborted => Kind::Aborted,
                ErrorKind::BrokenPipe => Kind::BrokenPipe,
                ErrorKind::NotConnected => Kind::NotConnected,
                ErrorKind::TimedOut => Kind::TimedOut,
                ErrorKind::UnexpectedEof => Kind::UnexpectedEof,
                _ => Kind::Other,
            };
            self.failure = Some(Failure {
                side: self.side,
                operation,
                kind,
                client_eof: false,
                origin_eof: false,
            });
        }
        result
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for Endpoint<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let start = buf.filled().len();
        let capacity = buf.remaining();
        let result = Pin::new(&mut self.stream).poll_read(cx, buf);
        if capacity > 0 && matches!(result, Poll::Ready(Ok(()))) && start == buf.filled().len() {
            self.eof = true;
        }
        self.observe(Operation::Read, result)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Endpoint<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = result {
            self.written += n as u64;
            if let Some(counter) = &self.live_bytes {
                counter.fetch_add(n as u64, Ordering::Relaxed);
            }
        }
        self.observe(Operation::Write, result)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.stream).poll_flush(cx);
        self.observe(Operation::Flush, result)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.stream).poll_shutdown(cx);
        // copy_bidirectional half-closes only after forwarding the opposite
        // direction through EOF. If this peer has also sent EOF, an already
        // disconnected write half needs no second shutdown.
        if self.eof && matches!(&result, Poll::Ready(Err(e)) if e.kind() == ErrorKind::NotConnected)
        {
            return Poll::Ready(Ok(()));
        }
        self.observe(Operation::Shutdown, result)
    }
}

struct Transfer<'a, C, O> {
    client: Endpoint<C>,
    origin: Endpoint<O>,
    row: &'a Mutex<Exchange>,
    phase: &'a watch::Receiver<Phase>,
    outcome: Option<bool>,
}

// The runtime can cancel a task at the drain deadline. Finalize counters
// before the surrounding Pending drops and queues the exchange.
impl<C, O> Drop for Transfer<'_, C, O> {
    fn drop(&mut self) {
        let mut row = self.row.lock().unwrap_or_else(|e| e.into_inner());
        row.request.bytes = self.origin.written;
        row.response.bytes = self.client.written;
        row.tunnel_failure = self
            .client
            .failure
            .or(self.origin.failure)
            .map(|failure| Failure {
                client_eof: self.client.eof,
                origin_eof: self.origin.eof,
                ..failure
            });
        row.coverage = match self.outcome {
            Some(true) => "tunnel",
            Some(false) => "tunnel-error",
            None if *self.phase.borrow() == Phase::Expired => "tunnel-drain-timeout",
            None => "tunnel-interrupted",
        }
        .into();
    }
}

// A reset ends forwarding. Closing the other socket with unread data can
// then send a second RST. Send FIN and allow a bounded amount of late data
// to drain. Nothing received here can be delivered to the disconnected peer.
async fn finish_peer(stream: &mut (impl AsyncRead + AsyncWrite + Unpin)) {
    use tokio::{
        io::{self, AsyncReadExt, AsyncWriteExt},
        time::{Duration, timeout},
    };

    let _ = timeout(Duration::from_millis(250), async {
        stream.shutdown().await?;
        io::copy(&mut stream.take(64 * 1024), &mut io::sink()).await
    })
    .await;
}

pub async fn relay(
    client: impl AsyncRead + AsyncWrite + Unpin,
    origin: impl AsyncRead + AsyncWrite + Unpin,
    row: &Mutex<Exchange>,
    phase: &watch::Receiver<Phase>,
    live: Option<(Arc<AtomicU64>, Arc<AtomicU64>)>,
) {
    let (live_outbound, live_inbound) = match live {
        Some((out, inp)) => (Some(out), Some(inp)),
        None => (None, None),
    };
    let mut transfer = Transfer {
        client: Endpoint::new(client, Side::Client, live_inbound),
        origin: Endpoint::new(origin, Side::Origin, live_outbound),
        row,
        phase,
        outcome: None,
    };
    let result = copy_bidirectional(&mut transfer.client, &mut transfer.origin).await;
    transfer.outcome = Some(result.is_ok());
    // Freeze the original failure and transfer counters even if the global
    // shutdown deadline cancels this cleanup. Bypass Endpoint accounting.
    if matches!(
        transfer.client.failure,
        Some(Failure {
            kind: Kind::Reset,
            ..
        })
    ) && !transfer.origin.eof
    {
        finish_peer(&mut transfer.origin.stream).await;
    } else if matches!(
        transfer.origin.failure,
        Some(Failure {
            kind: Kind::Reset,
            ..
        })
    ) && !transfer.client.eof
    {
        finish_peer(&mut transfer.client.stream).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn reset_cleanup_accepts_late_bytes_without_forwarding() {
        use tokio::io::AsyncReadExt;
        let (mut socket, mut peer) = tokio::io::duplex(16);
        let closing = tokio::spawn(async move { finish_peer(&mut socket).await });
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        // More than the pipe capacity, so the receiver has to drain the data.
        peer.write_all(&[1; 128]).await.unwrap();
        peer.shutdown().await.unwrap();
        closing.await.unwrap();
    }

    #[tokio::test]
    async fn reset_cleanup_bounds_both_bytes_and_time() {
        use tokio::time::{Duration, timeout};
        let (mut socket, _idle) = tokio::io::duplex(16);
        timeout(Duration::from_secs(2), finish_peer(&mut socket))
            .await
            .unwrap();
        let (mut socket, mut peer) = tokio::io::duplex(1024);
        let writer = tokio::spawn(async move {
            let mut sent = 0;
            while peer.write_all(&[0; 1024]).await.is_ok() {
                sent += 1024;
            }
            sent
        });
        finish_peer(&mut socket).await;
        drop(socket);
        assert!(writer.await.unwrap() <= 65536 + 1024);
    }

    struct Disconnect(ErrorKind);
    impl AsyncWrite for Disconnect {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Err(self.0.into()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Err(self.0.into()))
        }
    }

    #[tokio::test]
    async fn only_redundant_shutdown_is_idempotent() {
        let mut endpoint = Endpoint::new(Disconnect(ErrorKind::NotConnected), Side::Origin, None);
        endpoint.eof = true;
        endpoint.shutdown().await.unwrap();
        assert!(endpoint.failure.is_none());
        assert_eq!(
            endpoint.write(b"data").await.unwrap_err().kind(),
            ErrorKind::NotConnected
        );
        assert!(matches!(
            endpoint.failure.unwrap().operation,
            Operation::Write
        ));
        let mut open = Endpoint::new(Disconnect(ErrorKind::NotConnected), Side::Client, None);
        assert_eq!(
            open.shutdown().await.unwrap_err().kind(),
            ErrorKind::NotConnected
        );
        let mut reset = Endpoint::new(Disconnect(ErrorKind::ConnectionReset), Side::Client, None);
        reset.eof = true;
        assert_eq!(
            reset.shutdown().await.unwrap_err().kind(),
            ErrorKind::ConnectionReset
        );
    }
}
