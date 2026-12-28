use std::io;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use crate::utils::error::Context;
use anyhow::{Result, bail};
use bytes::{Buf, BytesMut};
use futures::{Sink, Stream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::timeout;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::{
    client::IntoClientRequest,
    error::Error as WsError,
    http::{Response as HttpResponse, StatusCode, header::HOST},
    protocol::{Message, WebSocketConfig},
};

use crate::config::TransportConfig;
use crate::proxy::TargetAddr;
use crate::proxy::outbound::AnyStream;

#[derive(Clone, Debug)]
pub enum TransportAcceptor {
    Tcp,
    WebSocket { path: String, host: Option<String> },
}

impl TransportAcceptor {
    pub fn from_config(transport: Option<&TransportConfig>) -> Result<Self> {
        let Some(transport) = transport else {
            return Ok(Self::Tcp);
        };
        match transport.protocol_type.as_str() {
            "" | "tcp" => Ok(Self::Tcp),
            "ws" | "websocket" => {
                let path = normalize_ws_path(transport.path.as_deref());
                let host = transport
                    .host
                    .as_deref()
                    .map(str::trim)
                    .filter(|h| !h.is_empty())
                    .map(str::to_owned);
                Ok(Self::WebSocket { path, host })
            }
            other => bail!("unsupported transport type: {}", other),
        }
    }

    pub fn is_ws(&self) -> bool {
        matches!(self, Self::WebSocket { .. })
    }

    pub fn ws_path(&self) -> Option<&str> {
        match self {
            Self::WebSocket { path, .. } => Some(path.as_str()),
            Self::Tcp => None,
        }
    }

    pub fn ws_host(&self) -> Option<&str> {
        match self {
            Self::WebSocket { host, .. } => host.as_deref(),
            Self::Tcp => None,
        }
    }

    pub async fn accept(&self, stream: AnyStream) -> Result<AnyStream> {
        match self {
            Self::Tcp => Ok(stream),
            Self::WebSocket { path, host } => {
                let expected_path = path.clone();
                let expected_host = host.clone();
                let callback = move |req: &tokio_tungstenite::tungstenite::handshake::server::Request,
                                     resp: tokio_tungstenite::tungstenite::handshake::server::Response| {
                    // uri().path() strips query strings such as `?ed=2048`.
                    if req.uri().path() != expected_path {
                        return Err(HttpResponse::builder()
                            .status(StatusCode::NOT_FOUND)
                            .body(Some("Not Found".to_string()))
                            .unwrap());
                    }
                    if let Some(expected) = expected_host.as_deref() {
                        let incoming = req
                            .headers()
                            .get(HOST)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        if !host_matches(incoming, expected) {
                            return Err(HttpResponse::builder()
                                .status(StatusCode::BAD_REQUEST)
                                .body(Some("Invalid Host".to_string()))
                                .unwrap());
                        }
                    }
                    Ok(resp)
                };
                let ws = tokio_tungstenite::accept_hdr_async_with_config(
                    stream,
                    callback,
                    Some(WebSocketConfig::default()),
                )
                .await
                .context("websocket server handshake failed")?;
                Ok(Box::new(WsByteStream::new(ws)))
            }
        }
    }
}

fn host_matches(incoming: &str, expected: &str) -> bool {
    if expected.contains(':') {
        return incoming.eq_ignore_ascii_case(expected);
    }
    let host_only = strip_port(incoming);
    host_only.eq_ignore_ascii_case(expected)
}

fn strip_port(authority: &str) -> &str {
    if let Some(rest) = authority.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return &authority[..=end + 1];
        }
        return authority;
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if port.chars().all(|c| c.is_ascii_digit()) => host,
        _ => authority,
    }
}

pub async fn wrap_transport_stream(
    transport: Option<&TransportConfig>,
    server: &TargetAddr,
    stream: AnyStream,
    connect_timeout: Duration,
) -> Result<AnyStream> {
    let Some(transport) = transport else {
        return Ok(stream);
    };

    match transport.protocol_type.as_str() {
        "" | "tcp" => Ok(stream),
        "ws" | "websocket" => {
            let ws = connect_websocket(transport, server, stream, connect_timeout).await?;
            Ok(Box::new(ws))
        }
        other => bail!("unsupported transport type: {}", other),
    }
}

async fn connect_websocket(
    transport: &TransportConfig,
    server: &TargetAddr,
    stream: AnyStream,
    connect_timeout: Duration,
) -> Result<WsByteStream<AnyStream>> {
    let authority = ws_authority(transport, server);
    let path = normalize_ws_path(transport.path.as_deref());
    let request = format!("ws://{}{}", authority, path)
        .into_client_request()
        .map_err(|e| anyhow::anyhow!("invalid websocket request URL: {}", e))?;

    let config = WebSocketConfig::default();
    let (ws, _response) = timeout(
        connect_timeout,
        tokio_tungstenite::client_async_with_config(request, stream, Some(config)),
    )
    .await
    .with_context(|| format!("websocket handshake timeout after {:?}", connect_timeout))?
    .context("websocket handshake failed")?;

    Ok(WsByteStream::new(ws))
}

fn ws_authority(transport: &TransportConfig, server: &TargetAddr) -> String {
    if let Some(host) = transport.host.as_deref().filter(|host| !host.is_empty()) {
        return host.to_string();
    }
    match server {
        TargetAddr::Ip(addr) => addr.to_string(),
        TargetAddr::Domain(host, port) => format!("{}:{}", host, port),
    }
}

pub(crate) fn normalize_ws_path(path: Option<&str>) -> String {
    let path = path.unwrap_or("/");
    if path.is_empty() {
        return "/".to_string();
    }
    if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{}", path)
    }
}

fn ws_io_error(error: WsError) -> io::Error {
    match error {
        WsError::Io(error) => error,
        other => io::Error::other(other.to_string()),
    }
}

pub struct WsByteStream<S> {
    inner: WebSocketStream<S>,
    read_buf: BytesMut,
    read_eof: bool,
}

impl<S> WsByteStream<S> {
    pub fn new(inner: WebSocketStream<S>) -> Self {
        Self {
            inner,
            read_buf: BytesMut::new(),
            read_eof: false,
        }
    }
}

impl<S> AsyncRead for WsByteStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if !this.read_buf.is_empty() {
                let n = this.read_buf.len().min(buf.remaining());
                buf.put_slice(&this.read_buf[..n]);
                this.read_buf.advance(n);
                return Poll::Ready(Ok(()));
            }
            if this.read_eof {
                return Poll::Ready(Ok(()));
            }
            match Pin::new(&mut this.inner).poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    this.read_eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Err(error))) => return Poll::Ready(Err(ws_io_error(error))),
                Poll::Ready(Some(Ok(message))) => match message {
                    Message::Binary(data) => this.read_buf.extend_from_slice(&data),
                    Message::Text(data) => this.read_buf.extend_from_slice(data.as_bytes()),
                    Message::Close(_) => {
                        this.read_eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => {}
                },
            }
        }
    }
}

impl<S> AsyncWrite for WsByteStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        match Pin::new(&mut this.inner).poll_ready(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(ws_io_error(error))),
            Poll::Ready(Ok(())) => {}
        }

        if let Err(error) =
            Pin::new(&mut this.inner).start_send(Message::Binary(buf.to_vec().into()))
        {
            return Poll::Ready(Err(ws_io_error(error)));
        }

        // Flush immediately so small writes are not delayed in tungstenite's buffer.
        match Pin::new(&mut this.inner).poll_flush(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(buf.len())),
            Poll::Ready(Err(WsError::ConnectionClosed)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "websocket connection closed",
            ))),
            Poll::Ready(Err(error)) => Poll::Ready(Err(ws_io_error(error))),
            Poll::Pending => Poll::Ready(Ok(buf.len())),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        match Pin::new(&mut this.inner).poll_flush(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(WsError::ConnectionClosed)) => Poll::Ready(Ok(())),
            Poll::Ready(Err(error)) => Poll::Ready(Err(ws_io_error(error))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        match Pin::new(&mut this.inner).poll_close(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(WsError::ConnectionClosed)) => Poll::Ready(Ok(())),
            Poll::Ready(Err(error)) => Poll::Ready(Err(ws_io_error(error))),
            Poll::Pending => Poll::Pending,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    fn ws_config(path: &str, host: Option<&str>) -> TransportConfig {
        TransportConfig {
            protocol_type: "ws".to_string(),
            path: Some(path.to_string()),
            host: host.map(str::to_owned),
            service_name: None,
        }
    }

    #[tokio::test]
    async fn ws_transport_client_server_round_trip() {
        let cfg = ws_config("/proxy", Some("example.com"));
        let acceptor = TransportAcceptor::from_config(Some(&cfg)).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let stream = acceptor.accept(Box::new(tcp)).await.unwrap();
            let (mut rd, mut wr) = tokio::io::split(stream);
            let _ = tokio::io::copy(&mut rd, &mut wr).await;
        });

        let tcp = TcpStream::connect(addr).await.unwrap();
        let target = TargetAddr::from_str2("127.0.0.1", addr.port()).unwrap();
        let mut stream =
            wrap_transport_stream(Some(&cfg), &target, Box::new(tcp), Duration::from_secs(5))
                .await
                .unwrap();

        let payload = b"hello ws acceptor";
        stream.write_all(payload).await.unwrap();
        let mut echoed = vec![0; payload.len()];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, payload);
        stream.shutdown().await.unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn ws_acceptor_allows_ed_query_and_rejects_bad_path_or_host() {
        let cfg = ws_config("vmess", Some("cdn.example.com"));
        let acceptor = TransportAcceptor::from_config(Some(&cfg)).unwrap();
        assert_eq!(acceptor.ws_path(), Some("/vmess"));
        assert_eq!(acceptor.ws_host(), Some("cdn.example.com"));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server_acceptor = acceptor.clone();
        let ok_server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let res = server_acceptor.accept(Box::new(tcp)).await;
            assert!(
                res.is_ok(),
                "query string ?ed=2048 should be accepted: {}",
                res.err().unwrap()
            );

            let (tcp, _) = listener.accept().await.unwrap();
            assert!(server_acceptor.accept(Box::new(tcp)).await.is_err());

            let (tcp, _) = listener.accept().await.unwrap();
            assert!(server_acceptor.accept(Box::new(tcp)).await.is_err());
        });

        let req_ok = "ws://cdn.example.com:443/vmess?ed=2048"
            .into_client_request()
            .unwrap();
        let tcp = TcpStream::connect(addr).await.unwrap();
        let _ = tokio_tungstenite::client_async(req_ok, tcp).await.unwrap();

        let req_bad_path = "ws://cdn.example.com/other".into_client_request().unwrap();
        let tcp = TcpStream::connect(addr).await.unwrap();
        assert!(
            tokio_tungstenite::client_async(req_bad_path, tcp)
                .await
                .is_err()
        );

        let req_bad_host = "ws://evil.example.com/vmess".into_client_request().unwrap();
        let tcp = TcpStream::connect(addr).await.unwrap();
        assert!(
            tokio_tungstenite::client_async(req_bad_host, tcp)
                .await
                .is_err()
        );

        ok_server.await.unwrap();
    }

    #[tokio::test]
    async fn ws_transport_echoes_large_payload() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let cfg = ws_config("/trojan", None);
        let acceptor = TransportAcceptor::from_config(Some(&cfg)).unwrap();

        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let stream = acceptor.accept(Box::new(tcp)).await.unwrap();
            let (mut rd, mut wr) = tokio::io::split(stream);
            let _ = tokio::io::copy(&mut rd, &mut wr).await;
        });

        let tcp = TcpStream::connect(addr).await.unwrap();
        let target = TargetAddr::from_str2("127.0.0.1", addr.port()).unwrap();
        let stream =
            wrap_transport_stream(Some(&cfg), &target, Box::new(tcp), Duration::from_secs(5))
                .await
                .unwrap();
        let (mut rd, mut wr) = tokio::io::split(stream);

        const CHUNK: usize = 64 * 1024;
        const CHUNKS: usize = 16;
        let expected: Vec<u8> = (0..CHUNK).map(|i| ((i * 31) % 251) as u8).collect();
        let expected_w = expected.clone();
        let writer = tokio::spawn(async move {
            for _ in 0..CHUNKS {
                wr.write_all(&expected_w).await.unwrap();
            }
            wr.shutdown().await.unwrap();
        });
        let mut buf = vec![0; CHUNK];
        for _ in 0..CHUNKS {
            rd.read_exact(&mut buf).await.unwrap();
            assert_eq!(buf, expected);
        }
        writer.await.unwrap();
    }
}
