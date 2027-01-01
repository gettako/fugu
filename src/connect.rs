//! A connector whose deadline covers name resolution and TLS too.

use std::{future::Future, io, pin::Pin, sync::Arc, task, time::Duration};

use hyper::Uri;
use hyper_util::{
    client::legacy::connect::{Connected, Connection},
    rt::TokioIo,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
    time::timeout,
};
use tokio_rustls::{
    TlsConnector,
    client::TlsStream,
    rustls::{ClientConfig, RootCertStore, crypto::aws_lc_rs, pki_types::ServerName},
};

use crate::policy::fixed_address;

#[derive(Clone)]
pub struct Connector {
    limit: Duration,
    tls: TlsConnector,
}

impl Connector {
    pub fn new(limit: Duration) -> Self {
        let roots = webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect();
        Self::trusting(roots, limit)
    }

    fn trusting(roots: RootCertStore, limit: Duration) -> Self {
        let mut config =
            ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
                .with_safe_default_protocol_versions()
                .expect("AWS-LC has the default versions")
                .with_root_certificates(roots)
                .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Self {
            limit,
            tls: Arc::new(config).into(),
        }
    }
}

impl tower_service::Service<Uri> for Connector {
    type Response = TokioIo<Stream>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = io::Result<Self::Response>> + Send>>;

    fn poll_ready(&mut self, _: &mut task::Context<'_>) -> task::Poll<io::Result<()>> {
        task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let Self { limit, tls } = self.clone();
        let connect = async move {
            let secure = uri.scheme_str() == Some("https");
            let host = uri.host().unwrap_or_default();
            let host = host.trim_start_matches('[').trim_end_matches(']');
            let port = uri.port_u16().unwrap_or(if secure { 443 } else { 80 });
            let stream = match fixed_address(&uri) {
                Some(address) => {
                    TcpStream::connect((address.map_err(io::Error::other)?, port)).await?
                }
                None => TcpStream::connect((host, port)).await?,
            };
            stream.set_nodelay(true)?;
            if !secure {
                return Ok(Stream::Plain(stream));
            }
            let name = ServerName::try_from(host.to_owned()).map_err(io::Error::other)?;
            Ok(Stream::Tls(Box::new(tls.connect(name, stream).await?)))
        };
        Box::pin(async move { timeout(limit, connect).await?.map(TokioIo::new) })
    }
}

pub enum Stream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl Connection for Stream {
    fn connected(&self) -> Connected {
        Connected::new()
    }
}

/// Passes a call on to the stream inside.
macro_rules! inner {
    ($stream:expr, $call:ident $(, $argument:expr)*) => {
        match $stream.get_mut() {
            Stream::Plain(stream) => Pin::new(stream).$call($($argument),*),
            Stream::Tls(stream) => Pin::new(stream).$call($($argument),*),
        }
    };
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut task::Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> task::Poll<io::Result<()>> {
        inner!(self, poll_read, cx, buffer)
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut task::Context<'_>,
        bytes: &[u8],
    ) -> task::Poll<io::Result<usize>> {
        inner!(self, poll_write, cx, bytes)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut task::Context<'_>,
        slices: &[io::IoSlice<'_>],
    ) -> task::Poll<io::Result<usize>> {
        inner!(self, poll_write_vectored, cx, slices)
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Plain(stream) => stream.is_write_vectored(),
            Self::Tls(stream) => stream.is_write_vectored(),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut task::Context<'_>) -> task::Poll<io::Result<()>> {
        inner!(self, poll_flush, cx)
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut task::Context<'_>,
    ) -> task::Poll<io::Result<()>> {
        inner!(self, poll_shutdown, cx)
    }
}

#[cfg(test)]
mod tests {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };
    use tokio_rustls::{TlsAcceptor, rustls::ServerConfig};
    use tower_service::Service;

    use super::*;

    /// Answers `hi` over TLS as `localhost`, and returns its port and a store that trusts it.
    async fn server() -> (u16, RootCertStore) {
        let made = rcgen::generate_simple_self_signed(["localhost".to_owned()]).unwrap();
        let certificate = made.cert.der().clone();
        let mut roots = RootCertStore::empty();
        roots.add(certificate.clone()).unwrap();
        let config = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate], made.signing_key.into())
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                if let Ok(mut stream) = acceptor.accept(stream).await {
                    stream.write_all(b"hi").await.unwrap();
                    stream.shutdown().await.unwrap();
                }
            }
        });
        (port, roots)
    }

    async fn read(connector: &mut Connector, uri: String) -> Result<String, String> {
        let stream = connector.call(uri.parse().unwrap()).await;
        let mut stream = stream.map_err(|e| e.to_string())?.into_inner();
        let mut text = String::new();
        stream.read_to_string(&mut text).await.unwrap();
        Ok(text)
    }

    #[tokio::test]
    async fn tls_needs_a_trusted_certificate_for_the_name() {
        let limit = Duration::from_secs(5);
        let (port, roots) = server().await;
        let mut trusting = Connector::trusting(roots, limit);
        let localhost = format!("https://localhost:{port}");
        assert_eq!(
            read(&mut trusting, localhost.clone()).await.as_deref(),
            Ok("hi")
        );

        let wrong = read(&mut trusting, format!("https://127.0.0.1:{port}")).await;
        assert!(wrong.unwrap_err().contains("not valid for name"));
        let unknown = read(&mut Connector::new(limit), localhost).await;
        assert!(unknown.unwrap_err().contains("UnknownIssuer"));
    }

    /// Nothing listens on the other addresses of this machine.
    #[tokio::test]
    async fn a_fixed_address_replaces_the_dns_but_not_the_certificate() {
        let (port, roots) = server().await;
        let mut trusting = Connector::trusting(roots, Duration::from_secs(5));
        let right = format!("https://127.0.0.1@localhost:{port}");
        assert_eq!(read(&mut trusting, right).await.as_deref(), Ok("hi"));

        for elsewhere in ["127.0.0.2", "::1"] {
            let uri = format!("https://{elsewhere}@localhost:{port}");
            assert!(read(&mut trusting, uri).await.is_err(), "{elsewhere}");
        }
        let wrong = read(
            &mut trusting,
            format!("https://127.0.0.1@panel.test:{port}"),
        )
        .await;
        assert!(wrong.unwrap_err().contains("not valid for name"));
    }

    #[tokio::test]
    async fn the_deadline_covers_tls() {
        let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let uri = format!("https://localhost:{}", silent.local_addr().unwrap().port());
        let mut connector = Connector::new(Duration::from_millis(50));
        assert!(read(&mut connector, uri).await.is_err());
    }
}
