//! A TCP connector whose deadline covers name resolution too.

use std::{future::Future, io, pin::Pin, task, time::Duration};

use hyper::Uri;
use hyper_util::rt::TokioIo;
use tokio::{net::TcpStream, time::timeout};

#[derive(Clone)]
pub struct Connector(pub Duration);

impl tower_service::Service<Uri> for Connector {
    type Response = TokioIo<TcpStream>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = io::Result<Self::Response>> + Send>>;

    fn poll_ready(&mut self, _: &mut task::Context<'_>) -> task::Poll<io::Result<()>> {
        task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let limit = self.0;
        Box::pin(async move {
            let host = uri.host().unwrap_or_default();
            let host = host.trim_start_matches('[').trim_end_matches(']');
            let address = (host, uri.port_u16().unwrap_or(80));
            let stream = timeout(limit, TcpStream::connect(address)).await??;
            stream.set_nodelay(true)?;
            Ok(TokioIo::new(stream))
        })
    }
}
