//! Holds the start of a request body for inspection, then streams the rest.

use std::{
    pin::Pin,
    task::{Context, Poll, ready},
};

use bytes::{Bytes, BytesMut};
use http_body_util::BodyExt;
use hyper::{
    HeaderMap,
    body::{Body, Frame, Incoming, SizeHint},
};

use crate::budget::Share;

/// How much of a body the engine sees.
pub const LIMIT: usize = 128 * 1024;

pub struct Replay {
    head: Bytes,
    /// The memory this takes, for as long as the visitor is sending.
    share: Option<Share>,
    full: bool,
    trailers: Option<HeaderMap>,
    rest: Incoming,
}

impl Replay {
    /// Holds nothing back.
    pub fn stream(rest: Incoming) -> Self {
        Self {
            head: Bytes::new(),
            share: None,
            full: false,
            trailers: None,
            rest,
        }
    }

    pub async fn read(mut rest: Incoming, mut share: Share) -> Result<Self, hyper::Error> {
        if rest.is_end_stream() {
            return Ok(Self::stream(rest));
        }
        // One piece, because many tiny chunks would take far more memory than their content.
        let (mut head, mut trailers) = (BytesMut::new(), None);
        let mut full = !share.hold(0);
        // One byte past the limit tells a truncated body from one that fits exactly.
        while !full && head.len() <= LIMIT && !rest.is_end_stream() {
            let Some(frame) = rest.frame().await else {
                break;
            };
            match frame?.into_data() {
                Ok(data) => {
                    head.extend_from_slice(&data);
                    full = !share.hold(head.capacity());
                }
                Err(other) => trailers = other.into_trailers().ok(),
            }
        }
        Ok(Self {
            head: head.freeze(),
            share: Some(share),
            full,
            trailers,
            rest,
        })
    }

    /// There was no memory left to hold enough of the body.
    pub fn full(&self) -> bool {
        self.full
    }

    pub fn truncated(&self) -> bool {
        self.head.len() > LIMIT
    }

    /// The part that has not been read.
    pub fn into_rest(self) -> Incoming {
        self.rest
    }

    /// The part the engine inspects.
    pub fn inspected(&self) -> Bytes {
        self.head.slice(..self.head.len().min(LIMIT))
    }
}

/// Reads a body to its end and throws it away.
pub async fn drain(mut body: Incoming) {
    while let Some(Ok(_)) = body.frame().await {}
}

impl Body for Replay {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        if !self.head.is_empty() {
            let head = std::mem::take(&mut self.head);
            if let Some(share) = &mut self.share {
                share.hold(0);
            }
            return Poll::Ready(Some(Ok(Frame::data(head))));
        }
        if let Some(trailers) = self.trailers.take() {
            return Poll::Ready(Some(Ok(Frame::trailers(trailers))));
        }
        if self.rest.is_end_stream() {
            self.share = None;
            return Poll::Ready(None);
        }
        Poll::Ready(ready!(Pin::new(&mut self.rest).poll_frame(cx)))
    }

    fn is_end_stream(&self) -> bool {
        self.head.is_empty() && self.trailers.is_none() && self.rest.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        let held = self.head.len() as u64;
        if self.rest.is_end_stream() {
            return SizeHint::with_exact(held);
        }
        let rest = self.rest.size_hint();
        let mut hint = SizeHint::new();
        hint.set_lower(held + rest.lower());
        if let Some(upper) = rest.upper() {
            hint.set_upper(held + upper);
        }
        hint
    }
}
