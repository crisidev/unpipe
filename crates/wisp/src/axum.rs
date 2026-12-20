//! An axum WebSocket as a session takes it.

use axum::extract::ws::{Message, WebSocket};
use bytes::Bytes;
use futures_util::{Sink, SinkExt, Stream, StreamExt, future};

/// The socket's binary messages until it closes or fails (pings and text
/// dropped), and a sink of binary messages: Wisp::session's source and sink.
pub fn messages(socket: WebSocket) -> (impl Sink<Bytes> + Send + 'static, impl Stream<Item = Bytes> + Send) {
    let (sink, source) = socket.split();
    let source = source
        .take_while(|m| future::ready(matches!(m, Ok(m) if !matches!(m, Message::Close(_)))))
        .filter_map(|m| {
            future::ready(match m {
                Ok(Message::Binary(b)) => Some(b),
                _ => None,
            })
        });
    (sink.with(|b| future::ready(Ok::<_, axum::Error>(Message::Binary(b)))), source)
}
