//! Encrypts Tailscale's TCP connections, and sends what goes into them at once.
//!
//! The original leaves the system's default on (Nagle's algorithm): a small packet waits
//! until the relay has confirmed the one before it. Through a relay, that adds up to a whole
//! round trip to every key press and to the confirmations of a download.
use std::any::Any;
use std::io;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::rustls::{crypto::aws_lc_rs, ClientConfig, RootCertStore};
pub use tokio_rustls::{client::TlsStream, rustls::pki_types::ServerName};

pub trait Connection: AsyncRead + AsyncWrite + Unpin + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + 'static> Connection for T {}

pub async fn connect<T: Connection>(name: ServerName<'_>, connection: T) -> io::Result<TlsStream<T>> {
    connect_alpn(name, connection, []).await
}

pub async fn connect_alpn<T: Connection>(name: ServerName<'_>, connection: T, protocols: impl IntoIterator<Item = Vec<u8>>) -> io::Result<TlsStream<T>> {
    // Callers are generic, but all pass a TCP connection.
    if let Some(tcp) = (&connection as &dyn Any).downcast_ref::<TcpStream>() { tcp.set_nodelay(true)?; }
    let roots = RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.into() };
    let mut config = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions().map_err(io::Error::other)?.with_root_certificates(roots).with_no_client_auth();
    config.alpn_protocols.extend(protocols);
    tokio_rustls::TlsConnector::from(Arc::new(config)).connect(name.to_owned(), connection).await
}

/// The name a server's certificate must have.
pub fn server_name(url: &url::Url) -> Option<ServerName<'_>> { ServerName::try_from(url.host_str()?).ok() }
