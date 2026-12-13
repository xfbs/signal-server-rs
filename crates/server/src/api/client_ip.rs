//! The address of the client that sent a request, for limits by IP address.
//!
//! Without a reverse proxy, this is the address of the connection. Behind a
//! reverse proxy, every connection comes from the proxy, so the server reads
//! the client's address from a header that the proxy sets, if the
//! configuration names one. Requests sent over a WebSocket carry the address
//! of the socket.

use super::AppState;
use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::HeaderMap;
use axum::http::request::Parts;
use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

/// Address of the client that sent a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientIp(pub IpAddr);

impl std::fmt::Display for ClientIp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl FromRequestParts<AppState> for ClientIp {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Infallible> {
        if let Some(ip) = parts.extensions.get::<ClientIp>() {
            return Ok(*ip);
        }
        let peer = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ConnectInfo(address)| address.ip());
        let header = state.config.client_ip_header.as_deref();
        Ok(Self(resolve(&parts.headers, header, peer)))
    }
}

/// Picks the client address from the proxy header named `header`, or else
/// the connection's address `peer`.
///
/// Proxies append the address they received a connection from to headers
/// such as `X-Forwarded-For`, so the last address is the one the trusted
/// proxy added. Earlier ones come from the client and could be made up.
fn resolve(headers: &HeaderMap, header: Option<&str>, peer: Option<IpAddr>) -> IpAddr {
    let forwarded = header.and_then(|name| {
        let value = headers.get_all(name).iter().next_back()?.to_str().ok()?;
        value.rsplit(',').next()?.trim().parse().ok()
    });
    forwarded
        .or(peer)
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(values: &[&str]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for value in values {
            headers.append("x-forwarded-for", value.parse().unwrap());
        }
        headers
    }

    #[test]
    fn uses_connection_without_proxy_header() {
        let peer = "192.0.2.1".parse().ok();
        let forwarded = headers(&["198.51.100.7"]);
        assert_eq!(resolve(&forwarded, None, peer), peer.unwrap());
        assert_eq!(
            resolve(&HeaderMap::new(), None, None),
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        );
    }

    #[test]
    fn uses_last_address_from_proxy() {
        let peer = "192.0.2.1".parse().ok();
        let header = Some("X-Forwarded-For");
        let forwarded = headers(&["203.0.113.9, 198.51.100.7"]);
        assert_eq!(
            resolve(&forwarded, header, peer),
            "198.51.100.7".parse::<IpAddr>().unwrap()
        );
        let forwarded = headers(&["203.0.113.9", "2001:db8::1"]);
        assert_eq!(
            resolve(&forwarded, header, peer),
            "2001:db8::1".parse::<IpAddr>().unwrap()
        );
        // A missing or broken header falls back to the connection.
        assert_eq!(resolve(&HeaderMap::new(), header, peer), peer.unwrap());
        assert_eq!(
            resolve(&headers(&["nonsense"]), header, peer),
            peer.unwrap()
        );
    }
}
