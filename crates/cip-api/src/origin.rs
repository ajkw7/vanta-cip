//! Keeps other web sites from using a visitor's browser to reach this server.
//! CORS alone does not: it hides responses, but plain-text posts and WebSocket
//! connections are sent anyway.

use axum::extract::{Request, State};
use axum::http::{header, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use cip_worker::is_loopback_bind;
use reqwest::Url;
use serde_json::json;

use crate::{session::session_cookie, AppState};

/// Refuses browser requests from other sites that change something or open a
/// WebSocket. Clients that send no `Origin`, such as scripts, are not affected.
/// Without authentication, also refuses requests for a non-loopback `Host`: a
/// site can point its own name at 127.0.0.1 and then counts as same-origin.
pub(crate) async fn guard(State(state): State<AppState>, request: Request, next: Next) -> Response {
    // HTTP/2 carries the host in the URI.
    let host = request
        .uri()
        .authority()
        .map(|a| a.as_str())
        .or_else(|| request.headers().get(header::HOST)?.to_str().ok());

    if state.auth.config().dev_auth_disabled && !host.is_some_and(is_loopback_host) {
        return refuse("with CIP_DEV_AUTH_DISABLED, only requests to a loopback host are allowed");
    }
    let read_only = matches!(
        *request.method(),
        Method::GET | Method::HEAD | Method::OPTIONS
    );
    if !read_only || request.headers().contains_key(header::UPGRADE) {
        if let Some(origin) = request.headers().get(header::ORIGIN) {
            if !state.cors_origins.contains(origin) && !same_origin(origin, host) {
                return refuse("this origin is not allowed (see CIP_CORS_ORIGINS)");
            }
        } else if session_cookie(&state, request.headers()).is_some() {
            // Browsers attach the cookie on their own, so it must be clear who asks.
            return refuse("requests with a session cookie need an Origin header");
        }
    }
    next.run(request).await
}

fn refuse(error: &str) -> Response {
    (StatusCode::FORBIDDEN, Json(json!({ "error": error }))).into_response()
}

fn is_loopback_host(host: &str) -> bool {
    Url::parse(&format!("http://{host}")).is_ok_and(|url| {
        let name = url.host_str().unwrap_or_default();
        is_loopback_bind(name.trim_start_matches('[').trim_end_matches(']'))
    })
}

/// Compares host and port. The scheme is not compared, because a proxy may have
/// ended TLS: a `Host` without a port means the default one of the origin's scheme.
fn same_origin(origin: &HeaderValue, host: Option<&str>) -> bool {
    let (Some(origin), Some(host)) = (origin.to_str().ok(), host) else {
        return false;
    };
    let Ok(origin) = Url::parse(origin) else {
        return false;
    };
    matches!(origin.scheme(), "http" | "https")
        && Url::parse(&format!("{}://{host}", origin.scheme()))
            .is_ok_and(|url| url.origin() == origin.origin())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{build_router, tests::test_state};
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;

    async fn serve(dev_auth_disabled: bool) -> std::net::SocketAddr {
        let app = build_router(test_state(false, dev_auth_disabled).await);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        addr
    }

    #[test]
    fn same_origin_compares_host_and_port() {
        let same = |origin: &str, host| same_origin(&origin.parse().unwrap(), Some(host));
        assert!(same("http://localhost:8080", "localhost:8080"));
        assert!(same("https://cip.example.com", "cip.example.com"));
        assert!(same("https://cip.example.com", "CIP.example.com:443"));
        assert!(!same("https://cip.example.com", "cip.example.com:8080"));
        assert!(!same("http://localhost:3000", "localhost:8080"));
        assert!(!same("https://evil.test", "cip.example.com"));
        assert!(!same("null", "null"));
        assert!(!same_origin(&"http://localhost".parse().unwrap(), None));
    }

    #[tokio::test]
    async fn websocket_upgrades_check_the_origin() {
        let addr = serve(false).await;
        let own = format!("http://{addr}");
        for (origin, allowed) in [
            (None, true),
            (Some(own.as_str()), true),
            (Some("https://app.example.com"), true),
            (Some("https://evil.example.com"), false),
            (Some("http://127.0.0.1:1"), false),
            (Some("null"), false),
        ] {
            let mut request = format!("ws://{addr}/ws").into_client_request().unwrap();
            if let Some(origin) = origin {
                let origin = origin.parse().unwrap();
                request.headers_mut().insert("origin", origin);
            }
            match tokio_tungstenite::connect_async(request).await {
                Ok(_) => assert!(allowed, "{origin:?}"),
                Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => {
                    assert!(!allowed, "{origin:?}");
                    assert_eq!(resp.status(), 403);
                }
                Err(e) => panic!("{origin:?}: {e}"),
            }
        }
    }

    #[tokio::test]
    async fn other_sites_cannot_change_anything() {
        let addr = serve(true).await;
        let own = format!("http://{addr}");
        let client = reqwest::Client::new();
        let body = r#"{"paths": ["../../testdata/weak.pem"]}"#;
        for (origin, status) in [
            (None, 200),
            (Some(own.as_str()), 200),
            (Some("https://app.example.com"), 200),
            (Some("https://evil.example.com"), 403),
            (Some("null"), 403),
        ] {
            // What a page can send without a preflight: a plain-text body.
            let mut scan = client.post(format!("{own}/scan")).body(body);
            if let Some(origin) = origin {
                scan = scan.header("Origin", origin);
            }
            assert_eq!(scan.send().await.unwrap().status(), status, "{origin:?}");
        }
        let id = uuid::Uuid::new_v4();
        let delete = client
            .delete(format!("{own}/api/v1/schedules/{id}"))
            .header("Origin", "https://evil.example.com");
        assert_eq!(delete.send().await.unwrap().status(), 403);
    }

    #[tokio::test]
    async fn without_auth_only_loopback_hosts_are_served() {
        for (dev_auth_disabled, host, status) in [
            (true, "localhost:8080", 200),
            (true, "127.0.0.1", 200),
            (true, "[::1]:8080", 200),
            (true, "rebound.example.com:8080", 403),
            (true, "127.0.0.1.example.com", 403),
            (false, "cip.example.com", 200),
        ] {
            let addr = serve(dev_auth_disabled).await;
            let resp = reqwest::Client::new()
                .get(format!("http://{addr}/health"))
                .header("Host", host)
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), status, "{host}");
        }
    }
}
