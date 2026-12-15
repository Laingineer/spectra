use crate::AppState;
use axum::extract::{Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

/// Scripts only from Spectra itself (static/app.js), never inline.
const CSP: &str = "default-src 'none'; img-src 'self'; style-src 'self'; script-src 'self'; \
                   connect-src 'self'; form-action 'self'; \
                   frame-ancestors 'none'; base-uri 'none'";

/// Reject requests for any Host other than our loopback address, and add
/// strict security headers to every response.
pub async fn guard(State(st): State<AppState>, req: Request, next: Next) -> Response {
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("");
    if !st.allowed_hosts.iter().any(|a| a == host) {
        return (
            StatusCode::MISDIRECTED_REQUEST,
            "Spectra only answers on its loopback address.",
        )
            .into_response();
    }
    // Other web sites the user visits can point at 127.0.0.1 too. Turn
    // away anything a browser says came from another site, so a page can't
    // submit forms here (forcing large uploads into memory) or load
    // images to learn what is in the library or which nodes are known.
    if from_other_site(&req, &st.allowed_hosts) {
        return (
            StatusCode::FORBIDDEN,
            "Spectra only answers to its own pages.",
        )
            .into_response();
    }
    if let Some(token) = &st.access_token {
        let ok = req
            .headers()
            .get_all(header::COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(';'))
            .filter_map(|c| c.trim().strip_prefix("spectra_access="))
            .any(|v| ct_eq(v, token));
        if !ok {
            return (
                StatusCode::FORBIDDEN,
                "Spectra only answers to its own app.",
            )
                .into_response();
        }
    }
    // While keys are locked, only the unlock page (and its stylesheet) work.
    let path = req.uri().path();
    if st.node.is_locked()
        && !matches!(
            path,
            "/unlock" | "/static/app.css" | "/static/logo.svg" | "/favicon.ico"
        )
    {
        return axum::response::Redirect::to("/unlock").into_response();
    }
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("same-origin"),
    );
    h.insert(
        header::HeaderName::from_static("cross-origin-opener-policy"),
        HeaderValue::from_static("same-origin"),
    );
    res
}

/// Did a browser send this on behalf of another site? Modern browsers say so
/// in `Sec-Fetch-Site`; older ones send `Origin` on form posts. Requests
/// with neither (typed URLs, bookmarks, non-browser tools) are allowed.
fn from_other_site(req: &Request, allowed_hosts: &[String]) -> bool {
    let h = req.headers();
    if let Some(site) = h.get("sec-fetch-site").and_then(|v| v.to_str().ok()) {
        return !matches!(site, "same-origin" | "none");
    }
    if let Some(origin) = h.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        // "null" is what browsers send from our own pages under
        // `Referrer-Policy: no-referrer`; the CSRF token still guards forms.
        if origin == "null" {
            return false;
        }
        let host = origin.strip_prefix("http://").unwrap_or("");
        return !allowed_hosts.iter().any(|a| a == host);
    }
    false
}

pub fn check_csrf(st: &AppState, token: &str) -> Result<(), crate::pages::AppError> {
    if ct_eq(token, &st.csrf) {
        Ok(())
    } else {
        Err(crate::pages::AppError::forbidden())
    }
}

/// Constant-time string compare.
fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}
