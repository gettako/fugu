use std::net::IpAddr;

use hyper::{
    Response, StatusCode,
    header::{self, HeaderValue},
};

/// Built by `page/build.sh`.
const PAGE: &str = include_str!("page.html");

/// What a refused visitor sees. It never says which rule matched. An empty id is not shown.
pub fn refuse(status: StatusCode, id: &str, client_ip: IpAddr) -> Response<String> {
    const MISTAKE: &str = "If this is a mistake, send these details to the site owner.";
    let (title, hint) = if status == StatusCode::FORBIDDEN {
        ("This request was blocked", MISTAKE)
    } else if status == StatusCode::PAYLOAD_TOO_LARGE {
        ("This request is too large", MISTAKE)
    } else {
        (
            "This request could not be checked",
            "Try again in a moment.",
        )
    };
    let page = PAGE
        .replace("{title}", title)
        .replace("{hint}", hint)
        .replace("{status}", status.as_str())
        .replace("{ip}", &client_ip.to_string())
        .replace("{id}", id);
    let mut response = Response::new(page);
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if status == StatusCode::SERVICE_UNAVAILABLE {
        headers.insert(header::RETRY_AFTER, HeaderValue::from_static("5"));
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_page_is_filled_in_and_loads_nothing() {
        for (status, title) in [
            (StatusCode::FORBIDDEN, "This request was blocked"),
            (StatusCode::PAYLOAD_TOO_LARGE, "This request is too large"),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "This request could not be checked",
            ),
        ] {
            let page = refuse(status, "01TEST", IpAddr::from([192, 0, 2, 7])).into_body();
            assert_eq!(page.matches(title).count(), 2, "{page}");
            assert!(page.contains(">01TEST</dd>"), "{page}");
            assert!(page.contains(">192.0.2.7</dd>"), "{page}");
            assert!(
                page.contains(&format!(">{}</dd>", status.as_u16())),
                "{page}"
            );
            for left in ["{title}", "{hint}", "{id}", "{ip}", "{status}", "{style}"] {
                assert!(!page.contains(left), "{left}");
            }
            // A protected site may forbid scripts, and may be the only host a visitor can reach.
            for loads in ["<script", "<link", "src=", "url(", "@import"] {
                assert!(!page.contains(loads), "{loads}");
            }
            // The one link does not tell Tako which site it was on.
            assert_eq!(page.matches("href=").count(), 1);
            assert!(page.contains(r#"href="https://gettako.dev" rel="noreferrer""#));
        }
    }
}
