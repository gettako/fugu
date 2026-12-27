use hyper::{
    Response, StatusCode,
    header::{self, HeaderValue},
};

/// What a refused visitor sees. It never says which rule matched. An empty id is left out.
pub fn refuse(status: StatusCode, id: &str) -> Response<String> {
    let (indonesian, english) = if status == StatusCode::FORBIDDEN {
        ("Permintaan ini diblokir.", "This request was blocked.")
    } else if status == StatusCode::PAYLOAD_TOO_LARGE {
        (
            "Isi permintaan ini terlalu besar.",
            "The content of this request is too large.",
        )
    } else {
        (
            "Permintaan ini belum bisa diperiksa. Coba lagi sebentar lagi.",
            "This request could not be checked. Try again in a moment.",
        )
    };
    let id = if id.is_empty() {
        String::new()
    } else {
        format!("<code>{id}</code>\n")
    };
    let mut response = Response::new(format!(
        r#"<!doctype html>
<html lang="id">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width">
<meta name="color-scheme" content="light dark">
<title>{indonesian}</title>
<style>body{{max-width:32rem;margin:20vh auto;padding:0 1.5rem;font:1.125rem/1.6 system-ui}}</style>
<h1>{indonesian}</h1>
<p lang="en">{english}</p>
{id}</html>
"#
    ));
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
