//! Server-rendered pages: plain HTML and one stylesheet, no JavaScript.

use std::time::Duration;

use axum::{
    http::{
        HeaderMap, HeaderName, HeaderValue, StatusCode,
        header::{
            CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, REFERRER_POLICY,
            STRICT_TRANSPORT_SECURITY, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
        },
    },
    response::{IntoResponse, Response},
};

use crate::config::Config;

pub const STYLESHEET: &str = include_str!("../assets/style.css");

/// Our own pages load nothing but the stylesheet and post only to themselves.
const CSP: &str = "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; \
                   frame-ancestors 'none'; base-uri 'none'";

pub fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

pub fn html(cfg: &Config, status: StatusCode, body: String) -> Response {
    let mut res = (status, body).into_response();
    let h = res.headers_mut();
    h.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    security_headers(cfg, h);
    res
}

/// Headers for everything voop answers itself: rendered pages, the
/// stylesheet, health checks and error responses alike. Fields a handler
/// already set (its content type, the stylesheet's caching) are kept.
pub fn security_headers(cfg: &Config, h: &mut HeaderMap) {
    let mut add = |name: HeaderName, value: &'static str| {
        h.entry(name).or_insert(HeaderValue::from_static(value));
    };
    add(CACHE_CONTROL, "no-store");
    add(CONTENT_SECURITY_POLICY, CSP);
    add(X_FRAME_OPTIONS, "DENY");
    add(X_CONTENT_TYPE_OPTIONS, "nosniff");
    add(REFERRER_POLICY, "no-referrer");
    add(
        HeaderName::from_static("cross-origin-opener-policy"),
        "same-origin",
    );
    add(
        HeaderName::from_static("cross-origin-resource-policy"),
        "same-origin",
    );
    if cfg.cookie.secure {
        add(STRICT_TRANSPORT_SECURITY, "max-age=31536000");
    }
}

fn layout(cfg: &Config, page: &str, main_class: &str, body: &str) -> String {
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>{page} - {site}</title>
<link rel="stylesheet" href="/_voop/style.css">
</head>
<body>
<main class="{main_class}">
{body}
</main>
</body>
</html>
"#,
        page = escape(page),
        site = escape(&cfg.title),
    )
}

fn masthead(heading: &str, lede: &str, open: bool, extra: &str) -> String {
    format!(
        r#"<header class="masthead">
<div class="gate{state}" aria-hidden="true"><span class="post"></span><span class="arm"></span></div>
<div class="heading">
<h1>{heading}</h1>
<p class="lede">{lede}</p>
</div>
{extra}</header>"#,
        state = if open { " open" } else { "" },
    )
}

pub fn login(cfg: &Config, next: &str, error: Option<&str>, status: StatusCode) -> Response {
    let alert = error
        .map(|e| format!(r#"<p class="alert" role="alert">{}</p>"#, escape(e)))
        .unwrap_or_default();
    let body = format!(
        r#"{head}
{alert}
<form class="login" method="post" action="/_voop/login">
<input type="hidden" name="next" value="{next}">
<input type="text" name="username" value="{user}" autocomplete="username" hidden>
<label for="password">Password</label>
<input id="password" name="password" type="password" autocomplete="current-password" maxlength="{max}" required autofocus>
<button type="submit">Sign in</button>
</form>"#,
        head = masthead(
            &escape(&cfg.title),
            "Enter the shared password to reach the services behind this gate.",
            false,
            ""
        ),
        next = escape(next),
        user = escape(&cfg.title),
        max = crate::auth::MAX_PASSWORD_LEN,
    );
    html(cfg, status, layout(cfg, "Sign in", "narrow", &body))
}

/// `signed_in` is false for visitors admitted by the IP allowlist: they have
/// nothing to sign out of.
pub fn portal(cfg: &Config, signed_in: bool) -> Response {
    let list = if cfg.routes.is_empty() {
        r#"<p class="empty">No services are configured yet. Add a <code>[[route]]</code> to the voop ConfigMap and it shows up here within a minute.</p>"#.to_string()
    } else {
        let mut items = String::new();
        for r in &cfg.routes {
            items.push_str(&format!(
                r#"<li><a href="{href}"><span class="name">{title}</span><span class="where">{location}</span>{about}</a></li>
"#,
                href = escape(&r.href()),
                title = escape(&r.title),
                location = escape(&r.location()),
                about = r
                    .description
                    .as_deref()
                    .map(|d| format!(r#"<span class="about">{}</span>"#, escape(d)))
                    .unwrap_or_default(),
            ));
        }
        format!("<nav aria-label=\"Services\">\n<ul class=\"services\">\n{items}</ul>\n</nav>")
    };
    let (lede, signout) = if signed_in {
        (
            "The gate is open. Pick a service; signing out closes it again.",
            r#"<form class="signout" method="post" action="/_voop/logout"><button type="submit" class="quiet">Sign out</button></form>
"#,
        )
    } else {
        (
            "Your network is on the allowlist, so no password is needed. Pick a service.",
            "",
        )
    };
    let body = format!(
        "{}\n{list}",
        masthead(&escape(&cfg.title), lede, true, signout)
    );
    html(cfg, StatusCode::OK, layout(cfg, "Services", "wide", &body))
}

pub fn message(
    cfg: &Config,
    status: StatusCode,
    heading: &str,
    text: &str,
    back: bool,
) -> Response {
    let link = if back {
        "\n<p class=\"back\"><a href=\"/_voop/\">Back to services</a></p>"
    } else {
        ""
    };
    let body = format!(
        "{}{link}",
        masthead(&escape(heading), &escape(text), false, "")
    );
    html(cfg, status, layout(cfg, heading, "narrow", &body))
}

pub fn not_found(cfg: &Config, path: &str) -> Response {
    message(
        cfg,
        StatusCode::NOT_FOUND,
        "Nothing is routed here",
        &format!(
            "No service is configured for {path}. Check the address or pick a service from the list."
        ),
        true,
    )
}

pub fn too_many_attempts(cfg: &Config, wait: Duration) -> Response {
    let minutes = wait.as_secs().div_ceil(60).max(1);
    let mut res = message(
        cfg,
        StatusCode::TOO_MANY_REQUESTS,
        "Too many wrong passwords",
        &format!(
            "Sign-in from your address is paused. Try again in {minutes} minute{}.",
            if minutes == 1 { "" } else { "s" }
        ),
        false,
    );
    res.headers_mut()
        .insert("retry-after", HeaderValue::from(wait.as_secs().max(1)));
    res
}
