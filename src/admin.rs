//! Server-rendered admin UI.
//!
//! No JavaScript: a signed, HttpOnly, SameSite=Strict cookie carries the
//! session; every mutation is a normal form POST. The admin token itself is
//! only used to verify the login form and to sign the session cookie, so a
//! stolen cookie expires after `ADMIN_SESSION_TTL_SECONDS` and cannot be
//! replayed after the token is rotated.
//!
//! The JSON API keeps using `Authorization: Bearer`. This module only renders
//! HTML and calls the same record functions the API uses.

use axum::{
    extract::{Form, Path as AxumPath, Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Redirect, Response},
};
use hmac::{Hmac, Mac};
use serde::Deserialize;
use sha2_hmac::Sha256;
use subtle::ConstantTimeEq;

use crate::{
    copy, count_revocable_invites, encode_minimal, html_error,
    invite_detail as fetch_invite_detail, is_authorized, list_invites_records, now_ts,
    onboarding_summary, page_admin,
    password_reset::{self, CreatePasswordResetRequest, PasswordResetListRecord},
    rotate_invite_record, AppError, AppState, Config, CreateInviteRequest, InviteRecord,
};

const SESSION_COOKIE: &str = "portal_admin";
pub(crate) const SESSION_TTL_SECONDS: i64 = 12 * 60 * 60;
const MAX_LOGIN_FAILURES: u32 = 5;
const LOGIN_LOCKOUT_SECONDS: i64 = 300;
const MAX_NOTE_CHARS: usize = 500;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Deserialize)]
pub(crate) struct AdminLoginForm {
    token: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct AdminCreateInviteForm {
    created_by: Option<String>,
    note: Option<String>,
    expires_in_hours: Option<i64>,
    use_limit: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct AdminCreateResetForm {
    user_id: String,
    created_by: Option<String>,
    note: Option<String>,
    expires_in_hours: Option<i64>,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct AdminActionForm {
    reason: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct AdminExtendForm {
    extend_hours: Option<i64>,
    reason: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct AdminQuery {
    invite_status: Option<String>,
    reset_status: Option<String>,
    invite_page: Option<i64>,
    reset_page: Option<i64>,
    invite_q: Option<String>,
    reset_q: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct AdminPreviewQuery {
    state: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct AdminBulkForm {
    confirm: Option<String>,
    reason: Option<String>,
}

const PAGE_SIZE: i64 = 50;
const INVITE_STATUSES: &[(&str, &str)] = &[
    ("active", "Active"),
    ("all", "All"),
    ("expired", "Expired"),
    ("revoked", "Revoked"),
    ("used", "Used"),
];
const RESET_STATUSES: &[(&str, &str)] = &[
    ("active", "Active"),
    ("all", "All"),
    ("expired", "Expired"),
    ("revoked", "Revoked"),
    ("redeemed", "Redeemed"),
];

struct AdminView {
    invite_status: String,
    reset_status: String,
    invite_page: i64,
    reset_page: i64,
    invite_search: String,
    reset_search: String,
}

impl AdminView {
    fn from_query(query: &AdminQuery) -> Self {
        Self {
            invite_status: clean_status(query.invite_status.as_deref(), INVITE_STATUSES, "active"),
            reset_status: clean_status(query.reset_status.as_deref(), RESET_STATUSES, "active"),
            invite_page: clean_page(query.invite_page),
            reset_page: clean_page(query.reset_page),
            invite_search: clean_search(query.invite_q.as_deref()),
            reset_search: clean_search(query.reset_q.as_deref()),
        }
    }

    fn invite_offset(&self) -> i64 {
        (self.invite_page - 1) * PAGE_SIZE
    }

    fn reset_offset(&self) -> i64 {
        (self.reset_page - 1) * PAGE_SIZE
    }

    fn invite_search(&self) -> Option<&str> {
        (!self.invite_search.is_empty()).then_some(self.invite_search.as_str())
    }

    fn reset_search(&self) -> Option<&str> {
        (!self.reset_search.is_empty()).then_some(self.reset_search.as_str())
    }
}

fn clean_search(value: Option<&str>) -> String {
    value
        .map(|value| value.trim().chars().take(100).collect())
        .unwrap_or_default()
}

fn url_encode(value: &str) -> String {
    let mut out = String::new();
    for byte in value.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(*byte, b'-' | b'_' | b'.' | b'~') {
            out.push(*byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn clean_status(value: Option<&str>, allowed: &[(&str, &str)], default: &str) -> String {
    value
        .filter(|value| allowed.iter().any(|(name, _)| name == value))
        .unwrap_or(default)
        .to_owned()
}

fn clean_page(value: Option<i64>) -> i64 {
    value.unwrap_or(1).clamp(1, 10_000)
}

fn status_options(selected: &str, allowed: &[(&str, &str)]) -> String {
    allowed
        .iter()
        .map(|(value, label)| {
            format!(
                r#"<option value="{value}"{selected}>{label}</option>"#,
                selected = if *value == selected { " selected" } else { "" },
            )
        })
        .collect()
}

fn sign_session(config: &Config, issued_at: i64) -> String {
    let mut mac = HmacSha256::new_from_slice(config.admin_token.as_bytes())
        .expect("HMAC accepts keys of any length");
    mac.update(b"invite-portal-admin-session\0");
    mac.update(issued_at.to_string().as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

fn session_is_valid(config: &Config, value: &str) -> bool {
    let Some((issued_at, signature)) = value.split_once('.') else {
        return false;
    };
    let Ok(issued_at) = issued_at.parse::<i64>() else {
        return false;
    };
    if (now_ts() - issued_at).abs() > SESSION_TTL_SECONDS {
        return false;
    }
    let expected = sign_session(config, issued_at);
    expected.as_bytes().ct_eq(signature.as_bytes()).into()
}

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    raw.split(';').find_map(|part| {
        let (key, value) = part.trim().split_once('=')?;
        (key == name).then(|| value.to_owned())
    })
}

fn is_secure_cookie(config: &Config) -> bool {
    config
        .public_base_url
        .as_deref()
        .is_some_and(|url| url.starts_with("https://"))
}

pub(crate) fn session_cookie_header(config: &Config, issued_at: i64) -> HeaderValue {
    let secure = if is_secure_cookie(config) {
        "; Secure"
    } else {
        ""
    };
    HeaderValue::from_str(&format!(
        "{SESSION_COOKIE}={issued_at}.{}; Path=/admin; Max-Age={SESSION_TTL_SECONDS}; HttpOnly; SameSite=Strict{secure}",
        sign_session(config, issued_at)
    ))
    .expect("session cookie is valid ASCII")
}

fn set_session_cookie(config: &Config) -> HeaderValue {
    session_cookie_header(config, now_ts())
}

fn clear_session_cookie(config: &Config) -> HeaderValue {
    let secure = if is_secure_cookie(config) {
        "; Secure"
    } else {
        ""
    };
    HeaderValue::from_str(&format!(
        "{SESSION_COOKIE}=; Path=/admin; Max-Age=0; HttpOnly; SameSite=Strict{secure}"
    ))
    .expect("clear cookie is valid ASCII")
}

pub(crate) fn has_admin_session(headers: &HeaderMap, config: &Config) -> bool {
    if is_authorized(headers, &config.admin_token) {
        return true;
    }
    cookie_value(headers, SESSION_COOKIE)
        .as_deref()
        .is_some_and(|value| session_is_valid(config, value))
}

fn post_is_same_origin(headers: &HeaderMap) -> bool {
    let site = headers
        .get("sec-fetch-site")
        .and_then(|value| value.to_str().ok());
    if site == Some("cross-site") {
        return false;
    }
    if site == Some("same-origin") {
        return true;
    }

    let Some(host) = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };
    let Some(origin) = headers
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };

    origin == format!("https://{host}") || origin == format!("http://{host}")
}

fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn redirect(location: &str) -> Response {
    no_store(Redirect::to(location).into_response())
}

fn login_html(config: &Config, error: Option<&str>) -> String {
    let notice = error
        .map(|message| {
            format!(
                r#"<div class="notice error form-error" role="alert">{}</div>"#,
                encode_minimal(message)
            )
        })
        .unwrap_or_default();

    format!(
        r#"
<div class="card login-card">
  <h1>{title}</h1>
  <p>Enter the portal admin token. It is kept in the secrets store and is never shown again by this page.</p>
  {notice}
  <form method="post" action="/admin/login" autocomplete="off">
    <label for="token">Admin token</label>
    <input id="token" name="token" type="password" required autofocus autocapitalize="off" spellcheck="false">
    <button type="submit">Sign in</button>
  </form>
  <p class="muted small">The session lasts 12 hours and is bound to this browser.</p>
</div>
"#,
        title = encode_minimal(&config.portal_title),
    )
}

pub(crate) async fn login_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if has_admin_session(&headers, &state.config) {
        return redirect("/admin");
    }
    no_store(
        (
            StatusCode::OK,
            page_admin("Admin sign in", &login_html(&state.config, None)),
        )
            .into_response(),
    )
}

pub(crate) async fn login_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<AdminLoginForm>,
) -> Response {
    if !post_is_same_origin(&headers) {
        return no_store(
            (
                StatusCode::FORBIDDEN,
                page_admin(
                    "Admin sign in",
                    &login_html(&state.config, Some("Request rejected: bad origin.")),
                ),
            )
                .into_response(),
        );
    }

    let now = now_ts();
    if let Ok(guard) = state.login.lock() {
        if guard.blocked_until > now {
            let retry_after = (guard.blocked_until - now).max(1);
            let mut response = no_store(
                (
                    StatusCode::TOO_MANY_REQUESTS,
                    page_admin(
                        "Admin sign in",
                        &login_html(
                            &state.config,
                            Some("Too many failed attempts. Wait a few minutes and try again."),
                        ),
                    ),
                )
                    .into_response(),
            );
            if let Ok(value) = HeaderValue::from_str(&retry_after.to_string()) {
                response.headers_mut().insert(header::RETRY_AFTER, value);
            }
            return response;
        }
    }

    let supplied = form.token.trim();
    if supplied
        .as_bytes()
        .ct_eq(state.config.admin_token.as_bytes())
        .into()
    {
        if let Ok(mut guard) = state.login.lock() {
            guard.failures = 0;
            guard.blocked_until = 0;
        }
        let mut response = redirect("/admin");
        response
            .headers_mut()
            .insert(header::SET_COOKIE, set_session_cookie(&state.config));
        return response;
    }

    if let Ok(mut guard) = state.login.lock() {
        guard.failures += 1;
        if guard.failures >= MAX_LOGIN_FAILURES {
            guard.failures = 0;
            guard.blocked_until = now + LOGIN_LOCKOUT_SECONDS;
        }
    }

    no_store(
        (
            StatusCode::UNAUTHORIZED,
            page_admin(
                "Admin sign in",
                &login_html(&state.config, Some("That token was not accepted.")),
            ),
        )
            .into_response(),
    )
}

pub(crate) async fn logout(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if !post_is_same_origin(&headers) {
        return no_store(html_error(
            StatusCode::FORBIDDEN,
            "Forbidden",
            copy::ERROR_CARD,
        ));
    }
    let mut response = redirect("/admin/login");
    response
        .headers_mut()
        .insert(header::SET_COOKIE, clear_session_cookie(&state.config));
    response
}

fn format_ts(ts: i64) -> String {
    let days = ts.div_euclid(86_400);
    let seconds = ts.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02} UTC",
        seconds / 3600,
        (seconds % 3600) / 60
    )
}

// Howard Hinnant's civil_from_days, without a date crate.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    (year + i64::from(month <= 2), month as u32, day as u32)
}

fn invite_status(record: &InviteRecord, now: i64) -> &'static str {
    if record.revoked_at.is_some() {
        "revoked"
    } else if record.expires_at <= now {
        "expired"
    } else if record.use_limit > 0 && record.use_count >= record.use_limit {
        "used"
    } else if record.claimed_at.is_some() {
        "claimed"
    } else {
        "active"
    }
}

fn reset_status(record: &PasswordResetListRecord, now: i64) -> &'static str {
    if record.revoked_at.is_some() {
        "revoked"
    } else if record.redeemed_at.is_some() {
        "redeemed"
    } else if record.expires_at <= now {
        "expired"
    } else {
        "active"
    }
}

fn badge(status: &str) -> String {
    format!(
        r#"<span class="status status-{}">{}</span>"#,
        status,
        encode_minimal(status)
    )
}

fn nav(config: &Config) -> String {
    format!(
        r#"<header class="admin-header">
  <h1>{title} admin</h1>
  <div class="admin-toolbar">
    <a class="button secondary small" href="/">Public portal</a>
    <form class="inline-form" method="post" action="/admin/logout">
      <button class="secondary small" type="submit">Sign out</button>
    </form>
  </div>
</header>"#,
        title = encode_minimal(&config.portal_title),
    )
}

fn invite_rows(records: &[InviteRecord], now: i64) -> String {
    let mut rows = String::new();
    for record in records {
        let status = invite_status(record, now);
        let active = status == "active" || status == "claimed";
        let id = encode_minimal(&record.invite_id);
        let actions = if active {
            format!(
                r#"<div class="row-actions">
<a class="secondary small" href="/admin/ui/invites/{id}/detail">Details</a>
<form class="inline-form" method="post" action="/admin/ui/invites/{id}/expire"><input type="hidden" name="reason" value="expired in admin UI"><button class="danger small" type="submit">Expire</button></form>
<form class="inline-form" method="post" action="/admin/ui/invites/{id}/revoke"><input type="hidden" name="reason" value="revoked in admin UI"><button class="danger small" type="submit">Revoke</button></form>
<form class="inline-form" method="post" action="/admin/ui/invites/{id}/rotate"><input type="hidden" name="reason" value="rotated in admin UI"><button class="secondary small" type="submit">New link</button></form>
<form class="inline-form extend-form" method="post" action="/admin/ui/invites/{id}/extend"><input type="number" name="extend_hours" min="1" max="8760" value="24" aria-label="Extend hours"><input type="hidden" name="reason" value="extended in admin UI"><button class="secondary small" type="submit">Extend</button></form>
</div>"#,
                id = id,
            )
        } else {
            format!(
                r#"<div class="row-actions"><a class="secondary small" href="/admin/ui/invites/{id}/detail">Details</a></div>"#,
                id = id,
            )
        };
        let uses = if record.use_limit == 0 {
            format!("{} / unlimited", record.use_count)
        } else {
            format!("{} / {}", record.use_count, record.use_limit)
        };
        let note = record
            .note
            .as_deref()
            .map(encode_minimal)
            .unwrap_or_default();
        let failure = record
            .last_failure_reason
            .as_deref()
            .map(|reason| {
                format!(
                    r#"<div class="muted small">Last failure: {}</div>"#,
                    encode_minimal(reason)
                )
            })
            .unwrap_or_default();

        rows.push_str(&format!(
            r#"<tr>
  <td><code>{id}</code><div class="muted small">{preview}…</div>{failure}</td>
  <td>{status}</td>
  <td class="col-secondary">{uses}<div class="muted small">by {created_by}</div></td>
  <td>{expires}<div class="muted small">created {created}</div></td>
  <td class="col-secondary">{note}</td>
  <td class="actions-cell">{actions}</td>
</tr>"#,
            id = id,
            preview = encode_minimal(&record.token_preview),
            failure = failure,
            status = badge(status),
            uses = encode_minimal(&uses),
            created_by = encode_minimal(&record.created_by),
            expires = format_ts(record.expires_at),
            created = format_ts(record.created_at),
            note = note,
            actions = actions,
        ));
    }

    if rows.is_empty() {
        rows.push_str(r#"<tr><td colspan="6" class="muted">No invites yet.</td></tr>"#);
    }

    format!(
        r#"<div class="table-wrap"><table>
<thead><tr><th>Invite</th><th>Status</th><th class="col-secondary">Uses</th><th>Expiry</th><th class="col-secondary">Note</th><th>Actions</th></tr></thead>
<tbody>{rows}</tbody></table></div>"#
    )
}

fn reset_rows(records: &[PasswordResetListRecord], now: i64) -> String {
    let mut rows = String::new();
    for record in records {
        let status = reset_status(record, now);
        let active = status == "active";
        let id = encode_minimal(&record.reset_id);
        let actions = if active {
            format!(
                r#"<div class="row-actions">
<a class="secondary small" href="/admin/ui/resets/{id}/detail">Details</a>
<form class="inline-form" method="post" action="/admin/ui/resets/{id}/expire"><input type="hidden" name="reason" value="expired in admin UI"><button class="danger small" type="submit">Expire</button></form>
<form class="inline-form" method="post" action="/admin/ui/resets/{id}/revoke"><input type="hidden" name="reason" value="revoked in admin UI"><button class="danger small" type="submit">Revoke</button></form>
<form class="inline-form" method="post" action="/admin/ui/resets/{id}/rotate"><input type="hidden" name="reason" value="rotated in admin UI"><button class="secondary small" type="submit">New link</button></form>
<form class="inline-form extend-form" method="post" action="/admin/ui/resets/{id}/extend"><input type="number" name="extend_hours" min="1" max="8760" value="24" aria-label="Extend hours"><input type="hidden" name="reason" value="extended in admin UI"><button class="secondary small" type="submit">Extend</button></form>
</div>"#,
                id = id,
            )
        } else {
            format!(
                r#"<div class="row-actions"><a class="secondary small" href="/admin/ui/resets/{id}/detail">Details</a></div>"#,
                id = id,
            )
        };
        let note = record
            .note
            .as_deref()
            .map(encode_minimal)
            .unwrap_or_default();
        let failure = record
            .last_failure_reason
            .as_deref()
            .map(|reason| {
                format!(
                    r#"<div class="muted small">Last failure: {}</div>"#,
                    encode_minimal(reason)
                )
            })
            .unwrap_or_default();

        rows.push_str(&format!(
            r#"<tr>
  <td><code>{id}</code><div class="muted small">{preview}…</div>{failure}</td>
  <td>{status}</td>
  <td class="col-secondary"><code>{user_id}</code><div class="muted small">by {created_by}</div></td>
  <td>{expires}<div class="muted small">created {created}</div></td>
  <td class="col-secondary">{note}</td>
  <td class="actions-cell">{actions}</td>
</tr>"#,
            id = id,
            preview = encode_minimal(&record.token_preview),
            failure = failure,
            status = badge(status),
            user_id = encode_minimal(&record.user_id),
            created_by = encode_minimal(&record.created_by),
            expires = format_ts(record.expires_at),
            created = format_ts(record.created_at),
            note = note,
            actions = actions,
        ));
    }

    if rows.is_empty() {
        rows.push_str(r#"<tr><td colspan="6" class="muted">No password resets yet.</td></tr>"#);
    }

    format!(
        r#"<div class="table-wrap"><table>
<thead><tr><th>Reset</th><th>Status</th><th class="col-secondary">User</th><th>Expiry</th><th class="col-secondary">Note</th><th>Actions</th></tr></thead>
<tbody>{rows}</tbody></table></div>"#
    )
}

fn admin_query_url(view: &AdminView, anchor: &str, invite_page: i64, reset_page: i64) -> String {
    format!(
        "/admin?invite_status={}&reset_status={}&invite_page={}&reset_page={}&invite_q={}&reset_q={}#{}",
        url_encode(&view.invite_status),
        url_encode(&view.reset_status),
        invite_page,
        reset_page,
        url_encode(&view.invite_search),
        url_encode(&view.reset_search),
        anchor,
    )
}

fn pager(anchor: &str, view: &AdminView, more: bool) -> String {
    let page = if anchor == "invites" {
        view.invite_page
    } else {
        view.reset_page
    };
    let mut parts = Vec::new();
    if page > 1 {
        let href = if anchor == "invites" {
            admin_query_url(view, anchor, page - 1, view.reset_page)
        } else {
            admin_query_url(view, anchor, view.invite_page, page - 1)
        };
        parts.push(format!(
            r#"<a class="secondary small" href="{href}">Previous</a>"#
        ));
    }
    if more {
        let href = if anchor == "invites" {
            admin_query_url(view, anchor, page + 1, view.reset_page)
        } else {
            admin_query_url(view, anchor, view.invite_page, page + 1)
        };
        parts.push(format!(
            r#"<a class="secondary small" href="{href}">Next</a>"#
        ));
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!(
            r#"<div class="pager"><span class="muted">Page {page}</span> {}</div>"#,
            parts.join(" ")
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn dashboard_html(
    config: &Config,
    invites: &[InviteRecord],
    resets: &[PasswordResetListRecord],
    error: Option<&str>,
    view: &AdminView,
    invite_more: bool,
    reset_more: bool,
    invite_revocable: i64,
    reset_revocable: i64,
) -> String {
    let now = now_ts();
    let active_invites = invites
        .iter()
        .filter(|record| invite_status(record, now) == "active")
        .count();
    let active_resets = resets
        .iter()
        .filter(|record| reset_status(record, now) == "active")
        .count();
    let invite_filter = format!(
        r#"<form class="filter-form" method="get" action="/admin#invites">
  <label for="invite-status">Status</label>
  <select id="invite-status" name="invite_status">{}</select>
  <label for="invite-q">Search</label>
  <input id="invite-q" name="invite_q" value="{}" maxlength="100" placeholder="note, id, preview">
  <input type="hidden" name="reset_status" value="{}">
  <input type="hidden" name="reset_q" value="{}">
  <button class="secondary small" type="submit">Filter</button>
</form>
<p class="small"><a href="/admin/export/invites?status={}&search={}">Export CSV</a></p>"#,
        status_options(&view.invite_status, INVITE_STATUSES),
        encode_minimal(&view.invite_search),
        encode_minimal(&view.reset_status),
        encode_minimal(&view.reset_search),
        url_encode(&view.invite_status),
        url_encode(&view.invite_search),
    );
    let reset_filter = format!(
        r#"<form class="filter-form" method="get" action="/admin#resets">
  <label for="reset-status">Status</label>
  <select id="reset-status" name="reset_status">{}</select>
  <label for="reset-q">Search</label>
  <input id="reset-q" name="reset_q" value="{}" maxlength="100" placeholder="user, note, id, preview">
  <input type="hidden" name="invite_status" value="{}">
  <input type="hidden" name="invite_q" value="{}">
  <button class="secondary small" type="submit">Filter</button>
</form>
<p class="small"><a href="/admin/export/resets?status={}&search={}">Export CSV</a></p>"#,
        status_options(&view.reset_status, RESET_STATUSES),
        encode_minimal(&view.reset_search),
        encode_minimal(&view.invite_status),
        encode_minimal(&view.invite_search),
        url_encode(&view.reset_status),
        url_encode(&view.reset_search),
    );
    let invite_pager = pager("invites", view, invite_more);
    let reset_pager = pager("resets", view, reset_more);
    let notice = error
        .map(|message| {
            format!(
                r#"<div class="notice error form-error" role="alert">{}</div>"#,
                encode_minimal(message)
            )
        })
        .unwrap_or_default();

    format!(
        r#"{nav}
{notice}
<div class="admin-grid">
  <section class="card" id="invites">
    <h2>Invites</h2>
    {invite_filter}
    <p class="muted">{} active in this view, {} shown. Invite links are stored as hashes only; use <strong>New link</strong> to mint a replacement.</p>
    <details>
      <summary>Create invite</summary>
      <form method="post" action="/admin/ui/invites">
        <label for="invite-note">Note</label>
        <input id="invite-note" name="note" maxlength="500" placeholder="Who is this for?">
        <label for="invite-uses">Use limit</label>
        <input id="invite-uses" name="use_limit" type="number" min="0" value="1">
        <p class="form-hint">0 means unlimited uses. Default is 1.</p>
        <label for="invite-ttl">Expires in hours</label>
        <input id="invite-ttl" name="expires_in_hours" type="number" min="1" value="{}">
        <label for="invite-by">Created by</label>
        <input id="invite-by" name="created_by" value="ops">
        <button type="submit">Create invite</button>
      </form>
    </details>
    {invite_pager}
    <details class="danger-zone">
      <summary>Revoke every invite</summary>
      <p class="muted small">This will revoke {invite_revocable} invite(s). Terminal.</p>
      <form method="post" action="/admin/ui/invites/revoke-all" autocomplete="off">
        <input type="hidden" name="reason" value="revoked in admin UI">
        <label for="invite-confirm">Type <code>revoke all</code> to confirm</label>
        <input id="invite-confirm" name="confirm" required autocapitalize="off" spellcheck="false" placeholder="revoke all">
        <button class="danger" type="submit">Revoke all invites</button>
      </form>
    </details>
    {}
  </section>

  <section class="card" id="resets">
    <h2>Password resets</h2>
    {reset_filter}
    <p class="muted">{} active in this view, {} shown. Reset links are single-use and hashed at rest.</p>
    <details>
      <summary>Create password reset</summary>
      <form method="post" action="/admin/ui/resets">
        <label for="reset-user">Matrix user ID</label>
        <input id="reset-user" name="user_id" required placeholder="@user:example.com" autocapitalize="off" spellcheck="false">
        <label for="reset-note">Note</label>
        <input id="reset-note" name="note" maxlength="500" placeholder="Why is this reset being issued?">
        <label for="reset-ttl">Expires in hours</label>
        <input id="reset-ttl" name="expires_in_hours" type="number" min="1" value="{}">
        <label for="reset-by">Created by</label>
        <input id="reset-by" name="created_by" value="ops">
        <button type="submit">Create reset link</button>
      </form>
    </details>
    {reset_pager}
    <details class="danger-zone">
      <summary>Revoke every reset link</summary>
      <p class="muted small">This will revoke {reset_revocable} reset link(s). Terminal.</p>
      <form method="post" action="/admin/ui/resets/revoke-all" autocomplete="off">
        <input type="hidden" name="reason" value="revoked in admin UI">
        <label for="reset-confirm">Type <code>revoke all</code> to confirm</label>
        <input id="reset-confirm" name="confirm" required autocapitalize="off" spellcheck="false" placeholder="revoke all">
        <button class="danger" type="submit">Revoke all reset links</button>
      </form>
    </details>
    {}
  </section>
</div>
<p class="muted"><a href="/admin/preview/invite">Preview invite states</a> · <a href="/admin/preview/reset">Preview reset states</a></p>"#,
        active_invites,
        invites.len(),
        config.default_invite_ttl_hours,
        invite_rows(invites, now),
        active_resets,
        resets.len(),
        config.default_password_reset_ttl_hours,
        reset_rows(resets, now),
        nav = nav(config),
        invite_filter = invite_filter,
        reset_filter = reset_filter,
        invite_pager = invite_pager,
        reset_pager = reset_pager,
        invite_revocable = invite_revocable,
        reset_revocable = reset_revocable,
    )
}

pub(crate) async fn dashboard(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<AdminQuery>,
) -> Response {
    if !has_admin_session(&headers, &state.config) {
        return redirect("/admin/login");
    }

    let view = AdminView::from_query(&query);
    let mut invites = match list_invites_records(
        &state.config.database_path,
        Some(&view.invite_status),
        PAGE_SIZE + 1,
        view.invite_offset(),
        view.invite_search(),
    ) {
        Ok(records) => records,
        Err(err) => {
            return no_store(html_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                copy::ERROR_TITLE,
                &format!(
                    r#"<div class="card"><h1>{}</h1><p>{}</p></div>"#,
                    copy::ERROR_TITLE,
                    encode_minimal(&err.to_string())
                ),
            ))
        }
    };
    let invite_more = invites.len() as i64 > PAGE_SIZE;
    invites.truncate(PAGE_SIZE as usize);

    let mut resets = match password_reset::list_password_resets_records(
        &state.config.database_path,
        Some(&view.reset_status),
        PAGE_SIZE + 1,
        view.reset_offset(),
        view.reset_search(),
    ) {
        Ok(records) => records,
        Err(err) => {
            return no_store(html_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                copy::ERROR_TITLE,
                &format!(
                    r#"<div class="card"><h1>{}</h1><p>{}</p></div>"#,
                    copy::ERROR_TITLE,
                    encode_minimal(&err.to_string())
                ),
            ))
        }
    };
    let reset_more = resets.len() as i64 > PAGE_SIZE;
    resets.truncate(PAGE_SIZE as usize);

    let invite_revocable = count_revocable_invites(&state.config.database_path).unwrap_or(0);
    let reset_revocable =
        password_reset::count_revocable_password_resets(&state.config.database_path).unwrap_or(0);

    no_store(
        (
            StatusCode::OK,
            page_admin(
                "Admin",
                &dashboard_html(
                    &state.config,
                    &invites,
                    &resets,
                    None,
                    &view,
                    invite_more,
                    reset_more,
                    invite_revocable,
                    reset_revocable,
                ),
            ),
        )
            .into_response(),
    )
}

fn clean_note(note: Option<String>) -> Result<Option<String>, String> {
    let note = note
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty());
    if note
        .as_ref()
        .is_some_and(|value| value.chars().count() > MAX_NOTE_CHARS)
    {
        return Err(format!(
            "Note must be {MAX_NOTE_CHARS} characters or fewer."
        ));
    }
    Ok(note)
}

fn clean_actor(actor: Option<String>) -> Result<String, String> {
    let actor = actor
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "admin-ui".to_owned());
    if actor.chars().count() > 100 {
        return Err("Created by must be 100 characters or fewer.".to_owned());
    }
    Ok(actor)
}

fn admin_error_html(title: &str, message: &str) -> String {
    format!(
        r#"<div class="card"><h1>{title}</h1><div class="notice error">{message}</div><p><a href="/admin">Back to admin</a></p></div>"#,
        title = encode_minimal(title),
        message = encode_minimal(message),
    )
}

fn result_html(title: &str, label: &str, url: &str, expires_at: i64, extra: &str) -> String {
    format!(
        r#"
<div class="card">
  <h1>{title}</h1>
  <div class="notice success">Copy this link now. Only a hash is stored, so it cannot be shown again. Rotate or create another to mint a replacement.</div>
  <label for="created-link">{label}</label>
  <input id="created-link" class="result-url" type="text" readonly value="{url}">
  <dl class="kv">
    <dt>Expires</dt><dd>{expires}</dd>
    {extra}
  </dl>
  <div class="actions">
    <a class="primary" href="/admin">Back to admin</a>
  </div>
</div>
"#,
        title = encode_minimal(title),
        label = encode_minimal(label),
        url = encode_minimal(url),
        expires = format_ts(expires_at),
        extra = extra,
    )
}

pub(crate) async fn create_invite(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<AdminCreateInviteForm>,
) -> Response {
    if !has_admin_session(&headers, &state.config) {
        return redirect("/admin/login");
    }
    if !post_is_same_origin(&headers) {
        return no_store(html_error(
            StatusCode::FORBIDDEN,
            "Forbidden",
            copy::ERROR_CARD,
        ));
    }

    let note = match clean_note(form.note) {
        Ok(note) => note,
        Err(message) => {
            return no_store(
                (
                    StatusCode::BAD_REQUEST,
                    page_admin(
                        "Create invite",
                        &admin_error_html("Invite not created", &message),
                    ),
                )
                    .into_response(),
            )
        }
    };
    let created_by = match clean_actor(form.created_by) {
        Ok(actor) => actor,
        Err(message) => {
            return no_store(
                (
                    StatusCode::BAD_REQUEST,
                    page_admin(
                        "Create invite",
                        &admin_error_html("Invite not created", &message),
                    ),
                )
                    .into_response(),
            )
        }
    };
    if form.expires_in_hours.is_some_and(|hours| hours < 1) {
        return no_store(
            (
                StatusCode::BAD_REQUEST,
                page_admin(
                    "Create invite",
                    &admin_error_html("Invite not created", "Expiry must be at least 1 hour."),
                ),
            )
                .into_response(),
        );
    }
    if form.use_limit.is_some_and(|limit| limit < 0) {
        return no_store(
            (
                StatusCode::BAD_REQUEST,
                page_admin(
                    "Create invite",
                    &admin_error_html("Invite not created", "Use limit cannot be negative."),
                ),
            )
                .into_response(),
        );
    }

    match crate::create_invite_record(
        state.config.clone(),
        CreateInviteRequest {
            created_by: Some(created_by),
            note,
            expires_in_hours: form.expires_in_hours,
            use_limit: form.use_limit,
        },
    ) {
        Ok(response) => no_store(
            (
                StatusCode::CREATED,
                page_admin(
                    "Invite created",
                    &result_html(
                        "Invite created",
                        "Invite link",
                        &response.invite_url,
                        response.expires_at,
                        &format!(
                            "<dt>Uses</dt><dd>{}</dd>",
                            if response.use_limit == 0 {
                                "Unlimited".to_owned()
                            } else {
                                response.use_limit.to_string()
                            }
                        ),
                    ),
                ),
            )
                .into_response(),
        ),
        Err(err) => no_store((
            StatusCode::INTERNAL_SERVER_ERROR,
            page_admin(
                "Create invite",
                &format!(
                    r#"<div class="card"><h1>Invite not created</h1><div class="notice error">{}</div><p><a href="/admin">Back to admin</a></p></div>"#,
                    encode_minimal(&err.to_string())
                ),
            ),
        )
            .into_response()),
    }
}

pub(crate) async fn create_reset(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<AdminCreateResetForm>,
) -> Response {
    if !has_admin_session(&headers, &state.config) {
        return redirect("/admin/login");
    }
    if !post_is_same_origin(&headers) {
        return no_store(html_error(
            StatusCode::FORBIDDEN,
            "Forbidden",
            copy::ERROR_CARD,
        ));
    }
    if state.config.synapse_admin_access_token.is_none() {
        return no_store((
            StatusCode::BAD_REQUEST,
            page_admin(
                "Create reset",
                r#"<div class="card"><h1>Reset not created</h1><div class="notice error">SYNAPSE_ADMIN_ACCESS_TOKEN is not configured.</div><p><a href="/admin">Back to admin</a></p></div>"#,
            ),
        )
            .into_response());
    }

    let note = match clean_note(form.note) {
        Ok(note) => note,
        Err(message) => {
            return no_store(
                (
                    StatusCode::BAD_REQUEST,
                    page_admin(
                        "Create reset",
                        &admin_error_html("Reset not created", &message),
                    ),
                )
                    .into_response(),
            )
        }
    };
    let created_by = match clean_actor(form.created_by) {
        Ok(actor) => actor,
        Err(message) => {
            return no_store(
                (
                    StatusCode::BAD_REQUEST,
                    page_admin(
                        "Create reset",
                        &admin_error_html("Reset not created", &message),
                    ),
                )
                    .into_response(),
            )
        }
    };
    if form.expires_in_hours.is_some_and(|hours| hours < 1) {
        return no_store(
            (
                StatusCode::BAD_REQUEST,
                page_admin(
                    "Create reset",
                    &admin_error_html("Reset not created", "Expiry must be at least 1 hour."),
                ),
            )
                .into_response(),
        );
    }

    match password_reset::create_password_reset_record(
        &state.config,
        CreatePasswordResetRequest {
            user_id: form.user_id,
            created_by: Some(created_by),
            note,
            expires_in_hours: form.expires_in_hours,
        },
    ) {
        Ok(response) => no_store(
            (
                StatusCode::CREATED,
                page_admin(
                    "Reset created",
                    &result_html(
                        "Password reset created",
                        "Reset link",
                        &response.reset_url,
                        response.expires_at,
                        &format!(
                            "<dt>User</dt><dd>{}</dd>",
                            encode_minimal(&response.user_id)
                        ),
                    ),
                ),
            )
                .into_response(),
        ),
        Err(err) => no_store((
            StatusCode::INTERNAL_SERVER_ERROR,
            page_admin(
                "Create reset",
                &format!(
                    r#"<div class="card"><h1>Reset not created</h1><div class="notice error">{}</div><p><a href="/admin">Back to admin</a></p></div>"#,
                    encode_minimal(&err.to_string())
                ),
            ),
        )
            .into_response()),
    }
}

pub(crate) async fn expire_invite(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(invite_id): AxumPath<String>,
    Form(form): Form<AdminActionForm>,
) -> Response {
    admin_action_invite(
        &state,
        &headers,
        &invite_id,
        form.reason.as_deref(),
        Action::Expire,
    )
}

pub(crate) async fn revoke_invite(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(invite_id): AxumPath<String>,
    Form(form): Form<AdminActionForm>,
) -> Response {
    admin_action_invite(
        &state,
        &headers,
        &invite_id,
        form.reason.as_deref(),
        Action::Revoke,
    )
}

enum Action {
    Expire,
    Revoke,
}

fn admin_action_invite(
    state: &AppState,
    headers: &HeaderMap,
    invite_id: &str,
    reason: Option<&str>,
    action: Action,
) -> Response {
    if !has_admin_session(headers, &state.config) {
        return redirect("/admin/login");
    }
    if !post_is_same_origin(headers) {
        return no_store(html_error(
            StatusCode::FORBIDDEN,
            "Forbidden",
            copy::ERROR_CARD,
        ));
    }

    let result = match action {
        Action::Expire => {
            crate::expire_invite_record(&state.config.database_path, invite_id, reason)
        }
        Action::Revoke => {
            crate::revoke_invite_record(&state.config.database_path, invite_id, reason)
        }
    };
    match result {
        Ok(()) => redirect("/admin"),
        Err(AppError::NotFound(message)) => no_store(html_error(
            StatusCode::NOT_FOUND,
            "Not found",
            &format!(
                r#"<div class="card"><h1>Not found</h1><div class="notice error">{}</div><p><a href="/admin">Back to admin</a></p></div>"#,
                encode_minimal(&message)
            ),
        )),
        Err(err) => no_store(html_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            copy::ERROR_TITLE,
            &format!(
                r#"<div class="card"><h1>{}</h1><div class="notice error">{}</div><p><a href="/admin">Back to admin</a></p></div>"#,
                copy::ERROR_TITLE,
                encode_minimal(&err.to_string())
            ),
        )),
    }
}

pub(crate) async fn rotate_invite(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(invite_id): AxumPath<String>,
    Form(form): Form<AdminActionForm>,
) -> Response {
    if !has_admin_session(&headers, &state.config) {
        return redirect("/admin/login");
    }
    if !post_is_same_origin(&headers) {
        return no_store(html_error(
            StatusCode::FORBIDDEN,
            "Forbidden",
            copy::ERROR_CARD,
        ));
    }

    match rotate_invite_record(state.config.clone(), &invite_id, form.reason.as_deref()) {
        Ok(response) => no_store(
            (
                StatusCode::OK,
                page_admin(
                    "Invite rotated",
                    &result_html(
                        "Invite rotated",
                        "New invite link",
                        &response.invite_url,
                        response.expires_at,
                        &format!(
                            "<dt>Uses</dt><dd>{}</dd>",
                            if response.use_limit == 0 {
                                "Unlimited".to_owned()
                            } else {
                                response.use_limit.to_string()
                            }
                        ),
                    ),
                ),
            )
                .into_response(),
        ),
        Err(AppError::NotFound(message)) => no_store(html_error(
            StatusCode::NOT_FOUND,
            "Not found",
            &format!(
                r#"<div class="card"><h1>Not found</h1><div class="notice error">{}</div><p><a href="/admin">Back to admin</a></p></div>"#,
                encode_minimal(&message)
            ),
        )),
        Err(AppError::Provisioning(message)) => no_store(html_error(
            StatusCode::CONFLICT,
            "Cannot rotate this invite",
            &format!(
                r#"<div class="card"><h1>Cannot rotate this invite</h1><div class="notice error">{}</div><p><a href="/admin">Back to admin</a></p></div>"#,
                encode_minimal(&message)
            ),
        )),
        Err(err) => no_store(html_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            copy::ERROR_TITLE,
            &format!(
                r#"<div class="card"><h1>{}</h1><div class="notice error">{}</div><p><a href="/admin">Back to admin</a></p></div>"#,
                copy::ERROR_TITLE,
                encode_minimal(&err.to_string())
            ),
        )),
    }
}

pub(crate) async fn expire_reset(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(reset_id): AxumPath<String>,
    Form(form): Form<AdminActionForm>,
) -> Response {
    reset_action(
        &state,
        &headers,
        &reset_id,
        form.reason.as_deref(),
        Action::Expire,
    )
}

pub(crate) async fn revoke_reset(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(reset_id): AxumPath<String>,
    Form(form): Form<AdminActionForm>,
) -> Response {
    reset_action(
        &state,
        &headers,
        &reset_id,
        form.reason.as_deref(),
        Action::Revoke,
    )
}

fn reset_action(
    state: &AppState,
    headers: &HeaderMap,
    reset_id: &str,
    reason: Option<&str>,
    action: Action,
) -> Response {
    if !has_admin_session(headers, &state.config) {
        return redirect("/admin/login");
    }
    if !post_is_same_origin(headers) {
        return no_store(html_error(
            StatusCode::FORBIDDEN,
            "Forbidden",
            copy::ERROR_CARD,
        ));
    }

    let result = match action {
        Action::Expire => password_reset::expire_password_reset_record(
            &state.config.database_path,
            reset_id,
            reason,
        ),
        Action::Revoke => password_reset::revoke_password_reset_record(
            &state.config.database_path,
            reset_id,
            reason,
        ),
    };
    match result {
        Ok(()) => redirect("/admin"),
        Err(AppError::NotFound(message)) => no_store(html_error(
            StatusCode::NOT_FOUND,
            "Not found",
            &format!(
                r#"<div class="card"><h1>Not found</h1><div class="notice error">{}</div><p><a href="/admin">Back to admin</a></p></div>"#,
                encode_minimal(&message)
            ),
        )),
        Err(err) => no_store(html_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            copy::ERROR_TITLE,
            &format!(
                r#"<div class="card"><h1>{}</h1><div class="notice error">{}</div><p><a href="/admin">Back to admin</a></p></div>"#,
                copy::ERROR_TITLE,
                encode_minimal(&err.to_string())
            ),
        )),
    }
}

pub(crate) async fn revoke_all_invites(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<AdminBulkForm>,
) -> Response {
    if let Some(response) = bulk_revoke_guard(&headers, &state.config, &form) {
        return response;
    }
    let reason = form.reason.as_deref().unwrap_or("revoked in admin UI");
    match crate::revoke_all_invites_record(&state.config.database_path, Some(reason)) {
        Ok(count) => {
            page_admin("Invites revoked", &bulk_result_html("invite", count)).into_response()
        }
        Err(err) => no_store(html_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            copy::ERROR_TITLE,
            &admin_error_html("Invites not revoked", &err.to_string()),
        )),
    }
}

pub(crate) async fn revoke_all_resets(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<AdminBulkForm>,
) -> Response {
    if let Some(response) = bulk_revoke_guard(&headers, &state.config, &form) {
        return response;
    }
    let reason = form.reason.as_deref().unwrap_or("revoked in admin UI");
    match password_reset::revoke_all_password_resets_record(
        &state.config.database_path,
        Some(reason),
    ) {
        Ok(count) => page_admin(
            "Reset links revoked",
            &bulk_result_html("reset link", count),
        )
        .into_response(),
        Err(err) => no_store(html_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            copy::ERROR_TITLE,
            &admin_error_html("Reset links not revoked", &err.to_string()),
        )),
    }
}

fn bulk_revoke_guard(
    headers: &HeaderMap,
    config: &Config,
    form: &AdminBulkForm,
) -> Option<Response> {
    if !has_admin_session(headers, config) {
        return Some(redirect("/admin/login"));
    }
    if !post_is_same_origin(headers) {
        return Some(no_store(html_error(
            StatusCode::FORBIDDEN,
            "Forbidden",
            copy::ERROR_CARD,
        )));
    }
    if form.confirm.as_deref() != Some("revoke all") {
        return Some(no_store(
            (
                StatusCode::BAD_REQUEST,
                page_admin(
                    "Confirm revocation",
                    &admin_error_html(
                        "Nothing revoked",
                        "Type `revoke all` to confirm before revoking every link.",
                    ),
                ),
            )
                .into_response(),
        ));
    }
    None
}

fn bulk_result_html(kind: &str, count: usize) -> String {
    format!(
        r#"<div class="card"><h1>Revoked</h1><div class="notice success">Revoked {count} {kind}(s).</div><p><a href="/admin">Back to admin</a></p></div>"#,
        kind = encode_minimal(kind),
    )
}

fn preview_nav(base: &str, current: &str, states: &[(&str, &str)]) -> String {
    let links: Vec<String> = states
        .iter()
        .map(|(value, label)| {
            if *value == current {
                format!(r#"<strong>{label}</strong>"#)
            } else {
                format!(r#"<a href="{base}?state={value}">{label}</a>"#)
            }
        })
        .collect();
    format!(
        r#"<p class="small preview-nav">Preview: {}</p>"#,
        links.join(" · ")
    )
}

pub(crate) async fn preview_invite(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<AdminPreviewQuery>,
) -> Response {
    if !has_admin_session(&headers, &state.config) {
        return redirect("/admin/login");
    }
    let states = [
        ("intro", "Intro"),
        ("form", "Form"),
        ("summary", "Summary"),
        ("expired", "Expired"),
        ("revoked", "Revoked"),
        ("used", "Used"),
    ];
    let selected = clean_status(query.state.as_deref(), &states, "summary");
    let sandbox = format!(
        r#"<div class="notice">Preview only. Values are fake and no account exists.</div>{}"#,
        preview_nav("/admin/preview/invite", &selected, &states)
    );
    let body = match selected.as_str() {
        "intro" => crate::onboarding_intro(&state.config, "admin-preview-invite"),
        "form" => crate::invite_form_html(&state.config, "admin-preview-invite", ""),
        "summary" => onboarding_summary(
            &state.config,
            "admin-preview-invite",
            Some("preview-user"),
            Some("preview-password"),
            Some(now_ts()),
        ),
        "expired" => format!(
            r#"<div class="card"><h1>{}</h1><div class="notice error">{}</div><p>{}</p></div>"#,
            copy::INVITE_PAGE_EXPIRED,
            copy::NOTICE_INVITE_EXPIRED,
            encode_minimal(&state.config.portal_failure_message),
        ),
        "revoked" => format!(
            r#"<div class="card"><h1>{}</h1><div class="notice error">{}</div><p>{}</p></div>"#,
            copy::INVITE_PAGE_CANCELLED,
            copy::NOTICE_INVITE_CANCELLED,
            encode_minimal(&state.config.portal_failure_message),
        ),
        _ => format!(
            r#"<div class="notice info">{}</div>{}"#,
            copy::NOTICE_INVITE_USED_SUMMARY,
            onboarding_summary(
                &state.config,
                "admin-preview-invite",
                Some("preview-user"),
                Some("preview-password"),
                Some(now_ts()),
            ),
        ),
    };
    no_store(
        page_admin(
            "Preview invite states",
            &format!(r#"{sandbox}{body}<p><a href="/admin">Back to admin</a></p>"#),
        )
        .into_response(),
    )
}

pub(crate) async fn preview_reset(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<AdminPreviewQuery>,
) -> Response {
    if !has_admin_session(&headers, &state.config) {
        return redirect("/admin/login");
    }
    let states = [
        ("intro", "Intro"),
        ("form", "Form"),
        ("summary", "Summary"),
        ("expired", "Expired"),
        ("revoked", "Revoked"),
        ("redeemed", "Redeemed"),
    ];
    let selected = clean_status(query.state.as_deref(), &states, "summary");
    let sandbox = format!(
        r#"<div class="notice">Preview only. Values are fake and no password was changed.</div>{}"#,
        preview_nav("/admin/preview/reset", &selected, &states)
    );
    let body = match selected.as_str() {
        "intro" => password_reset::password_reset_intro_html(
            &state.config,
            "admin-preview-reset",
            "@preview:example.com",
        ),
        "form" => password_reset::password_reset_form_html(
            &state.config,
            "admin-preview-reset",
            "@preview:example.com",
            None,
            true,
        ),
        "expired" => copy::RESET_EXPIRED_CARD.to_owned(),
        "revoked" => copy::RESET_CANCELLED_CARD.to_owned(),
        "redeemed" => password_reset::password_reset_summary_html(
            &state.config,
            "admin-preview-reset",
            "@preview:example.com",
            Some("preview-password"),
            Some(now_ts()),
            true,
        ),
        _ => password_reset::password_reset_summary_html(
            &state.config,
            "admin-preview-reset",
            "@preview:example.com",
            Some("preview-password"),
            Some(now_ts()),
            true,
        ),
    };
    no_store(
        page_admin(
            "Preview reset states",
            &format!(r#"{sandbox}{body}<p><a href="/admin">Back to admin</a></p>"#),
        )
        .into_response(),
    )
}

pub(crate) async fn extend_invite(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(invite_id): AxumPath<String>,
    Form(form): Form<AdminExtendForm>,
) -> Response {
    if !has_admin_session(&headers, &state.config) {
        return redirect("/admin/login");
    }
    if !post_is_same_origin(&headers) {
        return no_store(html_error(
            StatusCode::FORBIDDEN,
            "Forbidden",
            copy::ERROR_CARD,
        ));
    }
    let hours = form.extend_hours.unwrap_or(0);
    if !(1..=8760).contains(&hours) {
        return no_store(
            (
                StatusCode::BAD_REQUEST,
                page_admin(
                    "Extend invite",
                    &admin_error_html("Invite not extended", "Extend hours must be 1..8760."),
                ),
            )
                .into_response(),
        );
    }
    match crate::extend_invite_record(
        &state.config.database_path,
        &invite_id,
        hours,
        form.reason.as_deref(),
    ) {
        Ok(_) => redirect("/admin"),
        Err(AppError::NotFound(message)) => no_store(html_error(
            StatusCode::NOT_FOUND,
            "Not found",
            &admin_error_html("Not found", &message),
        )),
        Err(AppError::Conflict(message)) => no_store(
            (
                StatusCode::CONFLICT,
                page_admin(
                    "Extend invite",
                    &admin_error_html("Invite not extended", &message),
                ),
            )
                .into_response(),
        ),
        Err(err) => no_store(html_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            copy::ERROR_TITLE,
            &admin_error_html("Invite not extended", &err.to_string()),
        )),
    }
}

pub(crate) async fn extend_reset(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(reset_id): AxumPath<String>,
    Form(form): Form<AdminExtendForm>,
) -> Response {
    if !has_admin_session(&headers, &state.config) {
        return redirect("/admin/login");
    }
    if !post_is_same_origin(&headers) {
        return no_store(html_error(
            StatusCode::FORBIDDEN,
            "Forbidden",
            copy::ERROR_CARD,
        ));
    }
    let hours = form.extend_hours.unwrap_or(0);
    if !(1..=8760).contains(&hours) {
        return no_store(
            (
                StatusCode::BAD_REQUEST,
                page_admin(
                    "Extend reset",
                    &admin_error_html("Reset not extended", "Extend hours must be 1..8760."),
                ),
            )
                .into_response(),
        );
    }
    match password_reset::extend_password_reset_record(
        &state.config.database_path,
        &reset_id,
        hours,
        form.reason.as_deref(),
    ) {
        Ok(_) => redirect("/admin"),
        Err(AppError::NotFound(message)) => no_store(html_error(
            StatusCode::NOT_FOUND,
            "Not found",
            &admin_error_html("Not found", &message),
        )),
        Err(AppError::Conflict(message)) => no_store(
            (
                StatusCode::CONFLICT,
                page_admin(
                    "Extend reset",
                    &admin_error_html("Reset not extended", &message),
                ),
            )
                .into_response(),
        ),
        Err(err) => no_store(html_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            copy::ERROR_TITLE,
            &admin_error_html("Reset not extended", &err.to_string()),
        )),
    }
}

pub(crate) async fn rotate_reset(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(reset_id): AxumPath<String>,
    Form(form): Form<AdminActionForm>,
) -> Response {
    if !has_admin_session(&headers, &state.config) {
        return redirect("/admin/login");
    }
    if !post_is_same_origin(&headers) {
        return no_store(html_error(
            StatusCode::FORBIDDEN,
            "Forbidden",
            copy::ERROR_CARD,
        ));
    }
    match password_reset::rotate_password_reset_record(
        &state.config,
        &reset_id,
        form.reason.as_deref(),
    ) {
        Ok(response) => no_store(
            (
                StatusCode::OK,
                page_admin(
                    "Reset link rotated",
                    &result_html(
                        "Reset link rotated",
                        "New reset link",
                        &response.reset_url,
                        response.expires_at,
                        &format!(
                            "<dt>User</dt><dd>{}</dd>",
                            encode_minimal(&response.user_id)
                        ),
                    ),
                ),
            )
                .into_response(),
        ),
        Err(AppError::NotFound(message)) => no_store(html_error(
            StatusCode::NOT_FOUND,
            "Not found",
            &admin_error_html("Not found", &message),
        )),
        Err(AppError::Conflict(message)) => no_store(
            (
                StatusCode::CONFLICT,
                page_admin(
                    "Rotate reset",
                    &admin_error_html("Reset not rotated", &message),
                ),
            )
                .into_response(),
        ),
        Err(err) => no_store(html_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            copy::ERROR_TITLE,
            &admin_error_html("Reset not rotated", &err.to_string()),
        )),
    }
}

pub(crate) async fn invite_detail(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(invite_id): AxumPath<String>,
) -> Response {
    if !has_admin_session(&headers, &state.config) {
        return redirect("/admin/login");
    }
    match fetch_invite_detail(&state.config.database_path, &invite_id) {
        Ok(detail) => {
            let now = now_ts();
            let status = invite_status(&detail.invite, now);
            let rows = vec![
                ("Invite ID", detail.invite.invite_id.clone()),
                ("Status", status.to_owned()),
                ("Preview", format!("{}…", detail.invite.token_preview)),
                ("Created", format_ts(detail.invite.created_at)),
                ("Expires", format_ts(detail.invite.expires_at)),
                ("Created by", detail.invite.created_by.clone()),
                ("Note", detail.invite.note.clone().unwrap_or_default()),
                (
                    "Uses",
                    if detail.invite.use_limit == 0 {
                        format!("{} / unlimited", detail.invite.use_count)
                    } else {
                        format!("{} / {}", detail.invite.use_count, detail.invite.use_limit)
                    },
                ),
                (
                    "Redeemed by",
                    detail.invite.redeemed_by.clone().unwrap_or_default(),
                ),
                (
                    "Last failure",
                    detail
                        .invite
                        .last_failure_reason
                        .clone()
                        .unwrap_or_default(),
                ),
            ];
            let events: Vec<(String, String, String, String)> = detail
                .events
                .iter()
                .map(|event| {
                    (
                        format_ts(event.created_at),
                        event.event_type.clone(),
                        event.actor.clone().unwrap_or_default(),
                        event.details.clone().unwrap_or_default(),
                    )
                })
                .collect();
            no_store(
                page_admin(
                    "Invite details",
                    &detail_html("Invite details", &rows, &events, "/admin#invites"),
                )
                .into_response(),
            )
        }
        Err(AppError::NotFound(message)) => no_store(html_error(
            StatusCode::NOT_FOUND,
            "Not found",
            &admin_error_html("Not found", &message),
        )),
        Err(err) => no_store(html_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            copy::ERROR_TITLE,
            &admin_error_html("Invite details", &err.to_string()),
        )),
    }
}

pub(crate) async fn reset_detail(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(reset_id): AxumPath<String>,
) -> Response {
    if !has_admin_session(&headers, &state.config) {
        return redirect("/admin/login");
    }
    match password_reset::password_reset_detail(&state.config.database_path, &reset_id) {
        Ok(detail) => {
            let now = now_ts();
            let status = reset_status(&detail.reset, now);
            let rows = vec![
                ("Reset ID", detail.reset.reset_id.clone()),
                ("Status", status.to_owned()),
                ("Preview", format!("{}…", detail.reset.token_preview)),
                ("User", detail.reset.user_id.clone()),
                ("Created", format_ts(detail.reset.created_at)),
                ("Expires", format_ts(detail.reset.expires_at)),
                ("Created by", detail.reset.created_by.clone()),
                ("Note", detail.reset.note.clone().unwrap_or_default()),
                (
                    "Redeemed by",
                    detail.reset.redeemed_by.clone().unwrap_or_default(),
                ),
                (
                    "Last failure",
                    detail.reset.last_failure_reason.clone().unwrap_or_default(),
                ),
            ];
            let events: Vec<(String, String, String, String)> = detail
                .events
                .iter()
                .map(|event| {
                    (
                        format_ts(event.created_at),
                        event.event_type.clone(),
                        event.actor.clone().unwrap_or_default(),
                        event.details.clone().unwrap_or_default(),
                    )
                })
                .collect();
            no_store(
                page_admin(
                    "Reset details",
                    &detail_html("Reset details", &rows, &events, "/admin#resets"),
                )
                .into_response(),
            )
        }
        Err(AppError::NotFound(message)) => no_store(html_error(
            StatusCode::NOT_FOUND,
            "Not found",
            &admin_error_html("Not found", &message),
        )),
        Err(err) => no_store(html_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            copy::ERROR_TITLE,
            &admin_error_html("Reset details", &err.to_string()),
        )),
    }
}

fn detail_html(
    title: &str,
    rows: &[(&str, String)],
    events: &[(String, String, String, String)],
    back: &str,
) -> String {
    let mut kv = String::new();
    for (label, value) in rows {
        if value.is_empty() {
            continue;
        }
        kv.push_str(&format!(
            "<dt>{}</dt><dd>{}</dd>",
            encode_minimal(label),
            encode_minimal(value)
        ));
    }
    let mut event_rows = String::new();
    for (when, event_type, actor, details) in events {
        event_rows.push_str(&format!(
            r#"<tr><td>{}</td><td>{}</td><td>{}</td><td><code>{}</code></td></tr>"#,
            encode_minimal(when),
            encode_minimal(event_type),
            encode_minimal(actor),
            encode_minimal(details),
        ));
    }
    if event_rows.is_empty() {
        event_rows.push_str(r#"<tr><td colspan="4" class="muted">No events recorded.</td></tr>"#);
    }
    format!(
        r#"<div class="card">
  <h1>{title}</h1>
  <dl class="kv">{kv}</dl>
  <p><a href="{back}">Back to admin</a></p>
</div>
<div class="card">
  <h2>Events</h2>
  <div class="table-wrap"><table>
    <thead><tr><th>When</th><th>Event</th><th>Actor</th><th>Details</th></tr></thead>
    <tbody>{event_rows}</tbody>
  </table></div>
</div>"#,
        title = encode_minimal(title),
        kv = kv,
        back = encode_minimal(back),
        event_rows = event_rows,
    )
}
