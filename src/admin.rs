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
    copy, encode_minimal, html_error, is_authorized, list_invites_records, now_ts,
    onboarding_summary, page_admin,
    password_reset::{self, CreatePasswordResetRequest, PasswordResetListRecord},
    rotate_invite_record, AppError, AppState, Config, CreateInviteRequest, InviteRecord,
};

const SESSION_COOKIE: &str = "portal_admin";
const SESSION_TTL_SECONDS: i64 = 12 * 60 * 60;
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
pub(crate) struct AdminQuery {
    invite_status: Option<String>,
    reset_status: Option<String>,
    invite_page: Option<i64>,
    reset_page: Option<i64>,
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
}

impl AdminView {
    fn from_query(query: &AdminQuery) -> Self {
        Self {
            invite_status: clean_status(query.invite_status.as_deref(), INVITE_STATUSES, "active"),
            reset_status: clean_status(query.reset_status.as_deref(), RESET_STATUSES, "active"),
            invite_page: clean_page(query.invite_page),
            reset_page: clean_page(query.reset_page),
        }
    }

    fn invite_offset(&self) -> i64 {
        (self.invite_page - 1) * PAGE_SIZE
    }

    fn reset_offset(&self) -> i64 {
        (self.reset_page - 1) * PAGE_SIZE
    }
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

fn session_value(config: &Config) -> String {
    let issued_at = now_ts();
    format!("{issued_at}.{}", sign_session(config, issued_at))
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

fn set_session_cookie(config: &Config) -> HeaderValue {
    let secure = if is_secure_cookie(config) {
        "; Secure"
    } else {
        ""
    };
    HeaderValue::from_str(&format!(
        "{SESSION_COOKIE}={}; Path=/admin; Max-Age={SESSION_TTL_SECONDS}; HttpOnly; SameSite=Strict{secure}",
        session_value(config)
    ))
    .expect("session cookie is valid ASCII")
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

fn has_admin_session(headers: &HeaderMap, config: &Config) -> bool {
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

    let supplied = form.token.trim();
    if supplied
        .as_bytes()
        .ct_eq(state.config.admin_token.as_bytes())
        .into()
    {
        let mut response = redirect("/admin");
        response
            .headers_mut()
            .insert(header::SET_COOKIE, set_session_cookie(&state.config));
        return response;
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
        let actions = if active {
            format!(
                r#"<form class="inline-form" method="post" action="/admin/ui/invites/{id}/expire"><input type="hidden" name="reason" value="expired in admin UI"><button class="danger small" type="submit">Expire</button></form>
<form class="inline-form" method="post" action="/admin/ui/invites/{id}/revoke"><input type="hidden" name="reason" value="revoked in admin UI"><button class="danger small" type="submit">Revoke</button></form>
<form class="inline-form" method="post" action="/admin/ui/invites/{id}/rotate"><input type="hidden" name="reason" value="rotated in admin UI"><button class="secondary small" type="submit">New link</button></form>"#,
                id = encode_minimal(&record.invite_id),
            )
        } else {
            String::new()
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
  <td>{uses}<div class="muted small">by {created_by}</div></td>
  <td>{expires}<div class="muted small">created {created}</div></td>
  <td>{note}</td>
  <td class="actions-cell">{actions}</td>
</tr>"#,
            id = encode_minimal(&record.invite_id),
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
<thead><tr><th>Invite</th><th>Status</th><th>Uses</th><th>Expiry</th><th>Note</th><th>Actions</th></tr></thead>
<tbody>{rows}</tbody></table></div>"#
    )
}

fn reset_rows(records: &[PasswordResetListRecord], now: i64) -> String {
    let mut rows = String::new();
    for record in records {
        let status = reset_status(record, now);
        let active = status == "active";
        let actions = if active {
            format!(
                r#"<form class="inline-form" method="post" action="/admin/ui/resets/{id}/expire"><input type="hidden" name="reason" value="expired in admin UI"><button class="danger small" type="submit">Expire</button></form>
<form class="inline-form" method="post" action="/admin/ui/resets/{id}/revoke"><input type="hidden" name="reason" value="revoked in admin UI"><button class="danger small" type="submit">Revoke</button></form>"#,
                id = encode_minimal(&record.reset_id),
            )
        } else {
            String::new()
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
  <td><code>{user_id}</code><div class="muted small">by {created_by}</div></td>
  <td>{expires}<div class="muted small">created {created}</div></td>
  <td>{note}</td>
  <td class="actions-cell">{actions}</td>
</tr>"#,
            id = encode_minimal(&record.reset_id),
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
<thead><tr><th>Reset</th><th>Status</th><th>User</th><th>Expiry</th><th>Note</th><th>Actions</th></tr></thead>
<tbody>{rows}</tbody></table></div>"#
    )
}

fn pager(
    anchor: &str,
    invite_status: &str,
    reset_status: &str,
    invite_page: i64,
    reset_page: i64,
    more: bool,
) -> String {
    let (page, other_page) = if anchor == "invites" {
        (invite_page, reset_page)
    } else {
        (reset_page, invite_page)
    };
    let mut parts = Vec::new();
    if page > 1 {
        parts.push(format!(
            r#"<a class="secondary small" href="/admin?invite_status={invite_status}&reset_status={reset_status}&invite_page={invite_page}&reset_page={reset_page}#{anchor}">Previous</a>"#,
            invite_page = if anchor == "invites" { page - 1 } else { other_page },
            reset_page = if anchor == "resets" { page - 1 } else { other_page },
        ));
    }
    if more {
        parts.push(format!(
            r#"<a class="secondary small" href="/admin?invite_status={invite_status}&reset_status={reset_status}&invite_page={invite_page}&reset_page={reset_page}#{anchor}">Next</a>"#,
            invite_page = if anchor == "invites" { page + 1 } else { other_page },
            reset_page = if anchor == "resets" { page + 1 } else { other_page },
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

fn dashboard_html(
    config: &Config,
    invites: &[InviteRecord],
    resets: &[PasswordResetListRecord],
    error: Option<&str>,
    view: &AdminView,
    invite_more: bool,
    reset_more: bool,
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
  <input type="hidden" name="reset_status" value="{}">
  <button class="secondary small" type="submit">Filter</button>
</form>"#,
        status_options(&view.invite_status, INVITE_STATUSES),
        encode_minimal(&view.reset_status),
    );
    let reset_filter = format!(
        r#"<form class="filter-form" method="get" action="/admin#resets">
  <label for="reset-status">Status</label>
  <select id="reset-status" name="reset_status">{}</select>
  <input type="hidden" name="invite_status" value="{}">
  <button class="secondary small" type="submit">Filter</button>
</form>"#,
        status_options(&view.reset_status, RESET_STATUSES),
        encode_minimal(&view.invite_status),
    );
    let invite_pager = pager(
        "invites",
        &view.invite_status,
        &view.reset_status,
        view.invite_page,
        view.reset_page,
        invite_more,
    );
    let reset_pager = pager(
        "resets",
        &view.invite_status,
        &view.reset_status,
        view.invite_page,
        view.reset_page,
        reset_more,
    );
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
      <form method="post" action="/admin/ui/invites/revoke-all">
        <input type="hidden" name="reason" value="revoked in admin UI">
        <label><input type="checkbox" name="confirm" value="yes" required> I understand this is terminal.</label>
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
      <form method="post" action="/admin/ui/resets/revoke-all">
        <input type="hidden" name="reason" value="revoked in admin UI">
        <label><input type="checkbox" name="confirm" value="yes" required> I understand this is terminal.</label>
        <button class="danger" type="submit">Revoke all reset links</button>
      </form>
    </details>
    {}
  </section>
</div>
<p class="muted"><a href="/admin/preview/invite">Preview invite summary</a> · <a href="/admin/preview/reset">Preview reset summary</a></p>"#,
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
    if form.confirm.as_deref() != Some("yes") {
        return Some(no_store(
            (
                StatusCode::BAD_REQUEST,
                page_admin(
                    "Confirm revocation",
                    &admin_error_html(
                        "Nothing revoked",
                        "Tick the confirmation box before revoking every link.",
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

pub(crate) async fn preview_invite(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if !has_admin_session(&headers, &state.config) {
        return redirect("/admin/login");
    }
    let preview = onboarding_summary(
        &state.config,
        "admin-preview-invite",
        Some("preview-user"),
        Some("preview-password"),
        Some(now_ts()),
    );
    page_admin(
        "Preview invite summary",
        &format!(
            r#"<div class="notice">Preview only. Values are fake and no account exists.</div>{preview}<p><a href="/admin">Back to admin</a></p>"#
        ),
    )
    .into_response()
}

pub(crate) async fn preview_reset(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if !has_admin_session(&headers, &state.config) {
        return redirect("/admin/login");
    }
    let preview = password_reset::password_reset_summary_html(
        &state.config,
        "admin-preview-reset",
        "@preview:example.com",
        Some("preview-password"),
        Some(now_ts()),
        true,
    );
    page_admin(
        "Preview reset summary",
        &format!(
            r#"<div class="notice">Preview only. Values are fake and no password was changed.</div>{preview}<p><a href="/admin">Back to admin</a></p>"#
        ),
    )
    .into_response()
}
