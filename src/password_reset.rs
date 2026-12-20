use std::time::Duration;

use axum::{
    extract::{Form, Path as AxumPath, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use reqwest::Client;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use tokio::time::timeout;

use crate::{
    copy, encode_minimal, generate_token, hash_token, homeserver_url_host, html_error, json_error,
    now_ts, onboarding_links, open_connection, page, token_preview, validate_password, AppError,
    AppState, Config,
};

const RESET_SUMMARY_TTL_SECONDS: i64 = 48 * 60 * 60;

#[derive(Debug)]
struct PasswordResetRecord {
    reset_id: String,
    expires_at: i64,
    user_id: String,
    redeemed_at: Option<i64>,
    revoked_at: Option<i64>,
    logout_devices: i64,
}

#[derive(Debug, Serialize)]
pub(crate) struct PasswordResetListRecord {
    pub(crate) reset_id: String,
    pub(crate) token_preview: String,
    pub(crate) created_at: i64,
    pub(crate) expires_at: i64,
    pub(crate) created_by: String,
    pub(crate) note: Option<String>,
    pub(crate) user_id: String,
    pub(crate) revoked_at: Option<i64>,
    pub(crate) redeemed_at: Option<i64>,
    pub(crate) redeemed_by: Option<String>,
    pub(crate) last_failure_reason: Option<String>,
    pub(crate) last_failure_at: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct CreatePasswordResetRequest {
    pub(crate) user_id: String,
    pub(crate) created_by: Option<String>,
    pub(crate) note: Option<String>,
    pub(crate) expires_in_hours: Option<i64>,
}

#[derive(Debug, Serialize)]
pub(crate) struct CreatePasswordResetResponse {
    pub(crate) reset_id: String,
    pub(crate) reset_url: String,
    pub(crate) token: String,
    pub(crate) token_preview: String,
    pub(crate) created_at: i64,
    pub(crate) expires_at: i64,
    pub(crate) user_id: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct PasswordResetListQuery {
    status: Option<String>,
    limit: Option<i64>,
    offset: Option<i64>,
    search: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct PasswordResetRevokeAllRequest {
    pub(crate) reason: Option<String>,
    pub(crate) confirm: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct PasswordResetExtendRequest {
    pub(crate) extend_hours: i64,
    pub(crate) reason: Option<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct PasswordResetEventRecord {
    pub(crate) id: i64,
    pub(crate) reset_id: String,
    pub(crate) event_type: String,
    pub(crate) created_at: i64,
    pub(crate) actor: Option<String>,
    pub(crate) details: Option<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct PasswordResetDetailResponse {
    pub(crate) reset: PasswordResetListRecord,
    pub(crate) events: Vec<PasswordResetEventRecord>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct PasswordResetActionRequest {
    reason: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct PasswordResetForm {
    password: String,
    confirm_password: String,
    logout_devices: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct PasswordResetPageQuery {
    step: Option<String>,
}

#[derive(Debug, Serialize)]
struct SynapseResetPasswordRequest<'a> {
    new_password: &'a str,
    logout_devices: bool,
}

pub(crate) async fn create_password_reset(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(request): Json<CreatePasswordResetRequest>,
) -> Response {
    let config = &state.config;
    if !crate::is_authorized(&headers, &config.admin_token) {
        return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
    }

    if config.synapse_admin_access_token.is_none() {
        return json_error(
            StatusCode::BAD_REQUEST,
            "SYNAPSE_ADMIN_ACCESS_TOKEN is required to create password reset links",
        );
    }

    match create_password_reset_record(config, request) {
        Ok(response) => Json(response).into_response(),
        Err(AppError::Config(message)) => json_error(StatusCode::BAD_REQUEST, message),
        Err(err) => json_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

pub(crate) fn create_password_reset_record(
    config: &Config,
    request: CreatePasswordResetRequest,
) -> Result<CreatePasswordResetResponse, AppError> {
    validate_user_id(&request.user_id).map_err(AppError::Config)?;

    let token = generate_token();
    let reset_id = generate_reset_id();
    let token_hash = hash_token(&token);
    let token_preview = token_preview(&token);
    let now = now_ts();
    let expires_in_hours = request
        .expires_in_hours
        .unwrap_or(config.default_password_reset_ttl_hours)
        .max(1);
    let expires_at = now + expires_in_hours * 60 * 60;
    let created_by = request
        .created_by
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| "admin-api".to_owned());

    let conn = open_connection(&config.database_path)?;
    conn.execute(
        r#"
        INSERT INTO password_resets (
            reset_id,
            token_hash,
            token_preview,
            created_at,
            expires_at,
            created_by,
            note,
            user_id,
            claimed_at,
            claimed_until,
            claimed_by,
            redeemed_at,
            redeemed_by,
            revoked_at,
            logout_devices,
            last_failure_reason,
            last_failure_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, NULL, NULL, NULL, NULL, NULL, 0, NULL, NULL)
        "#,
        params![
            reset_id,
            token_hash,
            token_preview,
            now,
            expires_at,
            created_by,
            request.note,
            request.user_id,
        ],
    )?;

    let details = serde_json::json!({"note": request.note, "user_id": request.user_id}).to_string();
    record_reset_event(
        &conn,
        &reset_id,
        &token_hash,
        "created",
        Some(&created_by),
        Some(&details),
    )?;

    Ok(CreatePasswordResetResponse {
        reset_id,
        reset_url: reset_link(config, &token),
        token,
        token_preview,
        created_at: now,
        expires_at,
        user_id: request.user_id,
    })
}

pub(crate) async fn list_password_resets(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Query(query): Query<PasswordResetListQuery>,
) -> Response {
    if !crate::is_authorized(&headers, &state.config.admin_token) {
        return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
    }

    match list_password_resets_records(
        &state.config.database_path,
        query.status.as_deref(),
        query.limit.unwrap_or(100),
        query.offset.unwrap_or(0),
        query.search.as_deref(),
    ) {
        Ok(records) => Json(records).into_response(),
        Err(err) => json_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

pub(crate) async fn expire_password_reset(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    AxumPath(reset_id): AxumPath<String>,
    Json(request): Json<PasswordResetActionRequest>,
) -> Response {
    if !crate::is_authorized(&headers, &state.config.admin_token) {
        return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
    }

    match expire_password_reset_record(
        &state.config.database_path,
        &reset_id,
        request.reason.as_deref(),
    ) {
        Ok(()) => Json(serde_json::json!({"status":"expired"})).into_response(),
        Err(AppError::NotFound(message)) => json_error(StatusCode::NOT_FOUND, message),
        Err(err) => json_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

pub(crate) async fn revoke_password_reset(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    AxumPath(reset_id): AxumPath<String>,
    Json(request): Json<PasswordResetActionRequest>,
) -> Response {
    if !crate::is_authorized(&headers, &state.config.admin_token) {
        return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
    }

    match revoke_password_reset_record(
        &state.config.database_path,
        &reset_id,
        request.reason.as_deref(),
    ) {
        Ok(()) => Json(serde_json::json!({"status":"revoked"})).into_response(),
        Err(AppError::NotFound(message)) => json_error(StatusCode::NOT_FOUND, message),
        Err(err) => json_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

pub(crate) async fn show_password_reset(
    State(state): State<AppState>,
    AxumPath(token): AxumPath<String>,
    Query(query): Query<PasswordResetPageQuery>,
) -> Response {
    let config = &state.config;
    let conn = match open_connection(&config.database_path) {
        Ok(conn) => conn,
        Err(_) => {
            return html_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                copy::ERROR_TITLE,
                copy::ERROR_CARD,
            )
        }
    };

    let token_hash = hash_token(&token);
    let record = match load_password_reset_record(&conn, &token_hash) {
        Ok(Some(record)) => record,
        Ok(None) => {
            return html_error(
                StatusCode::NOT_FOUND,
                "Reset link not found",
                copy::RESET_NOT_FOUND_CARD,
            )
        }
        Err(_) => {
            return html_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                copy::ERROR_TITLE,
                copy::ERROR_CARD,
            )
        }
    };

    if record.revoked_at.is_some() {
        return html_error(
            StatusCode::GONE,
            "Reset link cancelled",
            copy::RESET_CANCELLED_CARD,
        );
    }

    let now = now_ts();
    if record.redeemed_at.is_some() || matches!(query.step.as_deref(), Some("summary")) {
        return page(
            &password_reset_page_title(config),
            &password_reset_summary_html(
                config,
                &token,
                &record.user_id,
                None,
                None,
                record.logout_devices != 0,
            ),
        )
        .into_response();
    }

    if record.expires_at <= now {
        return html_error(
            StatusCode::GONE,
            "Reset link expired",
            copy::RESET_EXPIRED_CARD,
        );
    }

    let body = if matches!(query.step.as_deref(), Some("form")) {
        password_reset_form_html(config, &token, &record.user_id, None, false)
    } else {
        password_reset_intro_html(config, &token, &record.user_id)
    };

    page(&password_reset_page_title(config), &body).into_response()
}

pub(crate) async fn redeem_password_reset(
    State(state): State<AppState>,
    AxumPath(token): AxumPath<String>,
    Form(form): Form<PasswordResetForm>,
) -> Response {
    let config = &state.config;
    let conn = match open_connection(&config.database_path) {
        Ok(conn) => conn,
        Err(_) => {
            return html_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                copy::ERROR_TITLE,
                copy::ERROR_CARD,
            )
        }
    };

    let token_hash = hash_token(&token);
    let record = match load_password_reset_record(&conn, &token_hash) {
        Ok(Some(record)) => record,
        Ok(None) => {
            return html_error(
                StatusCode::NOT_FOUND,
                "Reset link not found",
                copy::RESET_NOT_FOUND_CARD,
            )
        }
        Err(_) => {
            return html_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                copy::ERROR_TITLE,
                copy::ERROR_CARD,
            )
        }
    };

    let now = now_ts();
    if record.expires_at <= now {
        return html_error(
            StatusCode::GONE,
            "Reset link expired",
            copy::RESET_EXPIRED_CARD,
        );
    }

    if form.password != form.confirm_password {
        let message = copy::form_error_notice(copy::PASSWORDS_DO_NOT_MATCH);
        return page(
            &password_reset_page_title(config),
            &password_reset_form_html(
                config,
                &token,
                &record.user_id,
                Some(&message),
                form.logout_devices.is_some(),
            ),
        )
        .into_response();
    }

    if let Err(message) = validate_password(&form.password) {
        let notice = copy::form_error_notice(&message);
        return page(
            &password_reset_page_title(config),
            &password_reset_form_html(
                config,
                &token,
                &record.user_id,
                Some(&notice),
                form.logout_devices.is_some(),
            ),
        )
        .into_response();
    }

    match claim_password_reset(
        &conn,
        &token_hash,
        now,
        config.provisioning_claim_timeout_seconds as i64,
        &record.user_id,
    ) {
        Ok(true) => {}
        Ok(false) => {
            return html_error(
                StatusCode::CONFLICT,
                "Reset link busy",
                copy::RESET_BUSY_CARD,
            );
        }
        Err(_) => {
            return html_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                copy::ERROR_TITLE,
                copy::ERROR_CARD,
            )
        }
    }

    let logout_devices = form.logout_devices.is_some();
    if let Err(err) =
        synapse_reset_password(config, &record.user_id, &form.password, logout_devices).await
    {
        let _ = mark_password_reset_failure(
            &conn,
            &record.reset_id,
            &token_hash,
            now,
            &err.to_string(),
        );
        return html_error(
            StatusCode::BAD_GATEWAY,
            "Password reset failed",
            copy::RESET_FAILED_CARD,
        );
    }

    let saved_at = now_ts();
    if let Err(err) = finalize_password_reset(
        &conn,
        &record.reset_id,
        &token_hash,
        saved_at,
        &record.user_id,
        logout_devices,
    ) {
        let _ = mark_password_reset_failure(
            &conn,
            &record.reset_id,
            &token_hash,
            saved_at,
            &err.to_string(),
        );
        return html_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            copy::ERROR_TITLE,
            copy::ERROR_CARD,
        );
    }

    page(
        &password_reset_page_title(config),
        &password_reset_summary_html(
            config,
            &token,
            &record.user_id,
            Some(&form.password),
            Some(saved_at),
            logout_devices,
        ),
    )
    .into_response()
}

pub(crate) async fn synapse_admin_health(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
) -> Response {
    let config = &state.config;
    if !crate::is_authorized(&headers, &config.admin_token) {
        return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
    }

    match synapse_admin_server_version(config).await {
        Ok(()) => (StatusCode::OK, "ok").into_response(),
        Err(AppError::Config(message)) => json_error(StatusCode::SERVICE_UNAVAILABLE, message),
        Err(AppError::Timeout) => json_error(
            StatusCode::GATEWAY_TIMEOUT,
            "Synapse admin API health check timed out",
        ),
        Err(AppError::Provisioning(message)) => {
            json_error(StatusCode::SERVICE_UNAVAILABLE, message)
        }
        Err(err) => json_error(StatusCode::SERVICE_UNAVAILABLE, err.to_string()),
    }
}

fn password_reset_page_title(config: &Config) -> String {
    format!(
        "Reset password · {}",
        crate::homeserver_url_host(&config.homeserver_url)
    )
}

pub(crate) fn password_reset_intro_html(config: &Config, token: &str, user_id: &str) -> String {
    format!(
        r#"
<div class="invite-shell">
  <section class="hero card">
    <p class="eyebrow">Reset password</p>
    <h1>{lede} <span class="hero-host">{user}</span></h1>
    <a class="button btn-block" href="/reset/{token}?step=form">Choose a new password</a>
    <p class="meta">About a minute</p>
  </section>

  {steps}

  {fine_print}

  <p class="quiet">Questions? <a href="{info}" target="_blank" rel="noreferrer">Read the guide</a></p>
</div>
<script>
  (() => {{
    const summaryKey = "{storage_key}";
    const token = "{token}";
    const summaryUrl = '/reset/' + token + '?step=summary';
    const maxAgeMs = {ttl_seconds} * 1000;
    const parseSnapshot = (raw) => {{
      try {{
        if (!raw) return null;
        const state = typeof raw === 'string' ? JSON.parse(raw) : raw;
        if (!state || state.token !== token || !state.password) return null;
        if (Date.now() - (Number(state.saved_at) || 0) > maxAgeMs) return null;
        return state;
      }} catch (_) {{
        return null;
      }}
    }};
    const state =
      parseSnapshot(window.sessionStorage.getItem(summaryKey)) ||
      parseSnapshot(window.history.state && window.history.state.matrixInvitePortalSummary);
    if (!state) {{
      try {{ window.sessionStorage.removeItem(summaryKey); }} catch (_) {{}}
      return;
    }}
    try {{
      window.sessionStorage.setItem(summaryKey, JSON.stringify(state));
      window.history.replaceState({{ matrixInvitePortalSummary: state }}, '', summaryUrl);
      window.location.replace(summaryUrl);
    }} catch (_) {{}}
  }})();
</script>
"#,
        lede = copy::RESET_LEDE,
        user = encode_minimal(user_id),
        token = encode_minimal(token),
        steps = copy::RESET_STEPS,
        fine_print = copy::RESET_FINE_PRINT,
        info = encode_minimal(&config.info_website_url),
        storage_key = encode_minimal(&summary_storage_key(token)),
        ttl_seconds = RESET_SUMMARY_TTL_SECONDS,
    )
}

pub(crate) fn password_reset_form_html(
    config: &Config,
    token: &str,
    user_id: &str,
    notice_html: Option<&str>,
    logout_devices_checked: bool,
) -> String {
    let checked = if logout_devices_checked {
        " checked"
    } else {
        ""
    };
    format!(
        r#"
<div class="invite-shell">
  <section class="card">
    <p class="eyebrow">{eyebrow}</p>
    <h1>New password for <span class="hero-host">{user}</span></h1>
    <p class="lede">Signing in on {host}, not matrix.org.</p>
    {notice}
    <form method="post" autocomplete="off">
      <label for="password">New password</label>
      <input id="password" name="password" type="password" autocomplete="off" autocapitalize="none" spellcheck="false" required aria-describedby="password-hint">
      <p class="hint" id="password-hint">At least 8 characters. A passphrase is easiest to remember.</p>

      <label for="confirm_password">Type it again</label>
      <input id="confirm_password" name="confirm_password" type="password" autocomplete="off" autocapitalize="none" spellcheck="false" required>

      <div class="check-row">
        <input id="logout_devices" name="logout_devices" type="checkbox" value="1"{checked}>
        <label for="logout_devices">Sign out my other devices</label>
      </div>

      <button type="submit" class="btn-block">Save new password</button>
    </form>
  </section>

  <p class="quiet"><a href="/reset/{token}">Back</a></p>
</div>
"#,
        eyebrow = copy::RESET_FORM_EYEBROW,
        user = encode_minimal(user_id),
        host = encode_minimal(&homeserver_url_host(&config.homeserver_url)),
        notice = notice_html.unwrap_or(""),
        checked = checked,
        token = encode_minimal(token),
    )
}

pub(crate) fn password_reset_summary_html(
    config: &Config,
    token: &str,
    user_id: &str,
    password: Option<&str>,
    saved_at: Option<i64>,
    logout_devices: bool,
) -> String {
    let password = password.unwrap_or("");
    let saved_at = saved_at.unwrap_or_default();
    let sessions = if logout_devices {
        copy::SESSIONS_LOGGED_OUT
    } else {
        copy::SESSIONS_KEPT
    };

    format!(
        r#"
<div class="invite-shell summary-block"
     data-summary-mode="{mode}"
     data-summary-key="{key}"
     data-summary-token="{token}"
     data-summary-password="{password}"
     data-summary-saved-at="{saved_at}"
     data-summary-logout-devices="{logout}">
  <section class="card summary-hero">
    <p class="eyebrow">{eyebrow}</p>
    <h1>Password changed</h1>
    <p class="lede">{user}</p>
  </section>

  <section class="card">
    <div class="recovery-head"><span class="recovery-num">2</span><h2>{password_heading}</h2></div>
    <div class="credentials">
      {password_row}
    </div>
    <p class="sessions" data-summary-field="sessions" data-sessions-logged-out="{sessions_out}" data-sessions-kept="{sessions_kept}">{sessions}</p>
    <div class="server-box">
      <span class="server-box-label">{server_label}</span>
      <a class="server-box-host" href="{url}" target="_blank" rel="noreferrer">{host}</a>
      <button type="button" class="btn small secondary" data-copy-text="{url}">Copy</button>
    </div>
    <p class="server-warning">{server_warning}</p>
  </section>

  <section class="card">
    <div class="recovery-head"><span class="recovery-num">3</span><h2>{sign_in_heading}</h2></div>
    <p class="card-lead">{sign_in_body}</p>
    {links}
  </section>

  <p class="quiet">{privacy} <a href="{help}" target="_blank" rel="noreferrer">Help</a></p>

  <div class="actions summary-actions">
    <a class="secondary" href="/reset/{token}">Read the intro again</a>
  </div>
</div>
{script}
"#,
        mode = if password.is_empty() { "load" } else { "save" },
        key = encode_minimal(&summary_storage_key(token)),
        token = encode_minimal(token),
        password = encode_minimal(password),
        saved_at = encode_minimal(&saved_at.to_string()),
        logout = if logout_devices { "1" } else { "0" },
        eyebrow = copy::RESET_SUMMARY_EYEBROW,
        user = encode_minimal(user_id),
        password_heading = copy::NEW_PASSWORD_HEADING,
        password_row = copy::credential_row(
            "Password",
            "password",
            "[data-summary-field=password]",
            password
        ),
        sessions = encode_minimal(sessions),
        sessions_out = encode_minimal(copy::SESSIONS_LOGGED_OUT),
        sessions_kept = encode_minimal(copy::SESSIONS_KEPT),
        server_label = copy::SERVER_LABEL,
        server_warning = copy::SERVER_WARNING,
        host = encode_minimal(&homeserver_url_host(&config.homeserver_url)),
        url = encode_minimal(&config.homeserver_url),
        sign_in_heading = copy::SIGN_IN_AGAIN_HEADING,
        sign_in_body = copy::SIGN_IN_AGAIN_BODY,
        links = onboarding_links(config),
        privacy = copy::PRIVACY_NOTE,
        help = encode_minimal(&config.info_website_url),
        script = password_reset_summary_state_script(token),
    )
}

fn password_reset_summary_state_script(token: &str) -> String {
    format!(
        r#"
<script>
  (() => {{
    const block = document.querySelector('[data-summary-token="{}"]');
    if (!block) return;

    const key = block.dataset.summaryKey;
    const token = block.dataset.summaryToken;
    const summaryUrl = '/reset/' + token + '?step=summary';
    const passwordField = block.querySelector('[data-summary-field="password"]');
    const sessionsField = block.querySelector('[data-summary-field="sessions"]');
    const maxAgeMs = {} * 1000;

    const parseSnapshot = (raw) => {{
      try {{
        if (!raw) return null;
        const state = typeof raw === 'string' ? JSON.parse(raw) : raw;
        if (!state || state.token !== token) return null;
        if (!state.password) return null;
        return {{
          token,
          password: state.password,
          saved_at: Number(state.saved_at) || Date.now(),
          logout_devices: Boolean(state.logout_devices),
        }};
      }} catch (_) {{
        return null;
      }}
    }};

    const readSnapshot = () => {{
      const state =
        parseSnapshot(window.sessionStorage.getItem(key)) ||
        parseSnapshot(window.history.state && window.history.state.matrixInvitePortalSummary);
      if (state && Date.now() - state.saved_at <= maxAgeMs) {{
        return state;
      }}
      return null;
    }};

    const writeState = (data) => {{
      if (passwordField) passwordField.textContent = data.password || '';
      if (sessionsField) {{
        sessionsField.textContent = data.logout_devices
          ? sessionsField.dataset.sessionsLoggedOut
          : sessionsField.dataset.sessionsKept;
      }}
    }};

    const persistSnapshot = (data) => {{
      window.sessionStorage.setItem(key, JSON.stringify(data));
      try {{
        window.history.replaceState({{ matrixInvitePortalSummary: data }}, '', summaryUrl);
      }} catch (_) {{}}
    }};

    const restoreSummary = () => {{
      const state = readSnapshot();
      if (!state) return false;

      persistSnapshot(state);
      writeState(state);
      return true;
    }};

    try {{
      if (block.dataset.summaryMode === 'save') {{
        const payload = {{
          token,
          password: block.dataset.summaryPassword || '',
          saved_at: Number(block.dataset.summarySavedAt) || Date.now(),
          logout_devices: block.dataset.summaryLogoutDevices === '1',
        }};
        persistSnapshot(payload);
        writeState(payload);
      }} else {{
        restoreSummary();
      }}
    }} catch (_) {{
      return;
    }}

    window.addEventListener('pageshow', () => {{
      try {{
        restoreSummary();
      }} catch (_) {{}}
    }});
  }})();
</script>
"#,
        encode_minimal(token),
        RESET_SUMMARY_TTL_SECONDS,
    )
}

fn summary_storage_key(token: &str) -> String {
    format!("matrix-invite-portal.password-reset.{}", token)
}

fn reset_link(config: &Config, token: &str) -> String {
    if let Some(base_url) = &config.public_base_url {
        format!("{}/reset/{}", base_url.trim_end_matches('/'), token)
    } else {
        format!("/reset/{}", token)
    }
}

fn generate_reset_id() -> String {
    let token = generate_token();
    format!("reset_{}", token_preview(&token))
}

fn validate_user_id(user_id: &str) -> Result<(), String> {
    let trimmed = user_id.trim();
    if trimmed != user_id {
        return Err("User ID must not start or end with spaces.".into());
    }
    if !trimmed.starts_with('@') || !trimmed.contains(':') {
        return Err("User ID must look like @name:example.com".into());
    }
    if trimmed.chars().any(char::is_whitespace) {
        return Err("User ID must not contain whitespace.".into());
    }
    Ok(())
}

fn encode_path_segment(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{:02X}", byte)),
        }
    }
    out
}

fn synapse_admin_error_message(action: &str, status: reqwest::StatusCode, body: &str) -> String {
    let trimmed = body.trim();
    let message = serde_json::from_str::<serde_json::Value>(trimmed)
        .ok()
        .and_then(|value| {
            value
                .get("error")
                .and_then(|error| error.as_str())
                .map(|error| error.trim().to_owned())
        })
        .filter(|message| !message.is_empty())
        .or_else(|| (!trimmed.is_empty()).then(|| trimmed.to_owned()));

    if let Some(message) = message {
        let mut rendered = format!(
            "Synapse admin API {} failed with status {}: {}",
            action, status, message
        );

        if status == reqwest::StatusCode::UNAUTHORIZED {
            rendered.push_str(" The `SYNAPSE_ADMIN_ACCESS_TOKEN` must belong to a Synapse server-admin account. A token from `/login` only works if that account is actually an admin.");
        }

        rendered
    } else {
        let mut rendered = format!("Synapse admin API {} failed with status {}", action, status);

        if status == reqwest::StatusCode::UNAUTHORIZED {
            rendered.push_str(" The `SYNAPSE_ADMIN_ACCESS_TOKEN` must belong to a Synapse server-admin account. A token from `/login` only works if that account is actually an admin.");
        }

        rendered
    }
}

fn synapse_reset_password_url(base_url: &str, user_id: &str) -> String {
    format!(
        "{}/v1/reset_password/{}",
        base_url.trim_end_matches('/'),
        encode_path_segment(user_id)
    )
}

fn synapse_admin_server_version_url(base_url: &str) -> String {
    format!("{}/v1/server_version", base_url.trim_end_matches('/'))
}

async fn synapse_admin_server_version(config: &Config) -> Result<(), AppError> {
    let access_token = config.synapse_admin_access_token.as_ref().ok_or_else(|| {
        AppError::Config("SYNAPSE_ADMIN_ACCESS_TOKEN is required for password resets".into())
    })?;

    let client = Client::new();
    let url = synapse_admin_server_version_url(&config.synapse_admin_api_base_url);
    let response = timeout(
        Duration::from_secs(config.provisioning_timeout_seconds),
        client.get(&url).bearer_auth(access_token).send(),
    )
    .await
    .map_err(|_| AppError::Timeout)??;

    if response.status().is_success() {
        Ok(())
    } else {
        let status = response.status();
        let body = response.text().await?;
        Err(AppError::Provisioning(synapse_admin_error_message(
            "checking the Synapse admin token",
            status,
            &body,
        )))
    }
}

async fn synapse_reset_password(
    config: &Config,
    user_id: &str,
    new_password: &str,
    logout_devices: bool,
) -> Result<(), AppError> {
    let access_token = config.synapse_admin_access_token.as_ref().ok_or_else(|| {
        AppError::Config("SYNAPSE_ADMIN_ACCESS_TOKEN is required for password resets".into())
    })?;
    let client = Client::new();
    let url = synapse_reset_password_url(&config.synapse_admin_api_base_url, user_id);
    let request = client
        .post(&url)
        .bearer_auth(access_token)
        .json(&SynapseResetPasswordRequest {
            new_password,
            logout_devices,
        });

    let response = timeout(
        Duration::from_secs(config.provisioning_timeout_seconds),
        request.send(),
    )
    .await
    .map_err(|_| AppError::Timeout)??;

    if response.status().is_success() {
        return Ok(());
    }

    let status = response.status();
    let body = response.text().await?;
    Err(AppError::Provisioning(synapse_admin_error_message(
        "resetting the password",
        status,
        &body,
    )))
}

fn load_password_reset_record(
    conn: &Connection,
    token_hash: &str,
) -> Result<Option<PasswordResetRecord>, AppError> {
    conn.query_row(
        r#"
        SELECT
            reset_id,
            expires_at,
            user_id,
            redeemed_at,
            revoked_at,
            logout_devices
        FROM password_resets
        WHERE token_hash = ?1
        "#,
        params![token_hash],
        |row| {
            Ok(PasswordResetRecord {
                reset_id: row.get(0)?,
                expires_at: row.get(1)?,
                user_id: row.get(2)?,
                redeemed_at: row.get(3)?,
                revoked_at: row.get(4)?,
                logout_devices: row.get(5)?,
            })
        },
    )
    .optional()
    .map_err(AppError::from)
}

fn claim_password_reset(
    conn: &Connection,
    token_hash: &str,
    now: i64,
    claim_timeout_seconds: i64,
    user_id: &str,
) -> Result<bool, AppError> {
    let claimed_until = now + claim_timeout_seconds;
    let updated = conn.execute(
        r#"
        UPDATE password_resets
        SET claimed_at = ?2, claimed_until = ?3, claimed_by = ?4
        WHERE token_hash = ?1
          AND redeemed_at IS NULL
          AND revoked_at IS NULL
          AND expires_at > ?2
          AND (claimed_until IS NULL OR claimed_until < ?2)
        "#,
        params![token_hash, now, claimed_until, user_id],
    )?;

    Ok(updated == 1)
}

fn finalize_password_reset(
    conn: &Connection,
    reset_id: &str,
    token_hash: &str,
    saved_at: i64,
    user_id: &str,
    logout_devices: bool,
) -> Result<(), AppError> {
    conn.execute(
        r#"
        UPDATE password_resets
        SET claimed_at = NULL,
            claimed_until = NULL,
            claimed_by = NULL,
            redeemed_at = ?2,
            redeemed_by = ?3,
            logout_devices = ?4,
            last_failure_reason = NULL,
            last_failure_at = NULL
        WHERE token_hash = ?1
        "#,
        params![token_hash, saved_at, user_id, i64::from(logout_devices)],
    )?;
    let details =
        serde_json::json!({"user_id": user_id, "logout_devices": logout_devices}).to_string();
    record_reset_event(
        conn,
        reset_id,
        token_hash,
        "redeemed",
        Some(user_id),
        Some(&details),
    )?;

    Ok(())
}

fn mark_password_reset_failure(
    conn: &Connection,
    reset_id: &str,
    token_hash: &str,
    now: i64,
    reason: &str,
) -> Result<(), AppError> {
    conn.execute(
        r#"
        UPDATE password_resets
        SET claimed_at = NULL,
            claimed_until = NULL,
            claimed_by = NULL,
            last_failure_reason = ?2,
            last_failure_at = ?3
        WHERE token_hash = ?1
        "#,
        params![token_hash, reason, now],
    )?;
    let details = serde_json::json!({"reason": reason}).to_string();
    record_reset_event(conn, reset_id, token_hash, "failed", None, Some(&details))?;

    Ok(())
}

pub(crate) fn password_reset_detail(
    database_path: &std::path::Path,
    reset_id: &str,
) -> Result<PasswordResetDetailResponse, AppError> {
    let conn = open_connection(database_path)?;
    let reset = conn
        .query_row(
            r#"
            SELECT reset_id, token_preview, created_at, expires_at, created_by, note, user_id,
                   revoked_at, redeemed_at, redeemed_by, last_failure_reason, last_failure_at
            FROM password_resets
            WHERE reset_id = ?1
            "#,
            params![reset_id],
            |row| {
                Ok(PasswordResetListRecord {
                    reset_id: row.get(0)?,
                    token_preview: row.get(1)?,
                    created_at: row.get(2)?,
                    expires_at: row.get(3)?,
                    created_by: row.get(4)?,
                    note: row.get(5)?,
                    user_id: row.get(6)?,
                    revoked_at: row.get(7)?,
                    redeemed_at: row.get(8)?,
                    redeemed_by: row.get(9)?,
                    last_failure_reason: row.get(10)?,
                    last_failure_at: row.get(11)?,
                })
            },
        )
        .optional()?
        .ok_or_else(|| AppError::NotFound("Password reset not found.".into()))?;
    let mut stmt = conn.prepare(
        r#"
        SELECT id, reset_id, event_type, created_at, actor, details
        FROM password_reset_events
        WHERE reset_id = ?1
        ORDER BY id DESC
        "#,
    )?;
    let events = stmt
        .query_map(params![reset_id], |row| {
            Ok(PasswordResetEventRecord {
                id: row.get(0)?,
                reset_id: row.get::<_, Option<String>>(1)?.unwrap_or_default(),
                event_type: row.get(2)?,
                created_at: row.get(3)?,
                actor: row.get(4)?,
                details: row.get(5)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(PasswordResetDetailResponse { reset, events })
}

pub(crate) async fn get_password_reset(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    AxumPath(reset_id): AxumPath<String>,
) -> Response {
    if !crate::is_authorized(&headers, &state.config.admin_token) {
        return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    match password_reset_detail(&state.config.database_path, &reset_id) {
        Ok(detail) => Json(detail).into_response(),
        Err(AppError::NotFound(message)) => json_error(StatusCode::NOT_FOUND, message),
        Err(err) => json_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

pub(crate) async fn extend_password_reset(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    AxumPath(reset_id): AxumPath<String>,
    Json(request): Json<PasswordResetExtendRequest>,
) -> Response {
    if !crate::is_authorized(&headers, &state.config.admin_token) {
        return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    if !(1..=8760).contains(&request.extend_hours) {
        return json_error(StatusCode::BAD_REQUEST, "extend_hours must be 1..=8760");
    }
    match extend_password_reset_record(
        &state.config.database_path,
        &reset_id,
        request.extend_hours,
        request.reason.as_deref(),
    ) {
        Ok(expires_at) => {
            Json(serde_json::json!({"status":"extended","expires_at":expires_at})).into_response()
        }
        Err(AppError::NotFound(message)) => json_error(StatusCode::NOT_FOUND, message),
        Err(AppError::Conflict(message)) => json_error(StatusCode::CONFLICT, message),
        Err(err) => json_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

pub(crate) async fn rotate_password_reset(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    AxumPath(reset_id): AxumPath<String>,
    Json(request): Json<PasswordResetActionRequest>,
) -> Response {
    if !crate::is_authorized(&headers, &state.config.admin_token) {
        return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    match rotate_password_reset_record(&state.config, &reset_id, request.reason.as_deref()) {
        Ok(response) => (StatusCode::OK, Json(response)).into_response(),
        Err(AppError::NotFound(message)) => json_error(StatusCode::NOT_FOUND, message),
        Err(AppError::Conflict(message)) => json_error(StatusCode::CONFLICT, message),
        Err(err) => json_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

pub(crate) fn list_password_resets_records(
    database_path: &std::path::Path,
    status: Option<&str>,
    limit: i64,
    offset: i64,
    search: Option<&str>,
) -> Result<Vec<PasswordResetListRecord>, AppError> {
    let now = now_ts();
    let limit = limit.clamp(1, 500);
    let offset = offset.max(0);
    let mut filter = match status.unwrap_or("all") {
        "active" => {
            format!("WHERE revoked_at IS NULL AND redeemed_at IS NULL AND expires_at > {now}")
        }
        "expired" => {
            format!("WHERE revoked_at IS NULL AND redeemed_at IS NULL AND expires_at <= {now}")
        }
        "redeemed" => "WHERE redeemed_at IS NOT NULL".to_owned(),
        "revoked" => "WHERE revoked_at IS NOT NULL".to_owned(),
        _ => String::new(),
    };
    let mut bind: Vec<String> = Vec::new();
    if let Some(search) = search.map(str::trim).filter(|value| !value.is_empty()) {
        let clause = "(reset_id LIKE ?1 ESCAPE '\\' OR token_preview LIKE ?1 ESCAPE '\\' OR user_id LIKE ?1 ESCAPE '\\' OR COALESCE(note, '') LIKE ?1 ESCAPE '\\' OR created_by LIKE ?1 ESCAPE '\\')";
        if filter.is_empty() {
            filter = format!("WHERE {clause}");
        } else {
            filter = format!("{filter} AND {clause}");
        }
        bind.push(crate::like_pattern(search));
    }
    let sql = format!(
        r#"
        SELECT reset_id, token_preview, created_at, expires_at, created_by, note, user_id,
               revoked_at, redeemed_at, redeemed_by, last_failure_reason, last_failure_at
        FROM password_resets
        {filter}
        ORDER BY created_at DESC
        LIMIT {limit} OFFSET {offset}
        "#
    );

    let conn = open_connection(database_path)?;
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(rusqlite::params_from_iter(bind.iter()), |row| {
        Ok(PasswordResetListRecord {
            reset_id: row.get(0)?,
            token_preview: row.get(1)?,
            created_at: row.get(2)?,
            expires_at: row.get(3)?,
            created_by: row.get(4)?,
            note: row.get(5)?,
            user_id: row.get(6)?,
            revoked_at: row.get(7)?,
            redeemed_at: row.get(8)?,
            redeemed_by: row.get(9)?,
            last_failure_reason: row.get(10)?,
            last_failure_at: row.get(11)?,
        })
    })?;

    let mut records = Vec::new();
    for row in rows {
        records.push(row?);
    }

    Ok(records)
}

fn reset_token_hash(conn: &Connection, reset_id: &str) -> Result<String, AppError> {
    conn.query_row(
        "SELECT token_hash FROM password_resets WHERE reset_id = ?1",
        params![reset_id],
        |row| row.get::<_, String>(0),
    )
    .optional()?
    .ok_or_else(|| AppError::NotFound("Password reset not found.".into()))
}

pub(crate) fn record_reset_event(
    conn: &Connection,
    reset_id: &str,
    token_hash: &str,
    event_type: &str,
    actor: Option<&str>,
    details: Option<&str>,
) -> Result<(), AppError> {
    conn.execute(
        r#"
        INSERT INTO password_reset_events (reset_id, token_hash, event_type, created_at, actor, details)
        VALUES (?1, ?2, ?3, ?4, ?5, ?6)
        "#,
        params![reset_id, token_hash, event_type, now_ts(), actor, details],
    )?;
    Ok(())
}

pub(crate) fn expire_password_reset_record(
    database_path: &std::path::Path,
    reset_id: &str,
    reason: Option<&str>,
) -> Result<(), AppError> {
    let now = now_ts();
    let conn = open_connection(database_path)?;
    let token_hash = reset_token_hash(&conn, reset_id)?;
    conn.execute(
        r#"
        UPDATE password_resets
        SET expires_at = CASE WHEN expires_at > ?2 THEN ?2 ELSE expires_at END,
            claimed_at = NULL,
            claimed_until = NULL,
            claimed_by = NULL
        WHERE reset_id = ?1
        "#,
        params![reset_id, now],
    )?;
    let details = serde_json::json!({"reason": reason}).to_string();
    record_reset_event(
        &conn,
        reset_id,
        &token_hash,
        "expired",
        Some("admin-api"),
        Some(&details),
    )?;
    Ok(())
}

pub(crate) fn revoke_password_reset_record(
    database_path: &std::path::Path,
    reset_id: &str,
    reason: Option<&str>,
) -> Result<(), AppError> {
    let now = now_ts();
    let conn = open_connection(database_path)?;
    let token_hash = reset_token_hash(&conn, reset_id)?;
    conn.execute(
        r#"
        UPDATE password_resets
        SET revoked_at = COALESCE(revoked_at, ?2),
            claimed_at = NULL,
            claimed_until = NULL,
            claimed_by = NULL
        WHERE reset_id = ?1
        "#,
        params![reset_id, now],
    )?;
    let details = serde_json::json!({"reason": reason}).to_string();
    record_reset_event(
        &conn,
        reset_id,
        &token_hash,
        "revoked",
        Some("admin-api"),
        Some(&details),
    )?;
    Ok(())
}

pub(crate) fn revoke_all_password_resets_record(
    database_path: &std::path::Path,
    reason: Option<&str>,
) -> Result<usize, AppError> {
    let now = now_ts();
    let mut conn = open_connection(database_path)?;
    let tx = conn.transaction()?;
    let rows = {
        let mut stmt = tx
            .prepare("SELECT reset_id, token_hash FROM password_resets WHERE revoked_at IS NULL")?;
        let mut rows = Vec::new();
        for row in stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })? {
            rows.push(row?);
        }
        rows
    };
    let count = rows.len();
    let details = serde_json::json!({"reason": reason, "scope": "all"}).to_string();
    for (reset_id, token_hash) in rows {
        tx.execute(
            r#"
            UPDATE password_resets
            SET revoked_at = COALESCE(revoked_at, ?2),
                claimed_at = NULL,
                claimed_until = NULL,
                claimed_by = NULL
            WHERE reset_id = ?1
            "#,
            params![reset_id, now],
        )?;
        tx.execute(
            r#"
            INSERT INTO password_reset_events (reset_id, token_hash, event_type, created_at, actor, details)
            VALUES (?1, ?2, 'revoked', ?3, 'admin-api', ?4)
            "#,
            params![reset_id, token_hash, now, details],
        )?;
    }
    tx.commit()?;
    Ok(count)
}

pub(crate) fn count_revocable_password_resets(
    database_path: &std::path::Path,
) -> Result<i64, AppError> {
    let conn = open_connection(database_path)?;
    let count = conn.query_row(
        "SELECT COUNT(*) FROM password_resets WHERE revoked_at IS NULL",
        [],
        |row| row.get(0),
    )?;
    Ok(count)
}

pub(crate) fn extend_password_reset_record(
    database_path: &std::path::Path,
    reset_id: &str,
    extend_hours: i64,
    reason: Option<&str>,
) -> Result<i64, AppError> {
    let now = now_ts();
    let conn = open_connection(database_path)?;
    let row = conn
        .query_row(
            r#"
            SELECT token_hash, expires_at, redeemed_at, revoked_at
            FROM password_resets
            WHERE reset_id = ?1
            "#,
            params![reset_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, Option<i64>>(2)?,
                    row.get::<_, Option<i64>>(3)?,
                ))
            },
        )
        .optional()?
        .ok_or_else(|| AppError::NotFound("Password reset not found.".into()))?;
    let (token_hash, expires_at, redeemed_at, revoked_at) = row;
    if revoked_at.is_some() {
        return Err(AppError::Conflict(
            "Revoked reset links cannot be extended.".into(),
        ));
    }
    if redeemed_at.is_some() {
        return Err(AppError::Conflict(
            "Redeemed reset links cannot be extended.".into(),
        ));
    }
    if expires_at <= now {
        return Err(AppError::Conflict(
            "Expired reset links cannot be extended.".into(),
        ));
    }
    let new_expires_at = expires_at + extend_hours * 3600;
    conn.execute(
        "UPDATE password_resets SET expires_at = ?2 WHERE reset_id = ?1",
        params![reset_id, new_expires_at],
    )?;
    let details = serde_json::json!({"extend_hours": extend_hours, "reason": reason}).to_string();
    record_reset_event(
        &conn,
        reset_id,
        &token_hash,
        "extended",
        Some("admin-api"),
        Some(&details),
    )?;
    Ok(new_expires_at)
}

pub(crate) fn rotate_password_reset_record(
    config: &Config,
    reset_id: &str,
    reason: Option<&str>,
) -> Result<CreatePasswordResetResponse, AppError> {
    let now = now_ts();
    let conn = open_connection(&config.database_path)?;
    let row = conn
        .query_row(
            r#"
            SELECT expires_at, user_id, note, redeemed_at, revoked_at
            FROM password_resets
            WHERE reset_id = ?1
            "#,
            params![reset_id],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, Option<i64>>(3)?,
                    row.get::<_, Option<i64>>(4)?,
                ))
            },
        )
        .optional()?
        .ok_or_else(|| AppError::NotFound("Password reset not found.".into()))?;
    let (expires_at, user_id, _note, redeemed_at, revoked_at) = row;
    if revoked_at.is_some() {
        return Err(AppError::Conflict(
            "Revoked reset links cannot be rotated.".into(),
        ));
    }
    if redeemed_at.is_some() {
        return Err(AppError::Conflict(
            "Redeemed reset links cannot be rotated.".into(),
        ));
    }
    if expires_at <= now {
        return Err(AppError::Conflict(
            "Expired reset links cannot be rotated.".into(),
        ));
    }

    let token = generate_token();
    let token_hash = hash_token(&token);
    let token_preview = token_preview(&token);
    let new_expires_at = now + config.default_password_reset_ttl_hours.max(1) * 3600;
    conn.execute(
        r#"
        UPDATE password_resets
        SET token_hash = ?2,
            token_preview = ?3,
            expires_at = ?4,
            claimed_at = NULL,
            claimed_until = NULL,
            claimed_by = NULL,
            last_failure_reason = NULL,
            last_failure_at = NULL
        WHERE reset_id = ?1
        "#,
        params![reset_id, token_hash, token_preview, new_expires_at],
    )?;
    let details = serde_json::json!({"reason": reason}).to_string();
    record_reset_event(
        &conn,
        reset_id,
        &token_hash,
        "rotated",
        Some("admin-api"),
        Some(&details),
    )?;
    Ok(CreatePasswordResetResponse {
        reset_id: reset_id.to_owned(),
        reset_url: reset_link(config, &token),
        token,
        token_preview,
        created_at: now,
        expires_at: new_expires_at,
        user_id,
    })
}

pub(crate) fn migrate_password_resets_schema(_conn: &Connection) -> Result<(), AppError> {
    if !column_exists(_conn, "password_resets", "revoked_at")? {
        _conn.execute(
            "ALTER TABLE password_resets ADD COLUMN revoked_at INTEGER",
            [],
        )?;
    }

    if column_exists(_conn, "password_resets", "summary_password")? {
        _conn.execute(
            r#"
            UPDATE password_resets
            SET summary_password = NULL,
                summary_saved_at = NULL
            "#,
            [],
        )?;
    }

    Ok(())
}

fn column_exists(conn: &Connection, table: &str, column: &str) -> Result<bool, AppError> {
    let sql = format!("PRAGMA table_info({table})");
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map([], |row| row.get::<_, String>(1))?;
    for row in rows {
        if row? == column {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config() -> Config {
        crate::invite_flow_tests::config()
    }

    #[test]
    fn reset_intro_matches_the_invite_landing_shape() {
        let html = password_reset_intro_html(&test_config(), "tok", "@alice:example.com");
        assert!(html.contains("hero card"));
        assert!(html.contains(copy::RESET_STEPS));
        assert!(html.contains(copy::RESET_FINE_PRINT));
        assert!(html.contains("@alice:example.com"));
        assert_eq!(html.matches("@alice:example.com").count(), 1);
        assert!(password_reset_page_title(&test_config()).starts_with("Reset password"));
        assert!(html.contains("sessionStorage"));
        assert!(!html.contains("localStorage"));
        assert!(!html.contains("window.name"));
    }

    #[test]
    fn reset_summary_lists_every_platform_and_the_server_box() {
        let html = password_reset_summary_html(
            &test_config(),
            "tok",
            "@alice:example.com",
            Some("new-password"),
            Some(1_700_000_000),
            true,
        );
        assert!(html.contains("recovery-num\">2"));
        assert!(html.contains("recovery-num\">3"));
        assert!(html.contains("data-summary-field=\"sessions\""));
        assert!(html.contains("server-box"));
        assert!(html.contains("data-copy-text=\"https://matrix.example.com\""));
        for platform in [
            "App Store",
            "Google Play",
            "Element Desktop",
            "Element Web on this server",
        ] {
            assert!(html.contains(platform), "missing {platform}");
        }
        assert!(html.contains(copy::SESSIONS_LOGGED_OUT));
        assert!(html.contains(copy::SESSIONS_KEPT));
    }

    #[test]
    fn reset_form_keeps_logout_devices_checked_after_an_error() {
        let html = password_reset_form_html(
            &test_config(),
            "tok",
            "@alice:example.com",
            Some("<div class=\"notice error\">bad</div>"),
            true,
        );
        assert!(html.contains("checked"));
        assert!(html.contains("Step 1 of 3"));
        assert!(html.contains("matrix.org"));
    }

    #[test]
    fn reset_script_selects_the_block_by_token_and_never_uses_window_name() {
        let script = password_reset_summary_state_script("reset-token");
        assert!(script.contains("data-summary-token=\"reset-token\""));
        assert!(!script.contains("data-summary-key=\"reset-token\""));
        assert!(!script.contains("window.name"));
        assert!(script.contains("sessionsField"));
    }
}
