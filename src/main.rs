use std::{
    env,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::{
    extract::{Form, Path as AxumPath, Query, Request, State},
    http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use hmac::{Hmac, Mac};
use htmlescape::encode_minimal;
use rand::{rng, RngExt};
use reqwest::Client;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::{net::TcpListener, time::timeout};

mod admin;
mod copy;
mod password_reset;

type HmacSha1 = Hmac<Sha1>;

#[derive(Clone)]
struct AppState {
    config: Arc<Config>,
    login: Arc<std::sync::Mutex<LoginLimiter>>,
}

#[derive(Debug, Default)]
struct LoginLimiter {
    failures: u32,
    blocked_until: i64,
}

#[derive(Debug, Clone)]
struct Config {
    listen_addr: SocketAddr,
    database_path: PathBuf,
    provisioning_timeout_seconds: u64,
    provisioning_claim_timeout_seconds: u64,
    default_invite_ttl_hours: i64,
    default_use_limit: i64,
    default_password_reset_ttl_hours: i64,
    admin_token: String,
    synapse_admin_api_base_url: String,
    synapse_registration_shared_secret: String,
    synapse_admin_access_token: Option<String>,
    public_base_url: Option<String>,
    portal_title: String,
    portal_success_message: String,
    portal_failure_message: String,
    portal_root_message: String,
    homeserver_url: String,
    info_website_url: String,
}

#[derive(Debug, Error)]
enum AppError {
    #[error("database error: {0}")]
    Database(#[from] rusqlite::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("http request error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("request timed out")]
    Timeout,
    #[error("provisioning failed: {0}")]
    Provisioning(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("configuration error: {0}")]
    Config(String),
    #[error("{0}")]
    Conflict(String),
}

#[derive(Debug, Serialize)]
struct InviteRecord {
    invite_id: String,
    token_preview: String,
    created_at: i64,
    expires_at: i64,
    created_by: String,
    note: Option<String>,
    use_limit: i64,
    use_count: i64,
    revoked_at: Option<i64>,
    claimed_at: Option<i64>,
    claimed_until: Option<i64>,
    claimed_by: Option<String>,
    redeemed_at: Option<i64>,
    redeemed_by: Option<String>,
    last_failure_reason: Option<String>,
    last_failure_at: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct RedeemForm {
    username: String,
    password: String,
    confirm_password: String,
}

#[derive(Debug, Deserialize)]
struct InvitePageQuery {
    step: Option<String>,
    clear: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ListInvitesQuery {
    status: Option<String>,
    limit: Option<i64>,
    offset: Option<i64>,
    search: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct RevokeAllRequest {
    reason: Option<String>,
    confirm: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ExtendRequest {
    extend_hours: i64,
    reason: Option<String>,
}

#[derive(Debug, Serialize)]
struct InviteEventRecord {
    id: i64,
    invite_id: String,
    event_type: String,
    created_at: i64,
    actor: Option<String>,
    details: Option<String>,
}

#[derive(Debug, Serialize)]
struct InviteDetailResponse {
    invite: InviteRecord,
    events: Vec<InviteEventRecord>,
}

#[derive(Debug, Deserialize)]
struct CreateInviteRequest {
    created_by: Option<String>,
    note: Option<String>,
    expires_in_hours: Option<i64>,
    use_limit: Option<i64>,
}

#[derive(Debug, Serialize)]
struct CreateInviteResponse {
    invite_id: String,
    invite_url: String,
    token: String,
    token_preview: String,
    created_at: i64,
    expires_at: i64,
    use_limit: i64,
}

#[derive(Debug, Deserialize)]
struct RevokeInviteRequest {
    reason: Option<String>,
}

#[derive(Debug, Serialize)]
struct RevokeAllInvitesResponse {
    status: String,
    revoked_count: usize,
}

#[derive(Debug, Serialize)]
struct ErrorResponse {
    error: String,
}

fn build_app(config: Arc<Config>) -> Router {
    Router::new()
        .route("/", get(root_page))
        .route("/health", get(health))
        .route("/favicon.ico", get(favicon))
        .route("/invite/{token}", get(show_invite).post(redeem_invite))
        .route(
            "/reset/{token}",
            get(password_reset::show_password_reset).post(password_reset::redeem_password_reset),
        )
        .route("/admin", get(admin::dashboard))
        .route(
            "/admin/login",
            get(admin::login_page).post(admin::login_submit),
        )
        .route("/admin/logout", post(admin::logout))
        .route("/admin/invites", get(list_invites).post(create_invite))
        .route(
            "/admin/password-resets",
            get(password_reset::list_password_resets).post(password_reset::create_password_reset),
        )
        .route(
            "/admin/password-resets/{reset_id}/expire",
            post(password_reset::expire_password_reset),
        )
        .route(
            "/admin/password-resets/{reset_id}/revoke",
            post(password_reset::revoke_password_reset),
        )
        .route("/admin/ui/invites", post(admin::create_invite))
        .route(
            "/admin/ui/invites/revoke-all",
            post(admin::revoke_all_invites),
        )
        .route(
            "/admin/ui/invites/{invite_id}/expire",
            post(admin::expire_invite),
        )
        .route(
            "/admin/ui/invites/{invite_id}/revoke",
            post(admin::revoke_invite),
        )
        .route(
            "/admin/ui/invites/{invite_id}/rotate",
            post(admin::rotate_invite),
        )
        .route("/admin/ui/resets", post(admin::create_reset))
        .route(
            "/admin/ui/resets/revoke-all",
            post(admin::revoke_all_resets),
        )
        .route(
            "/admin/ui/resets/{reset_id}/expire",
            post(admin::expire_reset),
        )
        .route(
            "/admin/ui/resets/{reset_id}/revoke",
            post(admin::revoke_reset),
        )
        .route("/admin/preview/invite", get(admin::preview_invite))
        .route("/admin/preview/reset", get(admin::preview_reset))
        .route(
            "/admin/synapse-health",
            get(password_reset::synapse_admin_health),
        )
        .route("/admin/invites/revoke-all", post(revoke_all_invites))
        .route(
            "/admin/password-resets/revoke-all",
            post(revoke_all_password_resets),
        )
        .route("/admin/invites/{invite_id}/revoke", post(revoke_invite))
        .route("/admin/invites/{invite_id}/expire", post(expire_invite))
        .route("/admin/invites/{invite_id}/rotate", post(rotate_invite))
        .route("/admin/invites/{invite_id}/extend", post(extend_invite))
        .route("/admin/invites/{invite_id}", get(get_invite))
        .route(
            "/admin/password-resets/{reset_id}/extend",
            post(password_reset::extend_password_reset),
        )
        .route(
            "/admin/password-resets/{reset_id}/rotate",
            post(password_reset::rotate_password_reset),
        )
        .route(
            "/admin/password-resets/{reset_id}",
            get(password_reset::get_password_reset),
        )
        .route("/admin/export/invites", get(export_invites_csv))
        .route("/admin/export/resets", get(export_resets_csv))
        .route("/favicon.svg", get(favicon_svg))
        .route(
            "/admin/ui/invites/{invite_id}/extend",
            post(admin::extend_invite),
        )
        .route(
            "/admin/ui/invites/{invite_id}/detail",
            get(admin::invite_detail),
        )
        .route(
            "/admin/ui/resets/{reset_id}/extend",
            post(admin::extend_reset),
        )
        .route(
            "/admin/ui/resets/{reset_id}/rotate",
            post(admin::rotate_reset),
        )
        .route(
            "/admin/ui/resets/{reset_id}/detail",
            get(admin::reset_detail),
        )
        .layer(middleware::from_fn(security_headers))
        .with_state(AppState {
            config,
            login: Arc::new(std::sync::Mutex::new(LoginLimiter::default())),
        })
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let config = Arc::new(Config::from_env()?);
    init_database(&config.database_path)?;
    let listen_addr = config.listen_addr;

    let app = build_app(config.clone());

    let listener = TcpListener::bind(listen_addr).await?;
    axum::serve(listener, app).await?;

    Ok(())
}

impl Config {
    fn from_env() -> Result<Self, AppError> {
        let listen_addr = env::var("PORT")
            .ok()
            .and_then(|value| value.parse().ok())
            .map(|port| SocketAddr::from(([0, 0, 0, 0], port)))
            .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 3000)));

        let database_path = env::var("DATABASE_PATH")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("/data/invite-portal.sqlite3"));

        let provisioning_timeout_seconds = env::var("PROVISIONING_TIMEOUT_SECONDS")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(60);

        let provisioning_claim_timeout_seconds = env::var("PROVISIONING_CLAIM_TIMEOUT_SECONDS")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(900);

        let default_invite_ttl_hours = env::var("DEFAULT_INVITE_TTL_HOURS")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(8760);

        let default_use_limit = env::var("DEFAULT_USE_LIMIT")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(1);
        let default_password_reset_ttl_hours = env::var("DEFAULT_PASSWORD_RESET_TTL_HOURS")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(24);

        let admin_token = env::var("ADMIN_TOKEN")
            .map_err(|_| AppError::Config("ADMIN_TOKEN is required".into()))?;
        let synapse_admin_api_base_url = env::var("SYNAPSE_ADMIN_API_BASE_URL")
            .map_err(|_| AppError::Config("SYNAPSE_ADMIN_API_BASE_URL is required".into()))?;
        let synapse_registration_shared_secret = env::var("SYNAPSE_REGISTRATION_SHARED_SECRET")
            .map_err(|_| {
                AppError::Config("SYNAPSE_REGISTRATION_SHARED_SECRET is required".into())
            })?;
        let synapse_admin_access_token = env::var("SYNAPSE_ADMIN_ACCESS_TOKEN")
            .ok()
            .filter(|value| !value.trim().is_empty());
        let public_base_url = env::var("PUBLIC_BASE_URL")
            .ok()
            .filter(|value| !value.trim().is_empty());

        Ok(Self {
            listen_addr,
            database_path,
            provisioning_timeout_seconds,
            provisioning_claim_timeout_seconds,
            default_invite_ttl_hours,
            default_use_limit,
            default_password_reset_ttl_hours,
            admin_token,
            synapse_admin_api_base_url,
            synapse_registration_shared_secret,
            synapse_admin_access_token,
            public_base_url,
            portal_title: env_or_default("PORTAL_TITLE", "🤝 Join our community on Matrix"),
            portal_success_message: env_or_default("PORTAL_SUCCESS_MESSAGE", "✨ Your Matrix account is ready."),
            portal_failure_message: env_or_default("PORTAL_FAILURE_MESSAGE", "We could not create your account. Please try again, or ask the person who sent you this link."),
            portal_root_message: env_or_default("PORTAL_ROOT_MESSAGE", "To create your account, open the private invite link you received."),
            homeserver_url: env::var("HOMESERVER_URL").map_err(|_| AppError::Config("HOMESERVER_URL is required".into()))?,
            info_website_url: env::var("INFO_WEBSITE_URL").map_err(|_| AppError::Config("INFO_WEBSITE_URL is required".into()))?,
        })
    }
}

fn env_or_default(name: &str, default: &str) -> String {
    env::var(name)
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| default.to_owned())
}

fn init_database(path: &Path) -> Result<(), AppError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let conn = open_connection(path)?;
    conn.execute_batch(
        r#"
        PRAGMA journal_mode=WAL;
        PRAGMA foreign_keys=ON;

        CREATE TABLE IF NOT EXISTS invites (
            invite_id TEXT,
            token_hash TEXT PRIMARY KEY,
            token_preview TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,
            created_by TEXT NOT NULL,
            note TEXT,
            use_limit INTEGER NOT NULL,
            use_count INTEGER NOT NULL DEFAULT 0,
            revoked_at INTEGER,
            claimed_at INTEGER,
            claimed_until INTEGER,
            claimed_by TEXT,
            redeemed_at INTEGER,
            redeemed_by TEXT,
            last_failure_reason TEXT,
            last_failure_at INTEGER
        );

        CREATE TABLE IF NOT EXISTS invite_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            invite_id TEXT,
            token_hash TEXT NOT NULL,
            event_type TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            actor TEXT,
            details TEXT
        );

        CREATE TABLE IF NOT EXISTS password_resets (
            reset_id TEXT,
            token_hash TEXT PRIMARY KEY,
            token_preview TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,
            created_by TEXT NOT NULL,
            note TEXT,
            user_id TEXT NOT NULL,
            claimed_at INTEGER,
            claimed_until INTEGER,
            claimed_by TEXT,
            redeemed_at INTEGER,
            redeemed_by TEXT,
            revoked_at INTEGER,
            logout_devices INTEGER NOT NULL DEFAULT 0,
            last_failure_reason TEXT,
            last_failure_at INTEGER
        );

        CREATE TABLE IF NOT EXISTS password_reset_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            reset_id TEXT,
            token_hash TEXT NOT NULL,
            event_type TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            actor TEXT,
            details TEXT
        );
        "#,
    )?;

    migrate_invites_schema(&conn)?;
    password_reset::migrate_password_resets_schema(&conn)?;

    Ok(())
}

fn migrate_invites_schema(conn: &Connection) -> Result<(), AppError> {
    if !column_exists(conn, "invites", "invite_id")? {
        conn.execute("ALTER TABLE invites ADD COLUMN invite_id TEXT", [])?;
    }

    if !column_exists(conn, "invite_events", "invite_id")? {
        conn.execute("ALTER TABLE invite_events ADD COLUMN invite_id TEXT", [])?;
    }

    if column_exists(conn, "invites", "summary_username")? {
        conn.execute(
            r#"
            UPDATE invites
            SET summary_username = NULL,
                summary_password = NULL,
                summary_saved_at = NULL
            "#,
            [],
        )?;
    }

    conn.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_invites_invite_id ON invites(invite_id)",
        [],
    )?;
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_invite_events_invite_id ON invite_events(invite_id)",
        [],
    )?;
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_reset_events_reset_id ON password_reset_events(reset_id)",
        [],
    )?;

    let mut stmt =
        conn.prepare("SELECT token_hash FROM invites WHERE invite_id IS NULL OR invite_id = ''")?;
    let mut token_hashes = Vec::new();
    for row in stmt.query_map([], |row| row.get::<_, String>(0))? {
        token_hashes.push(row?);
    }
    for token_hash in token_hashes {
        let mut invite_id = generate_invite_id();
        loop {
            let updated = conn.execute(
                "UPDATE invites SET invite_id = ?2 WHERE token_hash = ?1 AND (invite_id IS NULL OR invite_id = '')",
                params![token_hash, invite_id],
            )?;
            if updated == 1 {
                break;
            }
            invite_id = generate_invite_id();
        }
    }

    let mut stmt = conn.prepare(
        r#"
        SELECT e.id, i.invite_id
        FROM invite_events e
        JOIN invites i ON i.token_hash = e.token_hash
        WHERE e.invite_id IS NULL OR e.invite_id = ''
        "#,
    )?;
    let mut event_backfills = Vec::new();
    for row in stmt.query_map([], |row| {
        Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
    })? {
        event_backfills.push(row?);
    }
    for (id, invite_id) in event_backfills {
        conn.execute(
            "UPDATE invite_events SET invite_id = ?2 WHERE id = ?1",
            params![id, invite_id],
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

fn open_connection(path: &Path) -> Result<Connection, AppError> {
    let conn = Connection::open(path)?;
    conn.busy_timeout(Duration::from_secs(5))?;
    Ok(conn)
}

pub(crate) fn like_pattern(query: &str) -> String {
    let escaped = query
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_");
    format!("%{escaped}%")
}

pub(crate) fn csv_field(value: &str) -> String {
    if value.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_owned()
    }
}

pub(crate) fn csv_row(fields: &[String]) -> String {
    let mut row = String::new();
    for (index, field) in fields.iter().enumerate() {
        if index > 0 {
            row.push(',');
        }
        row.push_str(&csv_field(field));
    }
    row.push_str("\r\n");
    row
}

fn now_ts() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn generate_token() -> String {
    let mut bytes = [0u8; 32];
    rng().fill(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

fn generate_invite_id() -> String {
    let mut bytes = [0u8; 16];
    rng().fill(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

fn hash_token(token: &str) -> String {
    let digest = Sha256::digest(token.as_bytes());
    hex::encode(digest)
}

fn token_preview(token: &str) -> String {
    token.chars().take(10).collect()
}

fn validate_username(username: &str) -> Result<(), String> {
    let trimmed = username.trim();
    if trimmed != username {
        return Err("Username must not start or end with spaces.".into());
    }
    if trimmed.len() < 3 || trimmed.len() > 64 {
        return Err("Username must be between 3 and 64 characters long.".into());
    }
    if !trimmed
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-' | '='))
    {
        return Err("Username may only contain letters, numbers, dots, underscores, hyphens, and equals signs.".into());
    }
    Ok(())
}

fn validate_password(password: &str) -> Result<(), String> {
    if password.len() < 8 {
        return Err("Password must be at least 8 characters long.".into());
    }
    Ok(())
}

const PORTAL_CSS: &str = include_str!("../assets/portal.css");
const MATRIX_MARK: &str = include_str!("../assets/matrix-mark.svg");

fn site_brand() -> String {
    format!(
        r#"<header class="site-brand">
  <span class="brand-mark brand-matrix" aria-hidden="true">{MATRIX_MARK}</span>
  <span class="brand-word">Matrix</span>
</header>"#
    )
}

const COPY_JS: &str = r#"<script>
    document.addEventListener("click", function (event) {
      var node = event.target;
      var button = null;

      while (node && node !== document) {
        if (node.matches && node.matches("[data-copy-text]")) {
          button = node;
          break;
        }

        node = node.parentNode;
      }

      if (!button) return;

      var text = button.getAttribute("data-copy-text");
      if (!text) {
        var target = button.getAttribute("data-copy-target");
        var targetNode = target ? document.querySelector(target) : null;
        text = targetNode ? targetNode.textContent : "";
      }
      if (!text) return;

      var status = null;
      var card = button;

      while (card && card !== document) {
        if (card.classList && card.classList.contains("card")) {
          status = card.querySelector(".copy-status");
          break;
        }

        card = card.parentNode;
      }

      function showCopied(originalText) {
        button.textContent = "Copied";
        if (status) status.textContent = "Copied server address.";
        setTimeout(function () {
          button.textContent = originalText;
          if (status) status.textContent = "";
        }, 1200);
      }

      var original = button.textContent || "Copy";

      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(function () {
          showCopied(original);
        }).catch(function () {
          if (status) status.textContent = "Could not copy automatically. Select the address and copy it manually.";
        });
      } else {
        if (status) status.textContent = "Could not copy automatically. Select the address and copy it manually.";
      }
    });
</script>"#;

fn html_document(title: &str, body: String, body_class: &str, include_copy_js: bool) -> String {
    let favicon = format!("data:image/svg+xml;base64,{}", STANDARD.encode(MATRIX_MARK));
    format!(
        r##"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="light dark">
  <meta name="theme-color" content="#f7f9fa" media="(prefers-color-scheme: light)">
  <meta name="theme-color" content="#101317" media="(prefers-color-scheme: dark)">
  <meta name="format-detection" content="telephone=no">
  <link rel="icon" type="image/svg+xml" href="{favicon}">
  <title>{title}</title>
  <style>{css}</style>
  {copy_js}
</head>
<body class="{body_class}">
{brand}
<main>
{body}
</main>
</body>
</html>"##,
        title = encode_minimal(title),
        favicon = favicon,
        body = body,
        css = PORTAL_CSS,
        copy_js = if include_copy_js { COPY_JS } else { "" },
        body_class = encode_minimal(body_class),
        brand = if body_class == "admin" {
            String::new()
        } else {
            site_brand()
        },
    )
}

fn invite_page_title(config: &Config) -> String {
    format!(
        "Join {} · Matrix",
        homeserver_url_host(&config.homeserver_url)
    )
}

fn page(title: &str, content: &str) -> Html<String> {
    Html(html_document(title, content.to_owned(), "", true))
}

pub(crate) fn page_admin(title: &str, content: &str) -> Html<String> {
    Html(html_document(title, content.to_owned(), "admin", false))
}

async fn security_headers(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline';              img-src 'self' data:; font-src 'self' data:; form-action 'self';              base-uri 'none'; frame-ancestors 'none'",
        ),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    );
    response
}

fn invite_link(config: &Config, token: &str) -> String {
    if let Some(base_url) = &config.public_base_url {
        format!("{}/invite/{}", base_url.trim_end_matches('/'), token)
    } else {
        format!("/invite/{}", token)
    }
}

fn homeserver_url_host(homeserver_url: &str) -> String {
    let without_scheme = homeserver_url
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(homeserver_url);

    let host = without_scheme
        .trim_end_matches('/')
        .split('/')
        .next()
        .unwrap_or(without_scheme);

    host.to_owned()
}

fn homeserver_host(homeserver_url: &str) -> String {
    let host = homeserver_url_host(homeserver_url);

    host.strip_prefix("matrix.")
        .unwrap_or(host.as_str())
        .to_owned()
}

fn element_client_url(homeserver_url: &str) -> String {
    format!("https://element.{}", homeserver_host(homeserver_url))
}

fn synapse_register_url(base_url: &str) -> String {
    format!("{}/v1/register", base_url.trim_end_matches('/'))
}

fn synapse_register_error_message(action: &str, status: reqwest::StatusCode, body: &str) -> String {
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
        format!(
            "Synapse admin API {} failed with status {}: {}",
            action, status, message
        )
    } else {
        format!(
            "Synapse registration API {} failed with status {}",
            action, status
        )
    }
}

fn synapse_registration_mac(
    shared_secret: &str,
    nonce: &str,
    username: &str,
    password: &str,
    admin: bool,
) -> Result<String, AppError> {
    let mut mac = HmacSha1::new_from_slice(shared_secret.as_bytes())
        .map_err(|_| AppError::Config("SYNAPSE_REGISTRATION_SHARED_SECRET is invalid".into()))?;
    mac.update(nonce.as_bytes());
    mac.update(b"\0");
    mac.update(username.as_bytes());
    mac.update(b"\0");
    mac.update(password.as_bytes());
    mac.update(b"\0");
    mac.update(if admin {
        &b"admin"[..]
    } else {
        &b"notadmin"[..]
    });

    Ok(hex::encode(mac.finalize().into_bytes()))
}

#[derive(Debug, Deserialize)]
struct SynapseRegistrationNonceResponse {
    nonce: String,
}

#[derive(Debug, Serialize)]
struct SynapseRegistrationRequest<'a> {
    nonce: &'a str,
    username: &'a str,
    password: &'a str,
    admin: bool,
    mac: String,
}

fn synapse_username_taken(status: reqwest::StatusCode, body: &str) -> bool {
    if !status.is_client_error() {
        return false;
    }

    let body = body.to_ascii_lowercase();
    body.contains("already taken")
        || body.contains("already exists")
        || body.contains("user already exists")
        || body.contains("user id already exists")
        || body.contains("duplicate")
}

async fn provision_user_via_synapse_registration_shared_secret(
    config: Arc<Config>,
    username: &str,
    password: &str,
) -> Result<(), AppError> {
    let client = Client::new();
    let register_url = synapse_register_url(&config.synapse_admin_api_base_url);

    let nonce_response = client.get(&register_url).send().await?;
    if !nonce_response.status().is_success() {
        let status = nonce_response.status();
        let body = nonce_response.text().await?;
        return Err(AppError::Provisioning(synapse_register_error_message(
            "fetching a registration nonce",
            status,
            &body,
        )));
    }

    let nonce = nonce_response
        .json::<SynapseRegistrationNonceResponse>()
        .await?
        .nonce;

    let mac = synapse_registration_mac(
        &config.synapse_registration_shared_secret,
        &nonce,
        username,
        password,
        false,
    )?;

    let response = client
        .post(&register_url)
        .json(&SynapseRegistrationRequest {
            nonce: &nonce,
            username,
            password,
            admin: false,
            mac,
        })
        .send()
        .await?;

    if response.status().is_success() {
        return Ok(());
    }

    let status = response.status();
    let body = response.text().await?;
    if synapse_username_taken(status, &body) {
        return Err(AppError::Provisioning(
            "This username is already in use. Please choose a different one.".to_string(),
        ));
    }

    Err(AppError::Provisioning(synapse_register_error_message(
        "creating the user",
        status,
        &body,
    )))
}

fn invite_form_html(config: &Config, token: &str, notice_html: &str) -> String {
    let homeserver_host = homeserver_url_host(&config.homeserver_url);
    format!(
        r#"
<div class="invite-shell">
  <nav aria-label="Signup progress">
    <ol class="steps">
      <li class="is-current">Create account</li>
      <li>Get Element X</li>
      <li>Save recovery key</li>
    </ol>
  </nav>

  <div class="card" data-invite-form-key="{key}" data-invite-form-token="{token}">
    <p class="eyebrow">{eyebrow}</p>
    <h1>Create your account</h1>
    <p class="lede">Pick a username and password. The account lives on this server.</p>
    {server_note}
    {notice}
    <form method="post" autocomplete="off">
      <label for="username">Username</label>
      <input id="username" name="username" autocomplete="username" autocapitalize="none" spellcheck="false"
             minlength="3" maxlength="64" pattern="[A-Za-z0-9._=-]+" required
             aria-describedby="username-hint">
      <p id="username-hint" class="form-hint">3–64 characters. Letters, numbers, dots, underscores, hyphens, equals.</p>

      <label for="password">Password</label>
      <input id="password" name="password" type="password" autocomplete="new-password" autocapitalize="none"
             spellcheck="false" minlength="8" required aria-describedby="password-hint">
      <p id="password-hint" class="form-hint">At least 8 characters. Use a password manager if you can.</p>

      <label for="confirm_password">Confirm password</label>
      <input id="confirm_password" name="confirm_password" type="password" autocomplete="new-password"
             autocapitalize="none" spellcheck="false" minlength="8" required>

      <button type="submit" class="btn-block">Create account</button>
    </form>
    <p class="quiet">No email address or phone number needed. Keep your real name out of your username.</p>
    <p class="quiet"><a href="/invite/{token}">Back to the invite</a></p>
  </div>
</div>
{script}
"#,
        key = encode_minimal(token),
        token = encode_minimal(token),
        eyebrow = copy::FORM_EYEBROW,
        server_note = copy::server_note(&homeserver_host, &config.homeserver_url),
        notice = notice_html,
        script = draft_state_script(token),
    )
}

fn onboarding_intro(config: &Config, token: &str) -> String {
    let homeserver_host = homeserver_url_host(&config.homeserver_url);
    format!(
        r#"
<div class="invite-shell">
  <section class="hero card">
    <h1>Join <span class="hero-host">{host}</span></h1>
    <p class="lede">{lede}</p>
    <a class="button btn-block" href="/invite/{token}?step=form">Create your account</a>
    <p class="meta">About a minute · no email needed</p>
  </section>

  {steps}

  {fine_print}

  <p class="quiet">Questions? <a href="{info}" target="_blank" rel="noreferrer">Read the guide</a></p>
</div>
<script>
  (() => {{
    const summaryKey = "{storage_key}";
    const token = "{token}";
    const summaryUrl = '/invite/' + token + '?step=summary';
    const maxAgeMs = 48 * 60 * 60 * 1000;
    const parseSnapshot = (raw) => {{
      try {{
        if (!raw) return null;
        const state = typeof raw === 'string' ? JSON.parse(raw) : raw;
        if (!state || state.token !== token) return null;
        if (!state.username || !state.password) return null;
        return {{
          token,
          username: state.username,
          password: state.password,
          saved_at: Number(state.saved_at) || Date.now(),
        }};
      }} catch (_) {{
        return null;
      }}
    }};
    const readSnapshot = () => {{
      const state =
        parseSnapshot(window.sessionStorage.getItem(summaryKey)) ||
        parseSnapshot(window.history.state && window.history.state.matrixInvitePortalSummary);
      if (state && Date.now() - state.saved_at <= maxAgeMs) {{
        return state;
      }}
      return null;
    }};
    const restoreSummary = () => {{
      const state = readSnapshot();
      if (!state) return false;

      try {{
        window.sessionStorage.setItem(summaryKey, JSON.stringify(state));
        window.history.replaceState({{ matrixInvitePortalSummary: state }}, '', summaryUrl);
      }} catch (_) {{}}

      window.location.replace(summaryUrl);
      return true;
    }};
    try {{
      if (restoreSummary()) {{
        return;
      }}

      if (window.sessionStorage.getItem(summaryKey)) {{
        window.sessionStorage.removeItem(summaryKey);
      }}
    }} catch (_) {{}}

    window.addEventListener('pageshow', restoreSummary);
  }})();
</script>
"#,
        host = encode_minimal(&homeserver_host),
        lede = copy::INVITE_LEDE,
        token = encode_minimal(token),
        steps = copy::INVITE_STEPS,
        fine_print = copy::INVITE_FINE_PRINT,
        info = encode_minimal(&config.info_website_url),
        storage_key = encode_minimal(&summary_storage_key(token)),
    )
}

fn summary_storage_key(token: &str) -> String {
    format!("matrix-invite-portal.summary.{}", token)
}

fn clear_summary_state_page(token: &str) -> String {
    format!(
        r#"
<div class="card">
  <h1>Saved signup details cleared</h1>
  <p class="muted small">Taking you back to your invite page…</p>
</div>
<script>
  (() => {{
    const token = "{}";
    const summaryKey = 'matrix-invite-portal.summary.' + token;
    const draftKey = 'matrix-invite-portal.draft.' + token;
    try {{
      window.sessionStorage.removeItem(summaryKey);
      window.sessionStorage.removeItem(draftKey);
      window.history.replaceState(null, '', '/invite/' + token);
    }} catch (_) {{}}
    window.location.replace('/invite/' + token);
  }})();
</script>
"#,
        encode_minimal(token),
    )
}

pub(crate) fn onboarding_summary(
    config: &Config,
    token: &str,
    username: Option<&str>,
    password: Option<&str>,
    saved_at: Option<i64>,
) -> String {
    let homeserver_display = homeserver_url_host(&config.homeserver_url);
    let storage_key = summary_storage_key(token);
    let summary_mode = if username.is_some() && password.is_some() {
        "save"
    } else {
        "load"
    };
    let username_value = username.unwrap_or("");
    let password_value = password.unwrap_or("");
    format!(
        r#"
<div class="invite-shell summary-block"
     data-summary-mode="{mode}"
     data-summary-key="{key}"
     data-summary-token="{token}"
     data-summary-username="{username}"
     data-summary-password="{password}"
     data-summary-saved-at="{saved_at}">
  <section class="card summary-hero">
    <p class="eyebrow">{eyebrow}</p>
    <h1>Account created</h1>
    <p class="lede">{success}</p>
  </section>

  <section class="card">
    <div class="recovery-head"><span class="recovery-num">2</span><h2>{element_heading}</h2></div>
    <p class="card-lead">{element_lead}</p>
    {links}
    <p class="sub-head">{sign_in_heading}</p>
    <div class="credentials">
      {username_row}
      {password_row}
    </div>
    <div class="server-box">
      <span class="server-box-label">{server_label}</span>
      <a class="server-box-host" href="{url}" target="_blank" rel="noreferrer">{host}</a>
      <button type="button" class="btn small secondary" data-copy-text="{url}">Copy</button>
    </div>
    <p class="server-warning">{server_warning}</p>
  </section>

  <section class="recovery card">
    <div class="recovery-head"><span class="recovery-num">3</span><h2>{recovery_heading}</h2></div>
    <p>{recovery_body}</p>
    <p class="recovery-warning">{recovery_warning}</p>
    <label class="ack"><input type="checkbox" id="recovery-ack"> I saved it</label>
  </section>

  <p class="quiet">{privacy} <a href="{help}" target="_blank" rel="noreferrer">Help</a></p>

  <div class="actions summary-actions">
    <a class="secondary" href="/invite/{token}?step=form&fresh=1" data-reset-invite-state>Start over</a>
    <a class="secondary" href="/invite/{token}?clear=1" data-clear-invite-state>Clear saved details</a>
  </div>
</div>
{script}
"#,
        mode = summary_mode,
        key = encode_minimal(&storage_key),
        token = encode_minimal(token),
        username = encode_minimal(username_value),
        password = encode_minimal(password_value),
        saved_at = encode_minimal(&saved_at.map(|value| value.to_string()).unwrap_or_default()),
        eyebrow = copy::SUMMARY_EYEBROW,
        success = encode_minimal(&config.portal_success_message),
        sign_in_heading = copy::SIGN_IN_HEADING,
        username_row = copy::credential_row(
            "Username",
            "username",
            "[data-summary-field=username]",
            username_value
        ),
        password_row = copy::credential_row(
            "Password",
            "password",
            "[data-summary-field=password]",
            password_value
        ),
        server_label = copy::SERVER_LABEL,
        server_warning = copy::SERVER_WARNING,
        element_heading = copy::ELEMENT_X_HEADING,
        element_lead = copy::ELEMENT_X_LEAD,
        links = onboarding_links(config),
        host = encode_minimal(&homeserver_display),
        url = encode_minimal(&config.homeserver_url),
        recovery_heading = copy::RECOVERY_KEY_HEADING,
        recovery_body = copy::RECOVERY_KEY_BODY,
        recovery_warning = copy::RECOVERY_KEY_WARNING,
        privacy = copy::PRIVACY_NOTE,
        help = encode_minimal(&config.info_website_url),
        script = summary_state_script(token),
    )
}

fn draft_state_script(token: &str) -> String {
    format!(
        r#"
<script>
  (() => {{
    const block = document.querySelector('[data-invite-form-key="{}"]');
    if (!block) return;

    const fresh = new URLSearchParams(window.location.search).get('fresh') === '1';
    const summaryKey = 'matrix-invite-portal.summary.' + block.dataset.inviteFormToken;
    const draftKey = 'matrix-invite-portal.draft.' + block.dataset.inviteFormToken;
    const token = block.dataset.inviteFormToken || '';
    const summaryUrl = '/invite/' + token + '?step=summary';
    const form = block.querySelector('form');
    const usernameInput = block.querySelector('#username');
    const passwordInput = block.querySelector('#password');
    const confirmInput = block.querySelector('#confirm_password');
    const maxAgeMs = 48 * 60 * 60 * 1000;

    const parseSnapshot = (raw) => {{
      try {{
        if (!raw) return null;
        const state = typeof raw === 'string' ? JSON.parse(raw) : raw;
        if (!state || state.token !== token) return null;
        if (!state.username || !state.password) return null;
        return {{
          token,
          username: state.username,
          password: state.password,
          saved_at: Number(state.saved_at) || Date.now(),
        }};
      }} catch (_) {{
        return null;
      }}
    }};
    const readSnapshot = () => {{
      const state =
        parseSnapshot(window.sessionStorage.getItem(summaryKey)) ||
        parseSnapshot(window.history.state && window.history.state.matrixInvitePortalSummary);
      if (state && Date.now() - state.saved_at <= maxAgeMs) {{
        return state;
      }}
      return null;
    }};

    const clearForm = () => {{
      if (form) form.reset();
      if (usernameInput) usernameInput.value = '';
      if (passwordInput) passwordInput.value = '';
      if (confirmInput) confirmInput.value = '';
    }};

    if (fresh) {{
      try {{
        window.sessionStorage.removeItem(summaryKey);
        window.sessionStorage.removeItem(draftKey);
        }} catch (_) {{}}
    }}

    try {{
      const state = readSnapshot();
      if (state) {{
        window.sessionStorage.setItem(summaryKey, JSON.stringify(state));
          try {{
          window.history.replaceState({{ matrixInvitePortalSummary: state }}, '', summaryUrl);
        }} catch (_) {{}}
        window.location.replace(summaryUrl);
        return;
      }}

      if (window.sessionStorage.getItem(summaryKey)) {{
        window.sessionStorage.removeItem(summaryKey);
      }}
    }} catch (_) {{}}

    window.addEventListener('pageshow', () => {{
      try {{
        const state = readSnapshot();
        if (state) {{
          window.location.replace(summaryUrl);
        }}
      }} catch (_) {{}}
    }});

    clearForm();
    window.addEventListener('pageshow', clearForm);
  }})();
</script>
"#,
        encode_minimal(token),
    )
}

fn summary_state_script(token: &str) -> String {
    format!(
        r#"
<script>
  (() => {{
    const block = document.querySelector('[data-summary-token="{}"]');
    if (!block) return;

    const key = block.dataset.summaryKey;
    const draftKey = 'matrix-invite-portal.draft.' + block.dataset.summaryToken;
    const mode = block.dataset.summaryMode;
    const token = block.dataset.summaryToken;
    const usernameField = block.querySelector('[data-summary-field="username"]');
    const passwordField = block.querySelector('[data-summary-field="password"]');
    const resetLink = block.querySelector('[data-reset-invite-state]');
    const clearLink = block.querySelector('[data-clear-invite-state]');
    const maxAgeMs = 48 * 60 * 60 * 1000;

    const parseSnapshot = (raw) => {{
      try {{
        if (!raw) return null;
        const state = typeof raw === 'string' ? JSON.parse(raw) : raw;
        if (!state || state.token !== token) return null;
        if (!state.username || !state.password) return null;
        return {{
          token,
          username: state.username,
          password: state.password,
          saved_at: Number(state.saved_at) || Date.now(),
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
      if (usernameField) usernameField.textContent = data.username || '';
      if (passwordField) passwordField.textContent = data.password || '';
    }};

    const persistSnapshot = (data) => {{
      window.sessionStorage.setItem(key, JSON.stringify(data));
    }};

    const clearSnapshot = () => {{
      window.sessionStorage.removeItem(key);
      window.sessionStorage.removeItem(draftKey);
    }};

    const restoreSummary = () => {{
      const state = readSnapshot();
      if (!state) return false;

      persistSnapshot(state);
      writeState(state);
      return true;
    }};

    try {{
      if (mode === 'save') {{
        const payload = {{
          token,
          username: block.dataset.summaryUsername || '',
          password: block.dataset.summaryPassword || '',
          saved_at: Number(block.dataset.summarySavedAt) || Date.now(),
        }};
        persistSnapshot(payload);
        writeState(payload);
      }} else {{
        restoreSummary();
      }}
    }} catch (_) {{
      return;
    }}

    if (resetLink) {{
      resetLink.addEventListener('click', () => {{
        try {{
          clearSnapshot();
        }} catch (_) {{}}
      }});
    }}

    if (clearLink) {{
      clearLink.addEventListener('click', () => {{
        try {{
          clearSnapshot();
        }} catch (_) {{}}
      }});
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
    )
}

fn onboarding_links(config: &Config) -> String {
    let client_url = element_client_url(&config.homeserver_url);

    // Every platform is a row, so nobody has to work out that "Element" means
    // "install an app". The browser row needs no install, so it says so.
    format!(
        r#"<ul class="platforms">
  <li><span class="platform">iPhone, iPad</span><a href="https://apps.apple.com/app/id1631335820" target="_blank" rel="noreferrer">Element X · App Store</a></li>
  <li><span class="platform">Android</span><a href="https://play.google.com/store/apps/details?id=io.element.android.x" target="_blank" rel="noreferrer">Element X · Google Play</a></li>
  <li><span class="platform">Computer</span><a href="https://element.io/download" target="_blank" rel="noreferrer">Element Desktop</a></li>
  <li><span class="platform">Browser</span><a href="{client_url}" target="_blank" rel="noreferrer">Element Web on this server</a></li>
</ul>"#,
        client_url = encode_minimal(&client_url),
    )
}

fn json_error(status: StatusCode, message: impl Into<String>) -> Response {
    (
        status,
        Json(ErrorResponse {
            error: message.into(),
        }),
    )
        .into_response()
}

fn html_error(status: StatusCode, title: &str, body: &str) -> Response {
    (status, page(title, body)).into_response()
}

fn is_authorized(headers: &HeaderMap, expected_token: &str) -> bool {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .map(|token| token == expected_token)
        .unwrap_or(false)
}

async fn health() -> &'static str {
    "ok"
}

async fn favicon() -> StatusCode {
    StatusCode::NO_CONTENT
}

async fn favicon_svg() -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "image/svg+xml")],
        MATRIX_MARK,
    )
        .into_response()
}

async fn root_page(State(state): State<AppState>) -> Html<String> {
    page(
        &state.config.portal_title,
        &format!(
            r#"
<div class="card">
  <h1>{}</h1>
  <p>{}</p>
  <p class="muted">{}</p>
</div>
"#,
            encode_minimal(&state.config.portal_title),
            encode_minimal(&state.config.portal_root_message),
            encode_minimal(
                "This website only creates accounts for people who were given a private invite link."
            ),
        ),
    )
}

async fn show_invite(
    State(state): State<AppState>,
    AxumPath(token): AxumPath<String>,
    Query(query): Query<InvitePageQuery>,
) -> Response {
    let status = load_invite_status(&state.config.database_path, &token);
    let show_form = query.step.as_deref() == Some("form");
    let show_summary = query.step.as_deref() == Some("summary");
    let wants_clear = query.clear.as_deref() == Some("1");
    match status {
        Ok(Some(invite)) if invite.revoked_at.is_some() => html_error(
            StatusCode::GONE,
            copy::INVITE_PAGE_CANCELLED,
            &format!(
                r#"<div class="card"><h1>{}</h1><div class="notice error">{}</div><p>{}</p></div>"#,
                copy::INVITE_PAGE_CANCELLED,
                copy::NOTICE_INVITE_CANCELLED,
                encode_minimal(&state.config.portal_failure_message),
            ),
        ),
        Ok(Some(invite)) if invite.expires_at <= now_ts() => html_error(
            StatusCode::GONE,
            copy::INVITE_PAGE_EXPIRED,
            &format!(
                r#"<div class="card"><h1>{}</h1><div class="notice error">{}</div><p>{}</p></div>"#,
                copy::INVITE_PAGE_EXPIRED,
                copy::NOTICE_INVITE_EXPIRED,
                encode_minimal(&state.config.portal_failure_message),
            ),
        ),
        Ok(Some(invite)) => {
            let invite_used = invite.use_limit > 0 && invite.use_count >= invite.use_limit;
            let message = if invite.last_failure_at.is_some() {
                format!(
                    r#"<div class="notice error">{}</div>"#,
                    copy::NOTICE_LAST_ATTEMPT_FAILED
                )
            } else {
                String::new()
            };

            if wants_clear {
                return page(
                    &invite_page_title(&state.config),
                    &clear_summary_state_page(&token),
                )
                .into_response();
            }

            if show_summary || invite_used {
                let used_notice = if invite_used {
                    format!(
                        r#"<div class="notice info">{}</div>"#,
                        copy::NOTICE_INVITE_USED_SUMMARY
                    )
                } else {
                    String::new()
                };
                page(
                    &invite_page_title(&state.config),
                    &format!(
                        "{used_notice}{summary}",
                        summary = onboarding_summary(&state.config, &token, None, None, None),
                    ),
                )
                .into_response()
            } else if show_form && !invite_used {
                page(
                    &invite_page_title(&state.config),
                    &invite_form_html(&state.config, &token, &message),
                )
                .into_response()
            } else {
                page(
                    &invite_page_title(&state.config),
                    &onboarding_intro(&state.config, &token),
                )
                .into_response()
            }
        }
        Ok(None) => html_error(
            StatusCode::NOT_FOUND,
            copy::INVITE_PAGE_NOT_VALID,
            &format!(
                r#"<div class="card"><h1>{}</h1><p>{}</p></div>"#,
                copy::INVITE_PAGE_NOT_VALID,
                copy::NOTICE_INVITE_NOT_FOUND,
            ),
        ),
        Err(AppError::NotFound(_)) => html_error(
            StatusCode::NOT_FOUND,
            copy::INVITE_PAGE_NOT_VALID,
            &format!(
                r#"<div class="card"><h1>{}</h1><p>{}</p></div>"#,
                copy::INVITE_PAGE_NOT_VALID,
                copy::NOTICE_INVITE_NOT_FOUND,
            ),
        ),
        Err(_) => html_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            copy::ERROR_TITLE,
            copy::ERROR_CARD,
        ),
    }
}

async fn redeem_invite(
    State(state): State<AppState>,
    AxumPath(token): AxumPath<String>,
    Form(form): Form<RedeemForm>,
) -> Response {
    if let Err(message) = validate_username(&form.username) {
        return html_error(
            StatusCode::BAD_REQUEST,
            copy::ACCOUNT_NOT_CREATED_TITLE,
            &format!(
                r#"<div class="card"><h1>{}</h1>{}<p><a href="/invite/{}?step=form">{}</a></p></div>"#,
                copy::ACCOUNT_NOT_CREATED_TITLE,
                copy::form_error_notice(&message),
                encode_minimal(&token),
                copy::LINK_BACK_TO_FORM,
            ),
        );
    }

    if let Err(message) = validate_password(&form.password) {
        return html_error(
            StatusCode::BAD_REQUEST,
            copy::ACCOUNT_NOT_CREATED_TITLE,
            &format!(
                r#"<div class="card"><h1>{}</h1>{}<p><a href="/invite/{}?step=form">{}</a></p></div>"#,
                copy::ACCOUNT_NOT_CREATED_TITLE,
                copy::form_error_notice(&message),
                encode_minimal(&token),
                copy::LINK_BACK_TO_FORM,
            ),
        );
    }

    if form.password != form.confirm_password {
        let message = copy::form_error_notice(copy::PASSWORDS_DO_NOT_MATCH);
        return html_error(
            StatusCode::BAD_REQUEST,
            &state.config.portal_title,
            &invite_form_html(&state.config, &token, &message),
        );
    }

    match redeem_token(state.config.clone(), &token, &form.username, &form.password).await {
        Ok(()) => page(
            &invite_page_title(&state.config),
            &onboarding_summary(
                &state.config,
                &token,
                Some(form.username.as_str()),
                Some(form.password.as_str()),
                Some(now_ts()),
            ),
        )
        .into_response(),
        Err(AppError::NotFound(_)) => html_error(
            StatusCode::NOT_FOUND,
            copy::ACCOUNT_NOT_CREATED_TITLE,
            &format!(
                r#"<div class="card"><h1>{}</h1><div class="notice error">{}</div><p>{}</p><p><a href="/">{}</a></p></div>"#,
                copy::ACCOUNT_NOT_CREATED_TITLE,
                copy::NOTICE_INVITE_NOT_FOUND,
                encode_minimal(&state.config.portal_failure_message),
                copy::LINK_GO_TO_START,
            ),
        ),
        Err(AppError::Provisioning(message)) => html_error(
            StatusCode::BAD_GATEWAY,
            copy::ACCOUNT_NOT_CREATED_TITLE,
            &format!(
                r#"<div class="card"><h1>{}</h1><div class="notice error">{}</div><p>{}</p><p><a href="/invite/{}?step=form">{}</a></p></div>"#,
                copy::ACCOUNT_NOT_CREATED_TITLE,
                encode_minimal(&message),
                encode_minimal(&state.config.portal_failure_message),
                encode_minimal(&token),
                copy::LINK_TRY_AGAIN,
            ),
        ),
        Err(AppError::Timeout) => html_error(
            StatusCode::GATEWAY_TIMEOUT,
            copy::ACCOUNT_NOT_CREATED_TITLE,
            &format!(
                r#"<div class="card"><h1>{}</h1><div class="notice error">{}</div><p>{}</p><p><a href="/invite/{}?step=form">{}</a></p></div>"#,
                copy::ACCOUNT_NOT_CREATED_TITLE,
                copy::NOTICE_ACCOUNT_CREATION_TIMED_OUT,
                encode_minimal(&state.config.portal_failure_message),
                encode_minimal(&token),
                copy::LINK_TRY_AGAIN,
            ),
        ),
        Err(_) => html_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            copy::ERROR_TITLE,
            &format!(
                r#"<div class="card"><h1>{}</h1><p>{}</p></div>"#,
                copy::ERROR_TITLE,
                encode_minimal(&state.config.portal_failure_message),
            ),
        ),
    }
}

async fn create_invite(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<CreateInviteRequest>,
) -> Response {
    if !is_authorized(&headers, &state.config.admin_token) {
        return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
    }

    match create_invite_record(state.config.clone(), request) {
        Ok(response) => (StatusCode::CREATED, Json(response)).into_response(),
        Err(AppError::NotFound(message)) => json_error(StatusCode::NOT_FOUND, message),
        Err(err) => json_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

async fn revoke_all_password_resets(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<password_reset::PasswordResetRevokeAllRequest>,
) -> Response {
    if !is_authorized(&headers, &state.config.admin_token) {
        return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    if request.confirm.as_deref() != Some("revoke-all") {
        return json_error(
            StatusCode::BAD_REQUEST,
            "revoke-all requires confirm: \"revoke-all\"",
        );
    }

    match password_reset::revoke_all_password_resets_record(
        &state.config.database_path,
        request.reason.as_deref(),
    ) {
        Ok(revoked_count) => Json(RevokeAllInvitesResponse {
            status: "revoked".to_owned(),
            revoked_count,
        })
        .into_response(),
        Err(err) => json_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

async fn list_invites(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<ListInvitesQuery>,
) -> Response {
    if !is_authorized(&headers, &state.config.admin_token) {
        return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
    }

    match list_invites_records(
        &state.config.database_path,
        query.status.as_deref(),
        query.limit.unwrap_or(100),
        query.offset.unwrap_or(0),
        query.search.as_deref(),
    ) {
        Ok(records) => Json(records).into_response(),
        Err(AppError::NotFound(message)) => json_error(StatusCode::NOT_FOUND, message),
        Err(err) => json_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

async fn revoke_invite(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(invite_id): AxumPath<String>,
    Json(request): Json<RevokeInviteRequest>,
) -> Response {
    if !is_authorized(&headers, &state.config.admin_token) {
        return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
    }

    match revoke_invite_record(
        &state.config.database_path,
        &invite_id,
        request.reason.as_deref(),
    ) {
        Ok(()) => Json(json!({"status":"revoked"})).into_response(),
        Err(AppError::NotFound(message)) => json_error(StatusCode::NOT_FOUND, message),
        Err(err) => json_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

async fn expire_invite(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(invite_id): AxumPath<String>,
    Json(request): Json<RevokeInviteRequest>,
) -> Response {
    if !is_authorized(&headers, &state.config.admin_token) {
        return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
    }

    match expire_invite_record(
        &state.config.database_path,
        &invite_id,
        request.reason.as_deref(),
    ) {
        Ok(()) => Json(json!({"status":"expired"})).into_response(),
        Err(AppError::NotFound(message)) => json_error(StatusCode::NOT_FOUND, message),
        Err(err) => json_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

async fn revoke_all_invites(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<RevokeAllRequest>,
) -> Response {
    if !is_authorized(&headers, &state.config.admin_token) {
        return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    if request.confirm.as_deref() != Some("revoke-all") {
        return json_error(
            StatusCode::BAD_REQUEST,
            "revoke-all requires confirm: \"revoke-all\"",
        );
    }

    match revoke_all_invites_record(&state.config.database_path, request.reason.as_deref()) {
        Ok(revoked_count) => Json(RevokeAllInvitesResponse {
            status: "revoked".to_owned(),
            revoked_count,
        })
        .into_response(),
        Err(AppError::NotFound(message)) => json_error(StatusCode::NOT_FOUND, message),
        Err(err) => json_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

async fn rotate_invite(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(invite_id): AxumPath<String>,
    Json(request): Json<RevokeInviteRequest>,
) -> Response {
    if !is_authorized(&headers, &state.config.admin_token) {
        return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
    }

    match rotate_invite_record(state.config.clone(), &invite_id, request.reason.as_deref()) {
        Ok(response) => (StatusCode::OK, Json(response)).into_response(),
        Err(AppError::NotFound(message)) => json_error(StatusCode::NOT_FOUND, message),
        Err(AppError::Provisioning(message)) => json_error(StatusCode::CONFLICT, message),
        Err(err) => json_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

async fn get_invite(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(invite_id): AxumPath<String>,
) -> Response {
    if !is_authorized(&headers, &state.config.admin_token) {
        return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    match invite_detail(&state.config.database_path, &invite_id) {
        Ok(detail) => Json(detail).into_response(),
        Err(AppError::NotFound(message)) => json_error(StatusCode::NOT_FOUND, message),
        Err(err) => json_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

async fn extend_invite(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(invite_id): AxumPath<String>,
    Json(request): Json<ExtendRequest>,
) -> Response {
    if !is_authorized(&headers, &state.config.admin_token) {
        return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    if !(1..=8760).contains(&request.extend_hours) {
        return json_error(StatusCode::BAD_REQUEST, "extend_hours must be 1..=8760");
    }
    match extend_invite_record(
        &state.config.database_path,
        &invite_id,
        request.extend_hours,
        request.reason.as_deref(),
    ) {
        Ok(expires_at) => {
            Json(json!({"status":"extended","expires_at":expires_at})).into_response()
        }
        Err(AppError::NotFound(message)) => json_error(StatusCode::NOT_FOUND, message),
        Err(AppError::Conflict(message)) => json_error(StatusCode::CONFLICT, message),
        Err(err) => json_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

pub(crate) fn invite_detail(
    database_path: &Path,
    invite_id: &str,
) -> Result<InviteDetailResponse, AppError> {
    let conn = open_connection(database_path)?;
    let invite = conn
        .query_row(
            r#"
            SELECT invite_id, token_preview, created_at, expires_at, created_by, note, use_limit, use_count,
                   revoked_at, claimed_at, claimed_until, claimed_by, redeemed_at, redeemed_by,
                   last_failure_reason, last_failure_at
            FROM invites
            WHERE invite_id = ?1
            "#,
            params![invite_id],
            |row| {
                Ok(InviteRecord {
                    invite_id: row.get(0)?,
                    token_preview: row.get(1)?,
                    created_at: row.get(2)?,
                    expires_at: row.get(3)?,
                    created_by: row.get(4)?,
                    note: row.get(5)?,
                    use_limit: row.get(6)?,
                    use_count: row.get(7)?,
                    revoked_at: row.get(8)?,
                    claimed_at: row.get(9)?,
                    claimed_until: row.get(10)?,
                    claimed_by: row.get(11)?,
                    redeemed_at: row.get(12)?,
                    redeemed_by: row.get(13)?,
                    last_failure_reason: row.get(14)?,
                    last_failure_at: row.get(15)?,
                })
            },
        )
        .optional()?
        .ok_or_else(|| AppError::NotFound("Invite not found.".into()))?;
    let mut stmt = conn.prepare(
        r#"
        SELECT id, invite_id, event_type, created_at, actor, details
        FROM invite_events
        WHERE invite_id = ?1
        ORDER BY id DESC
        "#,
    )?;
    let events = stmt
        .query_map(params![invite_id], |row| {
            Ok(InviteEventRecord {
                id: row.get(0)?,
                invite_id: row.get::<_, Option<String>>(1)?.unwrap_or_default(),
                event_type: row.get(2)?,
                created_at: row.get(3)?,
                actor: row.get(4)?,
                details: row.get(5)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(InviteDetailResponse { invite, events })
}

fn extend_invite_record(
    database_path: &Path,
    invite_id: &str,
    extend_hours: i64,
    reason: Option<&str>,
) -> Result<i64, AppError> {
    let now = now_ts();
    let conn = open_connection(database_path)?;
    let row = conn
        .query_row(
            r#"
            SELECT token_hash, expires_at, use_limit, use_count, revoked_at
            FROM invites
            WHERE invite_id = ?1
            "#,
            params![invite_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, Option<i64>>(4)?,
                ))
            },
        )
        .optional()?
        .ok_or_else(|| AppError::NotFound("Invite not found.".into()))?;
    let (token_hash, expires_at, use_limit, use_count, revoked_at) = row;
    if revoked_at.is_some() {
        return Err(AppError::Conflict(
            "Revoked invites cannot be extended.".into(),
        ));
    }
    if expires_at <= now {
        return Err(AppError::Conflict(
            "Expired invites cannot be extended.".into(),
        ));
    }
    if use_limit > 0 && use_count >= use_limit {
        return Err(AppError::Conflict(
            "Used invites cannot be extended.".into(),
        ));
    }
    let new_expires_at = expires_at + extend_hours * 3600;
    conn.execute(
        "UPDATE invites SET expires_at = ?2 WHERE invite_id = ?1",
        params![invite_id, new_expires_at],
    )?;
    let details = json!({"extend_hours": extend_hours, "reason": reason}).to_string();
    record_event(
        &conn,
        invite_id,
        &token_hash,
        "extended",
        Some("admin-api"),
        Some(&details),
    )?;
    Ok(new_expires_at)
}

pub(crate) fn count_revocable_invites(database_path: &Path) -> Result<i64, AppError> {
    let conn = open_connection(database_path)?;
    let count = conn.query_row(
        "SELECT COUNT(*) FROM invites WHERE revoked_at IS NULL",
        [],
        |row| row.get(0),
    )?;
    Ok(count)
}

#[derive(Debug, Deserialize)]
struct ExportQuery {
    status: Option<String>,
    search: Option<String>,
}

async fn export_invites_csv(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<ExportQuery>,
) -> Response {
    if !admin::has_admin_session(&headers, &state.config) {
        return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let records = match list_invites_records(
        &state.config.database_path,
        query.status.as_deref(),
        500,
        0,
        query.search.as_deref(),
    ) {
        Ok(records) => records,
        Err(err) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    };
    let now = now_ts();
    let mut csv = csv_row(&[
        "invite_id".into(),
        "status".into(),
        "token_preview".into(),
        "created_at".into(),
        "expires_at".into(),
        "created_by".into(),
        "note".into(),
        "use_limit".into(),
        "use_count".into(),
        "redeemed_by".into(),
        "last_failure_reason".into(),
    ]);
    for record in records {
        let status = if record.revoked_at.is_some() {
            "revoked"
        } else if record.expires_at <= now {
            "expired"
        } else if record.use_limit > 0 && record.use_count >= record.use_limit {
            "used"
        } else if record.claimed_at.is_some() {
            "claimed"
        } else {
            "active"
        };
        csv.push_str(&csv_row(&[
            record.invite_id,
            status.into(),
            record.token_preview,
            record.created_at.to_string(),
            record.expires_at.to_string(),
            record.created_by,
            record.note.unwrap_or_default(),
            record.use_limit.to_string(),
            record.use_count.to_string(),
            record.redeemed_by.unwrap_or_default(),
            record.last_failure_reason.unwrap_or_default(),
        ]));
    }
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"invites.csv\"",
            ),
        ],
        csv,
    )
        .into_response()
}

async fn export_resets_csv(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<ExportQuery>,
) -> Response {
    if !admin::has_admin_session(&headers, &state.config) {
        return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let records = match password_reset::list_password_resets_records(
        &state.config.database_path,
        query.status.as_deref(),
        500,
        0,
        query.search.as_deref(),
    ) {
        Ok(records) => records,
        Err(err) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    };
    let now = now_ts();
    let mut csv = csv_row(&[
        "reset_id".into(),
        "status".into(),
        "token_preview".into(),
        "user_id".into(),
        "created_at".into(),
        "expires_at".into(),
        "created_by".into(),
        "note".into(),
        "redeemed_by".into(),
        "last_failure_reason".into(),
    ]);
    for record in records {
        let status = if record.revoked_at.is_some() {
            "revoked"
        } else if record.redeemed_at.is_some() {
            "redeemed"
        } else if record.expires_at <= now {
            "expired"
        } else {
            "active"
        };
        csv.push_str(&csv_row(&[
            record.reset_id,
            status.into(),
            record.token_preview,
            record.user_id,
            record.created_at.to_string(),
            record.expires_at.to_string(),
            record.created_by,
            record.note.unwrap_or_default(),
            record.redeemed_by.unwrap_or_default(),
            record.last_failure_reason.unwrap_or_default(),
        ]));
    }
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"resets.csv\"",
            ),
        ],
        csv,
    )
        .into_response()
}

fn load_invite_status(database_path: &Path, token: &str) -> Result<Option<InviteRecord>, AppError> {
    let conn = open_connection(database_path)?;
    let record = conn
        .query_row(
            r#"
            SELECT invite_id, token_preview, created_at, expires_at, created_by, note, use_limit, use_count,
                   revoked_at, claimed_at, claimed_until, claimed_by, redeemed_at, redeemed_by,
                   last_failure_reason, last_failure_at
            FROM invites
            WHERE token_hash = ?1
            "#,
            params![hash_token(token)],
            |row| {
                Ok(InviteRecord {
                    invite_id: row.get(0)?,
                    token_preview: row.get(1)?,
                    created_at: row.get(2)?,
                    expires_at: row.get(3)?,
                    created_by: row.get(4)?,
                    note: row.get(5)?,
                    use_limit: row.get(6)?,
                    use_count: row.get(7)?,
                    revoked_at: row.get(8)?,
                    claimed_at: row.get(9)?,
                    claimed_until: row.get(10)?,
                    claimed_by: row.get(11)?,
                    redeemed_at: row.get(12)?,
                    redeemed_by: row.get(13)?,
                    last_failure_reason: row.get(14)?,
                    last_failure_at: row.get(15)?,
                })
            },
        )
        .optional()?;

    Ok(record)
}

fn create_invite_record(
    config: Arc<Config>,
    request: CreateInviteRequest,
) -> Result<CreateInviteResponse, AppError> {
    let invite_id = generate_invite_id();
    let token = generate_token();
    let token_hash = hash_token(&token);
    let token_preview = token_preview(&token);
    let now = now_ts();
    let created_by = request.created_by.unwrap_or_else(|| "admin-api".to_owned());
    let expires_in_hours = request
        .expires_in_hours
        .unwrap_or(config.default_invite_ttl_hours)
        .max(1);
    let use_limit = request.use_limit.unwrap_or(config.default_use_limit).max(0);
    let expires_at = now + (expires_in_hours * 3600);
    let note = request.note;

    let conn = open_connection(&config.database_path)?;
    conn.execute(
        r#"
        INSERT INTO invites (
            invite_id, token_hash, token_preview, created_at, expires_at, created_by, note,
            use_limit, use_count, revoked_at, claimed_at, claimed_until, claimed_by,
            redeemed_at, redeemed_by, last_failure_reason, last_failure_at
        ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7,
            ?8, 0, NULL, NULL, NULL, NULL,
            NULL, NULL, NULL, NULL
        )
        "#,
        params![
            invite_id,
            token_hash,
            token_preview,
            now,
            expires_at,
            created_by,
            note,
            use_limit
        ],
    )?;

    record_event(
        &conn,
        &invite_id,
        &token_hash,
        "created",
        Some("admin-api"),
        note.as_deref(),
    )?;

    Ok(CreateInviteResponse {
        invite_id,
        invite_url: invite_link(&config, &token),
        token,
        token_preview,
        created_at: now,
        expires_at,
        use_limit,
    })
}

fn list_invites_records(
    database_path: &Path,
    status: Option<&str>,
    limit: i64,
    offset: i64,
    search: Option<&str>,
) -> Result<Vec<InviteRecord>, AppError> {
    let now = now_ts();
    let limit = limit.clamp(1, 500);
    let offset = offset.max(0);
    let mut filter = match status.unwrap_or("all") {
        "active" => format!(
            "WHERE revoked_at IS NULL AND expires_at > {now} AND (use_limit = 0 OR use_count < use_limit)"
        ),
        "expired" => format!("WHERE revoked_at IS NULL AND expires_at <= {now}"),
        "revoked" => "WHERE revoked_at IS NOT NULL".to_owned(),
        "used" => format!(
            "WHERE revoked_at IS NULL AND expires_at > {now} AND use_limit > 0 AND use_count >= use_limit"
        ),
        _ => String::new(),
    };
    let mut bind: Vec<String> = Vec::new();
    if let Some(search) = search.map(str::trim).filter(|value| !value.is_empty()) {
        let clause = "(invite_id LIKE ?1 ESCAPE '\\' OR token_preview LIKE ?1 ESCAPE '\\' OR COALESCE(note, '') LIKE ?1 ESCAPE '\\' OR created_by LIKE ?1 ESCAPE '\\')";
        if filter.is_empty() {
            filter = format!("WHERE {clause}");
        } else {
            filter = format!("{filter} AND {clause}");
        }
        bind.push(like_pattern(search));
    }
    let sql = format!(
        r#"
        SELECT invite_id, token_preview, created_at, expires_at, created_by, note, use_limit, use_count,
               revoked_at, claimed_at, claimed_until, claimed_by, redeemed_at, redeemed_by,
               last_failure_reason, last_failure_at
        FROM invites
        {filter}
        ORDER BY created_at DESC
        LIMIT {limit} OFFSET {offset}
        "#
    );

    let conn = open_connection(database_path)?;
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(rusqlite::params_from_iter(bind.iter()), |row| {
        Ok(InviteRecord {
            invite_id: row.get(0)?,
            token_preview: row.get(1)?,
            created_at: row.get(2)?,
            expires_at: row.get(3)?,
            created_by: row.get(4)?,
            note: row.get(5)?,
            use_limit: row.get(6)?,
            use_count: row.get(7)?,
            revoked_at: row.get(8)?,
            claimed_at: row.get(9)?,
            claimed_until: row.get(10)?,
            claimed_by: row.get(11)?,
            redeemed_at: row.get(12)?,
            redeemed_by: row.get(13)?,
            last_failure_reason: row.get(14)?,
            last_failure_at: row.get(15)?,
        })
    })?;

    let mut records = Vec::new();
    for row in rows {
        records.push(row?);
    }

    Ok(records)
}

fn revoke_invite_record(
    database_path: &Path,
    invite_id: &str,
    reason: Option<&str>,
) -> Result<(), AppError> {
    let now = now_ts();
    let conn = open_connection(database_path)?;
    let mut stmt = conn.prepare("SELECT token_hash FROM invites WHERE invite_id = ?1")?;
    let token_hash = stmt
        .query_row(params![invite_id], |row| row.get::<_, String>(0))
        .optional()?
        .ok_or_else(|| AppError::NotFound("Invite not found.".into()))?;

    conn.execute(
        r#"
        UPDATE invites
        SET revoked_at = COALESCE(revoked_at, ?2),
            claimed_at = NULL,
            claimed_until = NULL,
            claimed_by = NULL,
            last_failure_reason = ?3,
            last_failure_at = ?2
        WHERE invite_id = ?1
        "#,
        params![invite_id, now, reason.unwrap_or("revoked by admin")],
    )?;
    record_event(
        &conn,
        invite_id,
        &token_hash,
        "revoked",
        Some("admin-api"),
        reason,
    )?;
    Ok(())
}

fn expire_invite_record(
    database_path: &Path,
    invite_id: &str,
    reason: Option<&str>,
) -> Result<(), AppError> {
    let now = now_ts();
    let conn = open_connection(database_path)?;
    let mut stmt = conn.prepare("SELECT token_hash FROM invites WHERE invite_id = ?1")?;
    let token_hash = stmt
        .query_row(params![invite_id], |row| row.get::<_, String>(0))
        .optional()?
        .ok_or_else(|| AppError::NotFound("Invite not found.".into()))?;

    conn.execute(
        r#"
        UPDATE invites
        SET expires_at = CASE WHEN expires_at > ?2 THEN ?2 ELSE expires_at END,
            claimed_at = NULL,
            claimed_until = NULL,
            claimed_by = NULL
        WHERE invite_id = ?1
        "#,
        params![invite_id, now],
    )?;
    record_event(
        &conn,
        invite_id,
        &token_hash,
        "expired",
        Some("admin-api"),
        reason,
    )?;
    Ok(())
}

fn revoke_all_invites_record(
    database_path: &Path,
    reason: Option<&str>,
) -> Result<usize, AppError> {
    let now = now_ts();
    let mut conn = open_connection(database_path)?;
    let tx = conn.transaction()?;

    let invites = {
        let mut stmt = tx.prepare(
            r#"
            SELECT invite_id, token_hash
            FROM invites
            WHERE revoked_at IS NULL
            "#,
        )?;

        let mut rows = Vec::new();
        for row in stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })? {
            rows.push(row?);
        }
        rows
    };

    let revoked_count = invites.len();
    let reason = reason.unwrap_or("revoked by admin");

    for (invite_id, token_hash) in invites {
        tx.execute(
            r#"
            UPDATE invites
            SET revoked_at = COALESCE(revoked_at, ?2),
                claimed_at = NULL,
                claimed_until = NULL,
                claimed_by = NULL,
                last_failure_reason = ?3,
                last_failure_at = ?2
            WHERE invite_id = ?1
            "#,
            params![invite_id, now, reason],
        )?;
        record_event_tx(
            &tx,
            &invite_id,
            &token_hash,
            "revoked",
            Some("admin-api"),
            Some(json!({"reason": reason, "scope": "all"})),
        )?;
    }

    tx.commit()?;
    Ok(revoked_count)
}

fn rotate_invite_record(
    config: Arc<Config>,
    invite_id: &str,
    reason: Option<&str>,
) -> Result<CreateInviteResponse, AppError> {
    let token = generate_token();
    let token_hash = hash_token(&token);
    let token_preview = token_preview(&token);
    let now = now_ts();
    let conn = open_connection(&config.database_path)?;

    let existing = conn
        .query_row(
            r#"
            SELECT token_hash, expires_at, use_limit, use_count, revoked_at
            FROM invites
            WHERE invite_id = ?1
            "#,
            params![invite_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, Option<i64>>(4)?,
                ))
            },
        )
        .optional()?
        .ok_or_else(|| AppError::NotFound("Invite not found.".into()))?;

    let (_old_token_hash, expires_at, use_limit, use_count, revoked_at) = existing;
    if revoked_at.is_some() {
        return Err(AppError::Provisioning(copy::NOTICE_INVITE_CANCELLED.into()));
    }
    if expires_at <= now {
        return Err(AppError::Provisioning(copy::NOTICE_INVITE_EXPIRED.into()));
    }
    if use_limit > 0 && use_count >= use_limit {
        return Err(AppError::Provisioning(copy::NOTICE_INVITE_USED.into()));
    }

    conn.execute(
        r#"
        UPDATE invites
        SET token_hash = ?2,
            token_preview = ?3,
            claimed_at = NULL,
            claimed_until = NULL,
            claimed_by = NULL,
            last_failure_reason = NULL,
            last_failure_at = NULL
        WHERE invite_id = ?1
        "#,
        params![invite_id, token_hash, token_preview],
    )?;

    record_event(
        &conn,
        invite_id,
        &token_hash,
        "rotated",
        Some("admin-api"),
        reason,
    )?;
    Ok(CreateInviteResponse {
        invite_id: invite_id.to_owned(),
        invite_url: invite_link(&config, &token),
        token,
        token_preview,
        created_at: now,
        expires_at,
        use_limit,
    })
}

async fn redeem_token(
    config: Arc<Config>,
    token: &str,
    username: &str,
    password: &str,
) -> Result<(), AppError> {
    let token_hash = hash_token(token);
    let now = now_ts();
    let claim_until = now + config.provisioning_claim_timeout_seconds as i64;
    let invite_id = {
        let mut conn = open_connection(&config.database_path)?;
        let tx = conn.transaction()?;

        let invite = tx
            .query_row(
                r#"
                SELECT invite_id, created_at, expires_at, use_limit, use_count, revoked_at, claimed_at, claimed_until
                FROM invites
                WHERE token_hash = ?1
                "#,
                params![token_hash],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, i64>(4)?,
                        row.get::<_, Option<i64>>(5)?,
                        row.get::<_, Option<i64>>(6)?,
                        row.get::<_, Option<i64>>(7)?,
                    ))
                },
            )
            .optional()?;

        let Some((
            found_invite_id,
            _created_at,
            expires_at,
            use_limit,
            use_count,
            revoked_at,
            claimed_at,
            claimed_until_existing,
        )) = invite
        else {
            return Err(AppError::NotFound(copy::NOTICE_INVITE_NOT_FOUND.into()));
        };

        if revoked_at.is_some() {
            return Err(AppError::Provisioning(copy::NOTICE_INVITE_CANCELLED.into()));
        }

        if expires_at <= now {
            return Err(AppError::Provisioning(copy::NOTICE_INVITE_EXPIRED.into()));
        }

        if use_limit > 0 && use_count >= use_limit {
            return Err(AppError::Provisioning(copy::NOTICE_INVITE_USED.into()));
        }

        if claimed_at.is_some() && claimed_until_existing.unwrap_or_default() > now {
            return Err(AppError::Provisioning(copy::NOTICE_INVITE_BUSY.into()));
        }

        tx.execute(
            r#"
            UPDATE invites
            SET claimed_at = ?2, claimed_until = ?3, claimed_by = ?4, last_failure_reason = NULL, last_failure_at = NULL
            WHERE token_hash = ?1
            "#,
            params![token_hash, now, claim_until, username],
        )?;
        record_event_tx(
            &tx,
            &found_invite_id,
            &token_hash,
            "claimed",
            Some(username),
            Some(json!({"username": username})),
        )?;
        tx.commit()?;

        found_invite_id
    };

    match timeout(
        Duration::from_secs(config.provisioning_timeout_seconds),
        provision_user_via_synapse_registration_shared_secret(config.clone(), username, password),
    )
    .await
    {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            let message = error.to_string();
            mark_failure(
                &config.database_path,
                &invite_id,
                &token_hash,
                username,
                &message,
            )?;
            return Err(error);
        }
        Err(_) => {
            let _ = mark_failure(
                &config.database_path,
                &invite_id,
                &token_hash,
                username,
                "Provisioning timed out",
            );
            return Err(AppError::Timeout);
        }
    }

    let mut conn = open_connection(&config.database_path)?;
    let tx = conn.transaction()?;
    tx.execute(
        r#"
        UPDATE invites
        SET use_count = use_count + 1,
            redeemed_at = ?2,
            redeemed_by = ?3,
            claimed_at = NULL,
            claimed_until = NULL,
            claimed_by = NULL,
            last_failure_reason = NULL,
            last_failure_at = NULL
        WHERE token_hash = ?1
        "#,
        params![token_hash, now, username],
    )?;
    record_event_tx(
        &tx,
        &invite_id,
        &token_hash,
        "redeemed",
        Some(username),
        Some(json!({"username": username})),
    )?;
    tx.commit()?;

    Ok(())
}

fn mark_failure(
    database_path: &Path,
    invite_id: &str,
    token_hash: &str,
    username: &str,
    reason: &str,
) -> Result<(), AppError> {
    let now = now_ts();
    let mut conn = open_connection(database_path)?;
    let tx = conn.transaction()?;
    tx.execute(
        r#"
        UPDATE invites
        SET claimed_at = NULL,
            claimed_until = NULL,
            claimed_by = NULL,
            last_failure_reason = ?2,
            last_failure_at = ?3
        WHERE token_hash = ?1
        "#,
        params![token_hash, reason, now],
    )?;
    record_event_tx(
        &tx,
        invite_id,
        token_hash,
        "failed",
        Some(username),
        Some(json!({"reason": reason})),
    )?;
    tx.commit()?;
    Ok(())
}

fn record_event(
    conn: &Connection,
    invite_id: &str,
    token_hash: &str,
    event_type: &str,
    actor: Option<&str>,
    details: Option<&str>,
) -> Result<(), AppError> {
    conn.execute(
        r#"
        INSERT INTO invite_events (invite_id, token_hash, event_type, created_at, actor, details)
        VALUES (?1, ?2, ?3, ?4, ?5, ?6)
        "#,
        params![invite_id, token_hash, event_type, now_ts(), actor, details],
    )?;
    Ok(())
}

fn record_event_tx(
    tx: &rusqlite::Transaction<'_>,
    invite_id: &str,
    token_hash: &str,
    event_type: &str,
    actor: Option<&str>,
    details: Option<serde_json::Value>,
) -> Result<(), AppError> {
    let details = details.map(|value| value.to_string());
    tx.execute(
        r#"
        INSERT INTO invite_events (invite_id, token_hash, event_type, created_at, actor, details)
        VALUES (?1, ?2, ?3, ?4, ?5, ?6)
        "#,
        params![invite_id, token_hash, event_type, now_ts(), actor, details],
    )?;
    Ok(())
}

#[cfg(test)]
mod ui_tests {
    use super::*;

    #[test]
    fn summary_script_targets_the_token_attribute() {
        let script = summary_state_script("abc123");
        assert!(
            script.contains("data-summary-token=\"abc123\""),
            "script must select the element by token: {script}"
        );
        assert!(
            !script.contains("data-summary-key=\"abc123\""),
            "data-summary-key is the storage key, not the token"
        );
    }

    #[test]
    fn page_brand_is_matrix_only_and_the_mark_scales() {
        let html = page("Join", &onboarding_intro(&test_config(), "t")).0;
        assert!(html.contains("brand-word\">Matrix"));
        assert!(!html.contains("brand-word\">Element"));
        assert!(
            html.contains("viewBox=\"0 0 100 100\""),
            "square mark needs a viewBox"
        );
    }

    #[test]
    fn titles_name_matrix_not_element() {
        let config = test_config();
        assert_eq!(
            invite_page_title(&config),
            "Join matrix.example.com · Matrix"
        );
    }

    #[test]
    fn summary_marks_the_server_and_warns_about_matrix_org() {
        let html = onboarding_summary(&test_config(), "t", Some("u"), Some("p"), Some(1));
        assert!(html.contains("server-box"));
        assert!(html.contains("data-copy-text=\"https://matrix.example.com\""));
        assert!(html.contains(copy::SERVER_WARNING));
        assert!(copy::SERVER_WARNING.contains("matrix.org"));
    }

    fn test_config() -> Config {
        crate::invite_flow_tests::config()
    }
}

#[cfg(test)]
mod invite_flow_tests {
    use super::*;

    pub(super) fn config() -> Config {
        Config {
            listen_addr: "127.0.0.1:0".parse().expect("addr"),
            database_path: PathBuf::from(":memory:"),
            provisioning_timeout_seconds: 10,
            provisioning_claim_timeout_seconds: 30,
            default_invite_ttl_hours: 24,
            default_use_limit: 1,
            default_password_reset_ttl_hours: 24,
            admin_token: "test-admin-token".to_string(),
            synapse_admin_api_base_url: "http://127.0.0.1:9/_synapse/admin".to_string(),
            synapse_registration_shared_secret: "test-shared-secret".to_string(),
            synapse_admin_access_token: None,
            public_base_url: None,
            portal_title: "Join example".to_string(),
            portal_success_message: "Account created.".to_string(),
            portal_failure_message: "Could not create account.".to_string(),
            portal_root_message: "Invite only.".to_string(),
            homeserver_url: "https://matrix.example.com".to_string(),
            info_website_url: "https://example.com/help".to_string(),
        }
    }

    #[test]
    fn landing_names_the_server_and_has_one_primary_action() {
        let html = onboarding_intro(&config(), "invite-token");
        assert!(html.contains("Join <span class=\"hero-host\">matrix.example.com</span>"));
        assert!(html.contains("Create your account"));
        assert!(html.contains("matrix.org"));
        assert!(
            html.contains("<details"),
            "technical detail must be collapsible"
        );
        assert!(html.contains("matrix-invite-portal.summary.invite-token"));
    }

    #[test]
    fn form_is_step_two_and_explains_username_and_password() {
        let html = invite_form_html(&config(), "invite-token", "");
        assert!(html.contains(copy::FORM_EYEBROW));
        assert!(html.contains("data-invite-form-token=\"invite-token\""));
        assert!(html.contains("aria-describedby=\"username-hint\""));
        assert!(html.contains("aria-describedby=\"password-hint\""));
        assert!(html.contains("method=\"post\""));
        assert!(html.contains("matrix.example.com"));
    }

    #[test]
    fn saved_summary_renders_credentials_and_the_recovery_checklist() {
        let html = onboarding_summary(
            &config(),
            "invite-token",
            Some("alice"),
            Some("correct-horse"),
            Some(1_700_000_000),
        );
        assert!(html.contains("data-summary-mode=\"save\""));
        assert!(html.contains("data-summary-token=\"invite-token\""));
        assert!(html.contains("alice"));
        assert!(html.contains("correct-horse"));
        assert!(html.contains("Save your recovery key"));
        assert!(html.contains("server-box"));
        assert!(html.contains(copy::SUMMARY_EYEBROW));
        assert!(html.contains("data-summary-token=\"invite-token\""));
    }

    #[test]
    fn loading_summary_has_no_credentials_but_selects_by_token() {
        let html = onboarding_summary(&config(), "invite-token", None, None, None);
        assert!(html.contains("data-summary-mode=\"load\""));
        assert!(html.contains("data-summary-token=\"invite-token\""));
        assert!(!html.contains("correct-horse"));
        assert!(html.contains("data-summary-field=\"username\""));
        // The loader must not use the storage key: that was the silent failure.
        assert!(!html.contains("querySelector('[data-summary-key=\"invite-token\"]')"));
    }

    #[test]
    fn user_values_are_escaped_in_the_summary() {
        let html = onboarding_summary(
            &config(),
            "invite-token",
            Some("<img src=x onerror=alert(1)>"),
            Some("a&b\"c"),
            Some(1_700_000_000),
        );
        assert!(!html.contains("<img src=x"));
        assert!(html.contains("&lt;img src=x"));
        assert!(html.contains("a&amp;b&quot;c"));
    }
}

#[cfg(test)]
mod credential_storage_tests {
    use super::*;

    #[test]
    fn no_page_stores_credentials_in_window_name() {
        // window.name survives cross-origin navigation. A credential there is
        // readable by any site opened in the same tab, so the portal must not
        // use it as a storage fallback.
        let cfg = Config {
            listen_addr: "127.0.0.1:0".parse().expect("addr"),
            database_path: PathBuf::from(":memory:"),
            provisioning_timeout_seconds: 10,
            provisioning_claim_timeout_seconds: 30,
            default_invite_ttl_hours: 24,
            default_use_limit: 1,
            default_password_reset_ttl_hours: 24,
            admin_token: "test-admin-token".to_string(),
            synapse_admin_api_base_url: "http://127.0.0.1:9/_synapse/admin".to_string(),
            synapse_registration_shared_secret: "test-shared-secret".to_string(),
            synapse_admin_access_token: None,
            public_base_url: None,
            portal_title: "Join example".to_string(),
            portal_success_message: "Account created.".to_string(),
            portal_failure_message: "Could not create account.".to_string(),
            portal_root_message: "Invite only.".to_string(),
            homeserver_url: "https://matrix.example.com".to_string(),
            info_website_url: "https://example.com/help".to_string(),
        };
        for page in [
            onboarding_intro(&cfg, "token"),
            onboarding_summary(&cfg, "token", Some("alice"), Some("pw"), Some(1)),
            invite_form_html(&cfg, "token", ""),
            summary_state_script("token"),
            draft_state_script("token"),
            clear_summary_state_page("token"),
        ] {
            assert!(!page.contains("window.name"), "credential leak in {page}");
            assert!(
                !page.contains("localStorage"),
                "credential persistence in {page}"
            );
        }
    }
}

#[cfg(test)]
mod api_tests {
    use super::*;
    use axum::body::Body;
    use http_body_util::BodyExt;
    use serde_json::{json, Value};
    use tower::ServiceExt;

    fn config(dir: &Path) -> Arc<Config> {
        Arc::new(Config {
            listen_addr: "127.0.0.1:0".parse().expect("addr"),
            database_path: dir.join("portal.sqlite3"),
            provisioning_timeout_seconds: 1,
            provisioning_claim_timeout_seconds: 30,
            default_invite_ttl_hours: 24,
            default_use_limit: 1,
            default_password_reset_ttl_hours: 24,
            admin_token: "test-admin-token".to_string(),
            synapse_admin_api_base_url: "http://127.0.0.1:9/_synapse/admin".to_string(),
            synapse_registration_shared_secret: "test-shared-secret".to_string(),
            synapse_admin_access_token: Some("test-admin-api-token".to_string()),
            public_base_url: Some("https://matrix.example.com".to_string()),
            portal_title: "Join example".to_string(),
            portal_success_message: "Account created.".to_string(),
            portal_failure_message: "Could not create account.".to_string(),
            portal_root_message: "Invite only.".to_string(),
            homeserver_url: "https://matrix.example.com".to_string(),
            info_website_url: "https://example.com/help".to_string(),
        })
    }

    fn app() -> (tempfile::TempDir, Router) {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = config(dir.path());
        init_database(&cfg.database_path).expect("schema");
        (dir, build_app(cfg))
    }

    async fn call(
        app: &Router,
        method: &str,
        uri: &str,
        token: Option<&str>,
        body: &Value,
    ) -> (StatusCode, HeaderMap, Value) {
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json");
        if let Some(token) = token {
            builder = builder.header("authorization", format!("Bearer {token}"));
        }
        let request = builder.body(Body::from(body.to_string())).expect("request");
        let response = app.clone().oneshot(request).await.expect("response");
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, headers, value)
    }

    async fn raw(
        app: &Router,
        method: &str,
        uri: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> (StatusCode, HeaderMap, String) {
        let mut builder = Request::builder().method(method).uri(uri);
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        let request = builder.body(Body::from(body.to_owned())).expect("request");
        let response = app.clone().oneshot(request).await.expect("response");
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        (
            status,
            headers,
            String::from_utf8_lossy(&bytes).into_owned(),
        )
    }

    async fn call_form(
        app: &Router,
        uri: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> (StatusCode, HeaderMap, String) {
        let mut all = vec![("content-type", "application/x-www-form-urlencoded")];
        all.extend_from_slice(headers);
        raw(app, "POST", uri, &all, body).await
    }

    fn token_from_url(url: &str) -> String {
        url.rsplit('/').next().expect("token").to_string()
    }

    #[tokio::test]
    async fn invite_lifecycle_is_authorized_and_auditable() {
        let (_dir, app) = app();

        let (status, _, _) = call(&app, "GET", "/admin/invites", None, &json!({})).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let (status, _, created) = call(
            &app,
            "POST",
            "/admin/invites",
            Some("test-admin-token"),
            &json!({
                "created_by": "api-test",
                "note": "integration",
                "expires_in_hours": 24,
                "use_limit": 5
            }),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        let invite_id = created["invite_id"].as_str().expect("invite_id");
        let token = token_from_url(created["invite_url"].as_str().expect("invite_url"));
        assert_eq!(created["token"].as_str(), Some(token.as_str()));

        let (status, _, list) = call(
            &app,
            "GET",
            "/admin/invites?status=active&limit=500",
            Some("test-admin-token"),
            &json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(list
            .as_array()
            .expect("array")
            .iter()
            .any(|row| { row["invite_id"] == invite_id && row["note"] == "integration" }));

        let request = Request::builder()
            .uri(format!("/invite/{token}"))
            .body(Body::empty())
            .expect("page request");
        let page = app.clone().oneshot(request).await.expect("page");
        assert_eq!(page.status(), StatusCode::OK);
        let html = String::from_utf8_lossy(
            &page
                .into_body()
                .collect()
                .await
                .expect("page body")
                .to_bytes(),
        )
        .into_owned();
        assert!(html.contains("Join matrix.example.com"));
        assert!(!html.contains("data-summary-token"));

        let (status, _, _) = call(
            &app,
            "POST",
            &format!("/admin/invites/{invite_id}/expire"),
            Some("test-admin-token"),
            &json!({"reason": "test"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        let request = Request::builder()
            .uri(format!("/invite/{token}"))
            .body(Body::empty())
            .expect("expired request");
        let expired = app.clone().oneshot(request).await.expect("expired");
        assert_eq!(expired.status(), StatusCode::GONE);

        let (status, _, _) = call(
            &app,
            "POST",
            &format!("/admin/invites/{invite_id}/rotate"),
            Some("test-admin-token"),
            &json!({"reason": "test"}),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);

        let (status, _, _) = call(
            &app,
            "POST",
            &format!("/admin/invites/{invite_id}/revoke"),
            Some("test-admin-token"),
            &json!({"reason": "test"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn active_invite_rotates_and_old_url_stops_working() {
        let (_dir, app) = app();
        let (_, _, created) = call(
            &app,
            "POST",
            "/admin/invites",
            Some("test-admin-token"),
            &json!({"created_by": "api-test", "expires_in_hours": 24, "use_limit": 5}),
        )
        .await;
        let invite_id = created["invite_id"].as_str().expect("invite_id");
        let old_token = token_from_url(created["invite_url"].as_str().expect("url"));

        let (status, _, rotated) = call(
            &app,
            "POST",
            &format!("/admin/invites/{invite_id}/rotate"),
            Some("test-admin-token"),
            &json!({"reason": "rotate test"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let new_token = token_from_url(rotated["invite_url"].as_str().expect("url"));
        assert_ne!(old_token, new_token);

        let old_page = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/invite/{old_token}"))
                    .body(Body::empty())
                    .expect("old request"),
            )
            .await
            .expect("old page");
        assert_eq!(old_page.status(), StatusCode::NOT_FOUND);

        let new_page = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/invite/{new_token}"))
                    .body(Body::empty())
                    .expect("new request"),
            )
            .await
            .expect("new page");
        assert_eq!(new_page.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn reset_lifecycle_expires_and_revokes_links() {
        let (_dir, app) = app();
        let (status, _, created) = call(
            &app,
            "POST",
            "/admin/password-resets",
            Some("test-admin-token"),
            &json!({"created_by": "api-test", "user_id": "@alice:example.com"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let reset_id = created["reset_id"].as_str().expect("reset_id");
        let token = token_from_url(created["reset_url"].as_str().expect("reset_url"));

        let (status, _, list) = call(
            &app,
            "GET",
            "/admin/password-resets?status=active&limit=500",
            Some("test-admin-token"),
            &json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(list
            .as_array()
            .expect("array")
            .iter()
            .any(|row| row["reset_id"] == reset_id));

        let (status, _, _) = call(
            &app,
            "POST",
            &format!("/admin/password-resets/{reset_id}/expire"),
            Some("test-admin-token"),
            &json!({"reason": "test"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        let expired = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/reset/{token}"))
                    .body(Body::empty())
                    .expect("reset page"),
            )
            .await
            .expect("reset page");
        assert_eq!(expired.status(), StatusCode::GONE);

        let (status, _, _) = call(
            &app,
            "POST",
            &format!("/admin/password-resets/{reset_id}/revoke"),
            Some("test-admin-token"),
            &json!({"reason": "test"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn revoke_all_and_security_headers() {
        let (_dir, app) = app();
        for _ in 0..2 {
            let (status, _, _) = call(
                &app,
                "POST",
                "/admin/invites",
                Some("test-admin-token"),
                &json!({"created_by": "api-test", "expires_in_hours": 24}),
            )
            .await;
            assert_eq!(status, StatusCode::CREATED);
        }
        let (status, _, revoked) = call(
            &app,
            "POST",
            "/admin/invites/revoke-all",
            Some("test-admin-token"),
            &json!({"reason": "test", "confirm": "revoke-all"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(revoked["revoked_count"], 2);

        let (status, _, active) = call(
            &app,
            "GET",
            "/admin/invites?status=active&limit=500",
            Some("test-admin-token"),
            &json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(active.as_array().expect("array").is_empty());

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .expect("health"),
            )
            .await
            .expect("health");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert!(response.headers()[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .expect("csp")
            .contains("default-src 'none'"));
    }
    #[tokio::test]
    async fn admin_filters_previews_and_bulk_reset_revoke() {
        let (_dir, app) = app();
        let auth = "Bearer test-admin-token";

        let (_, _, created_active) = call(
            &app,
            "POST",
            "/admin/invites",
            Some("test-admin-token"),
            &json!({"created_by":"api-test","note":"active one","expires_in_hours":24}),
        )
        .await;
        let active_id = created_active["invite_id"].as_str().expect("active id");

        let (_, _, created_expired) = call(
            &app,
            "POST",
            "/admin/invites",
            Some("test-admin-token"),
            &json!({"created_by":"api-test","note":"expired one","expires_in_hours":24}),
        )
        .await;
        let expired_id = created_expired["invite_id"].as_str().expect("expired id");
        call(
            &app,
            "POST",
            &format!("/admin/invites/{expired_id}/expire"),
            Some("test-admin-token"),
            &json!({"reason":"test"}),
        )
        .await;

        let (status, _, active_html) = raw(
            &app,
            "GET",
            "/admin?invite_status=active",
            &[("authorization", auth)],
            "",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(active_html.contains(active_id), "{active_html}");
        assert!(!active_html.contains(expired_id), "{active_html}");
        assert!(active_html.contains("filter-form"));
        assert!(active_html.contains("Preview invite states"));
        assert!(active_html.contains("Export CSV"));

        let (status, _, expired_html) = raw(
            &app,
            "GET",
            "/admin?invite_status=expired",
            &[("authorization", auth)],
            "",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(expired_html.contains(expired_id), "{expired_html}");
        assert!(!expired_html.contains(active_id), "{expired_html}");

        let (status, _, preview) = raw(
            &app,
            "GET",
            "/admin/preview/invite",
            &[("authorization", auth)],
            "",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(preview.contains("preview-user"), "{preview}");
        assert!(preview.contains("Preview only"), "{preview}");

        let (status, _, reset_preview) = raw(
            &app,
            "GET",
            "/admin/preview/reset",
            &[("authorization", auth)],
            "",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            reset_preview.contains("@preview:example.com"),
            "{reset_preview}"
        );

        let (_, _, reset) = call(
            &app,
            "POST",
            "/admin/password-resets",
            Some("test-admin-token"),
            &json!({"created_by":"api-test","user_id":"@alice:example.com"}),
        )
        .await;
        assert!(reset["reset_id"].is_string());

        let (status, _, body) = call(
            &app,
            "POST",
            "/admin/password-resets/revoke-all",
            Some("test-admin-token"),
            &json!({"reason":"test","confirm":"revoke-all"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["revoked_count"], 1);

        let (status, _, _) = call(
            &app,
            "POST",
            "/admin/password-resets/revoke-all",
            Some("test-admin-token"),
            &json!({"reason":"test"}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn admin_cookie_login_and_cross_site_guard() {
        let (_dir, app) = app();

        let (status, _, _) = raw(&app, "GET", "/admin", &[], "").await;
        assert_eq!(status, StatusCode::SEE_OTHER);

        let (status, headers, _) = call_form(
            &app,
            "/admin/login",
            &[("sec-fetch-site", "same-origin")],
            "token=test-admin-token",
        )
        .await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        let cookie = headers
            .get(header::SET_COOKIE)
            .and_then(|value| value.to_str().ok())
            .expect("set-cookie");
        assert!(cookie.contains("portal_admin="), "{cookie}");
        assert!(cookie.contains("HttpOnly"), "{cookie}");
        let cookie = cookie.split(';').next().expect("cookie pair");

        let (status, _, dashboard) = raw(&app, "GET", "/admin", &[("cookie", cookie)], "").await;
        assert_eq!(status, StatusCode::OK);
        assert!(dashboard.contains("Invites"), "{dashboard}");

        let (status, _, _) = call_form(
            &app,
            "/admin/ui/invites",
            &[("cookie", cookie), ("sec-fetch-site", "cross-site")],
            "created_by=evil&use_limit=1&expires_in_hours=1",
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn admin_bulk_ui_requires_confirmation_and_revokes() {
        let (_dir, app) = app();
        call(
            &app,
            "POST",
            "/admin/invites",
            Some("test-admin-token"),
            &json!({"created_by":"api-test","expires_in_hours":24}),
        )
        .await;

        let (status, _, _) = call_form(
            &app,
            "/admin/ui/invites/revoke-all",
            &[
                ("authorization", "Bearer test-admin-token"),
                ("sec-fetch-site", "same-origin"),
            ],
            "reason=test",
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let (status, _, body) = call_form(
            &app,
            "/admin/ui/invites/revoke-all",
            &[
                ("authorization", "Bearer test-admin-token"),
                ("sec-fetch-site", "same-origin"),
            ],
            "reason=test&confirm=revoke+all",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("Revoked 1 invite"), "{body}");
    }
    #[tokio::test]
    async fn admin_paginates_invites_without_loading_everything() {
        let (_dir, app) = app();
        for _ in 0..51 {
            let (status, _, _) = call(
                &app,
                "POST",
                "/admin/invites",
                Some("test-admin-token"),
                &json!({"created_by":"api-test","expires_in_hours":24}),
            )
            .await;
            assert_eq!(status, StatusCode::CREATED);
        }

        let (status, _, first) = raw(
            &app,
            "GET",
            "/admin?invite_status=active",
            &[("authorization", "Bearer test-admin-token")],
            "",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(first.contains("Page 1"), "{first}");
        assert!(first.contains("Next"), "{first}");

        let (status, _, second) = raw(
            &app,
            "GET",
            "/admin?invite_status=active&invite_page=2",
            &[("authorization", "Bearer test-admin-token")],
            "",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(second.contains("Page 2"), "{second}");
        assert!(second.contains("Previous"), "{second}");
        assert!(!second.contains(">Next<"), "{second}");
    }
    #[tokio::test]
    async fn invite_search_extend_events_export_and_favicon() {
        let (_dir, app) = app();
        let (_, _, created) = call(
            &app,
            "POST",
            "/admin/invites",
            Some("test-admin-token"),
            &json!({
                "created_by": "api-test",
                "note": "search needle",
                "expires_in_hours": 24,
                "use_limit": 2
            }),
        )
        .await;
        let id = created["invite_id"].as_str().expect("id");
        let expires_before = created["expires_at"].as_i64().expect("expires");

        let (status, _, list) = call(
            &app,
            "GET",
            "/admin/invites?status=all&search=needle",
            Some("test-admin-token"),
            &json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(list.as_array().expect("array").len(), 1);
        assert_eq!(list[0]["invite_id"], id);

        let (_, _, empty) = call(
            &app,
            "GET",
            "/admin/invites?status=all&search=no-such-note",
            Some("test-admin-token"),
            &json!({}),
        )
        .await;
        assert!(empty.as_array().expect("array").is_empty());

        let (status, _, extended) = call(
            &app,
            "POST",
            &format!("/admin/invites/{id}/extend"),
            Some("test-admin-token"),
            &json!({"extend_hours": 2, "reason": "test"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(extended["expires_at"], expires_before + 2 * 3600);

        let (status, _, detail) = call(
            &app,
            "GET",
            &format!("/admin/invites/{id}"),
            Some("test-admin-token"),
            &json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(detail["invite"]["invite_id"], id);
        let events = detail["events"].as_array().expect("events");
        assert!(events.iter().any(|event| event["event_type"] == "created"));
        assert!(events.iter().any(|event| event["event_type"] == "extended"));

        let (status, headers, csv) = raw(
            &app,
            "GET",
            "/admin/export/invites?status=all&search=needle",
            &[("authorization", "Bearer test-admin-token")],
            "",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(headers[header::CONTENT_TYPE]
            .to_str()
            .expect("type")
            .starts_with("text/csv"));
        assert!(csv.contains("invite_id,status"), "{csv}");
        assert!(csv.contains("search needle") || csv.contains(id), "{csv}");

        let request = Request::builder()
            .uri("/favicon.svg")
            .body(Body::empty())
            .expect("favicon");
        let favicon = app.clone().oneshot(request).await.expect("favicon");
        assert_eq!(favicon.status(), StatusCode::OK);
        assert_eq!(favicon.headers()[header::CONTENT_TYPE], "image/svg+xml");
    }

    #[tokio::test]
    async fn reset_search_extend_rotate_events_and_export() {
        let (_dir, app) = app();
        let (_, _, created) = call(
            &app,
            "POST",
            "/admin/password-resets",
            Some("test-admin-token"),
            &json!({
                "created_by": "api-test",
                "user_id": "@needle:example.com",
                "expires_in_hours": 2
            }),
        )
        .await;
        let id = created["reset_id"].as_str().expect("id");
        let expires_before = created["expires_at"].as_i64().expect("expires");

        let (status, _, list) = call(
            &app,
            "GET",
            "/admin/password-resets?status=all&search=needle",
            Some("test-admin-token"),
            &json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(list.as_array().expect("array").len(), 1);
        assert_eq!(list[0]["reset_id"], id);

        let (status, _, extended) = call(
            &app,
            "POST",
            &format!("/admin/password-resets/{id}/extend"),
            Some("test-admin-token"),
            &json!({"extend_hours": 3}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(extended["expires_at"], expires_before + 3 * 3600);

        let (status, _, rotated) = call(
            &app,
            "POST",
            &format!("/admin/password-resets/{id}/rotate"),
            Some("test-admin-token"),
            &json!({"reason": "test"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let new_token = token_from_url(rotated["reset_url"].as_str().expect("url"));
        assert_ne!(
            new_token,
            token_from_url(created["reset_url"].as_str().expect("old"))
        );

        let (status, _, detail) = call(
            &app,
            "GET",
            &format!("/admin/password-resets/{id}"),
            Some("test-admin-token"),
            &json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let events = detail["events"].as_array().expect("events");
        assert!(events.iter().any(|event| event["event_type"] == "created"));
        assert!(events.iter().any(|event| event["event_type"] == "extended"));
        assert!(events.iter().any(|event| event["event_type"] == "rotated"));

        let (status, _, csv) = raw(
            &app,
            "GET",
            "/admin/export/resets?status=all&search=needle",
            &[("authorization", "Bearer test-admin-token")],
            "",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(csv.contains("reset_id,status"), "{csv}");
        assert!(csv.contains("@needle:example.com"), "{csv}");

        let (status, _, _) = call(
            &app,
            "POST",
            &format!("/admin/password-resets/{id}/expire"),
            Some("test-admin-token"),
            &json!({"reason": "test"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (status, _, _) = call(
            &app,
            "POST",
            &format!("/admin/password-resets/{id}/rotate"),
            Some("test-admin-token"),
            &json!({"reason": "test"}),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn admin_previews_cover_public_states() {
        let (_dir, app) = app();
        for (uri, expected) in [
            ("/admin/preview/invite?state=expired", "Expired"),
            ("/admin/preview/invite?state=revoked", "Invite cancelled"),
            ("/admin/preview/invite?state=form", "Create your account"),
            ("/admin/preview/reset?state=form", "Save new password"),
            (
                "/admin/preview/reset?state=revoked",
                "cancelled by an administrator",
            ),
            ("/admin/preview/reset?state=redeemed", "Password changed"),
        ] {
            let (status, _, html) = raw(
                &app,
                "GET",
                uri,
                &[("authorization", "Bearer test-admin-token")],
                "",
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{uri}");
            assert!(html.contains(expected), "{uri} missing {expected}");
            assert!(html.contains("Preview only"), "{uri}");
        }
    }

    #[tokio::test]
    async fn admin_session_expiry_logout_and_login_rate_limit() {
        let (dir, app) = app();
        let config = config(dir.path());

        let old_cookie =
            admin::session_cookie_header(&config, now_ts() - admin::SESSION_TTL_SECONDS - 5);
        let cookie_pair = old_cookie
            .to_str()
            .expect("cookie")
            .split(';')
            .next()
            .expect("pair");
        let (status, _, _) = raw(&app, "GET", "/admin", &[("cookie", cookie_pair)], "").await;
        assert_eq!(status, StatusCode::SEE_OTHER);

        let (status, headers, _) = call_form(
            &app,
            "/admin/logout",
            &[("sec-fetch-site", "same-origin")],
            "",
        )
        .await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        let clear = headers[header::SET_COOKIE].to_str().expect("clear cookie");
        assert!(clear.contains("Max-Age=0"), "{clear}");

        for attempt in 0..5 {
            let (status, _, _) = call_form(
                &app,
                "/admin/login",
                &[("sec-fetch-site", "same-origin")],
                &format!("token=wrong-{attempt}"),
            )
            .await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
        }
        let (status, headers, body) = call_form(
            &app,
            "/admin/login",
            &[("sec-fetch-site", "same-origin")],
            "token=test-admin-token",
        )
        .await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert!(headers.contains_key(header::RETRY_AFTER));
        assert!(body.contains("Too many failed attempts"), "{body}");
    }
}
