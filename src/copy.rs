//! User-facing copy shared by the invite flow (`main.rs`) and the password
//! reset flow (`password_reset.rs`).
//!
//! Both flows render the same checklist and notices. Keep the wording here so a
//! single edit updates every page that shows it. Static HTML fragments are
//! constants; anything embedding user or server data is a small builder.

// The Matrix app shows the recovery key after the user signs in. The portal
// never displays it, so every mention states where and when it appears;
// otherwise users look for a key in the checklist that will never show up.
pub(crate) const RECOVERY_KEY_ITEM: &str = r#"<li class="summary-critical"><strong>Recovery key:</strong> not shown here. Your app shows it after you sign in; save it then. Without it, encrypted messages may be unreadable.</li>"#;

pub(crate) const CHECKLIST_TITLE: &str = "Your account checklist";

// "see the links below" points at onboarding_links(), rendered right after the
// checklist on both summary pages.
pub(crate) const CLIENTS_ITEM: &str = r#"<li><strong>Clients:</strong> sign in on as many apps and devices as you like. Any Matrix client works — see the links below.</li>"#;
pub(crate) const PRIVACY_ITEM: &str = r#"<li><strong>Privacy:</strong> keep your real name, email, phone number, and other personal details out of your username and profile.</li>"#;

pub(crate) const SECTION_HOMESERVER: &str = "Your homeserver";
pub(crate) const LINK_READ_INTRO_AGAIN: &str = "Read the intro again";

pub(crate) const PASSWORDS_DO_NOT_MATCH: &str = "Passwords do not match.";

pub(crate) fn read_first(target: &str) -> String {
    format!("Read these notes first, then continue to the {}.", target)
}

pub(crate) fn form_error_notice(message: &str) -> String {
    format!(
        r#"<div class="notice error form-error" role="alert">⚠️ {}</div>"#,
        crate::encode_minimal(message)
    )
}

pub(crate) fn homeserver_item(url: &str, host: &str, hint: &str) -> String {
    format!(
        r#"<li><strong>Homeserver ({}):</strong> <a href="{}" target="_blank" rel="noreferrer">{}</a></li>"#,
        crate::encode_minimal(hint),
        crate::encode_minimal(url),
        crate::encode_minimal(host)
    )
}

pub(crate) fn provider_item(display: &str, copy_value: &str) -> String {
    format!(
        r#"<li class="summary-provider"><strong>Account provider (homeserver):</strong> <span class="summary-provider-url">{}</span><button type="button" class="summary-copy-button" data-copy-text="{}">📋 Copy address</button></li>"#,
        crate::encode_minimal(display),
        crate::encode_minimal(copy_value)
    )
}

pub(crate) fn resetting_password_notice(user_id: &str) -> String {
    format!(
        r#"<div class="notice info">You are resetting the password for <strong>{}</strong>.</div>"#,
        crate::encode_minimal(user_id)
    )
}

// Invite status shown to the person opening the link. The same wording is used
// when redemption fails mid-form, so the message never changes between pages.
pub(crate) const INVITE_PAGE_CANCELLED: &str = "Invite cancelled";
pub(crate) const INVITE_PAGE_EXPIRED: &str = "Invite expired";
pub(crate) const INVITE_PAGE_NOT_VALID: &str = "Invite not valid";
pub(crate) const NOTICE_INVITE_CANCELLED: &str =
    "This invite was cancelled by the person who created it.";
pub(crate) const NOTICE_INVITE_EXPIRED: &str =
    "This invite has expired. Ask the person who invited you for a new one.";
pub(crate) const NOTICE_INVITE_NOT_FOUND: &str = "This invite link is not valid.";
pub(crate) const NOTICE_INVITE_USED: &str = "This invite has already been used.";
pub(crate) const NOTICE_INVITE_BUSY: &str =
    "Someone is already using this invite. Wait a moment and try again.";
pub(crate) const NOTICE_INVITE_USED_SUMMARY: &str = "This invite has already been used. If your signup summary was saved in this browser, it opens automatically; otherwise, ask for a new invite.";
pub(crate) const NOTICE_LAST_ATTEMPT_FAILED: &str =
    "Your last signup attempt did not finish. Please try again.";

pub(crate) const ACCOUNT_NOT_CREATED_TITLE: &str = "Account not created";
pub(crate) const NOTICE_ACCOUNT_CREATION_TIMED_OUT: &str = "Account creation timed out.";

pub(crate) const ERROR_TITLE: &str = "Something went wrong";

// Bodies for terminal pages. Keep them free of internal error text; details
// stay in the database (record_event / mark_failure) for administrators.
pub(crate) const ERROR_CARD: &str = r#"<div class="card"><h1>Something went wrong</h1><p class="muted">Something went wrong. Please try again later.</p></div>"#;
pub(crate) const RESET_NOT_FOUND_CARD: &str = r#"<div class="card"><h1>Reset link not found</h1><p class="muted">This password reset link is not valid. It may have been removed or already used.</p></div>"#;
pub(crate) const RESET_EXPIRED_CARD: &str = r#"<div class="card"><h1>Reset link expired</h1><p class="muted">This password reset link has expired. Ask the person who sent it for a new one.</p></div>"#;
pub(crate) const RESET_CANCELLED_CARD: &str = r#"<div class="card"><h1>Reset link cancelled</h1><p class="muted">This password reset link was cancelled by an administrator. Ask the person who sent it for a new one.</p></div>"#;
pub(crate) const RESET_BUSY_CARD: &str = r#"<div class="card"><h1>Reset link busy</h1><p class="muted">This link is being used right now. Wait a moment and try again.</p></div>"#;
pub(crate) const RESET_FAILED_CARD: &str = r#"<div class="card"><h1>Password reset failed</h1><p class="muted">We could not reset your password. Try again, or ask the person who sent you this link for help.</p></div>"#;

pub(crate) const LINK_GO_TO_START: &str = "Go to the start page";
pub(crate) const LINK_BACK_TO_FORM: &str = "Back to the form";
pub(crate) const LINK_TRY_AGAIN: &str = "Try again";

// ---------------------------------------------------------------------------
// Invite flow copy. Keep it short: the landing page states what the invite is
// for, the form only asks for what is needed, and the summary is a numbered
// checklist rather than a prose wall.
// ---------------------------------------------------------------------------

pub(crate) const INVITE_EYEBROW: &str = "You're invited";
pub(crate) const INVITE_TAGLINE: &str =
    "A private Matrix server for this community. Chat and stay in touch.";
pub(crate) const INVITE_FACTS: &str = r#"<div class="facts">
  <div class="fact"><span class="fact-dot"></span><div><strong>Invite only</strong><span>Only people with a link can join.</span></div></div>
  <div class="fact"><span class="fact-dot"></span><div><strong>Encrypted</strong><span>Private chats can be end-to-end encrypted.</span></div></div>
  <div class="fact"><span class="fact-dot"></span><div><strong>Any device</strong><span>Element works on web, desktop, iOS, and Android.</span></div></div>
</div>"#;
pub(crate) const INVITE_HOW_IT_WORKS: &str = r#"<ol class="flow-steps">
  <li><span class="step-num">1</span><div><strong>Create an account</strong><span>Takes about a minute.</span></div></li>
  <li><span class="step-num">2</span><div><strong>Open Element</strong><span>Choose this server, not matrix.org.</span></div></li>
  <li><span class="step-num">3</span><div><strong>Save your recovery key</strong><span>Element shows it after you sign in.</span></div></li>
</ol>"#;
pub(crate) const INVITE_FINE_PRINT: &str = r#"<details class="fine-print">
  <summary>Before you start</summary>
  <ul>
    <li>No email address or phone number is required.</li>
    <li>Your username and profile are visible to people on this server. Keep personal details out of them.</li>
    <li>You can use Element X, Element Web, or another Matrix client.</li>
  </ul>
</details>"#;

pub(crate) const FORM_EYEBROW: &str = "Step 2 of 3";
pub(crate) const SUMMARY_EYEBROW: &str = "Step 3 of 3";
pub(crate) const RECOVERY_KEY_HEADING: &str = "Save your recovery key";
pub(crate) const RECOVERY_KEY_BODY: &str =
    "After you sign in, accept Element&rsquo;s offer to set up a <strong>Recovery key</strong>, then save that key in your password manager before you close the app.";
pub(crate) const RECOVERY_KEY_WARNING: &str =
    "Without it, encrypted messages cannot be recovered. We cannot recover the key for you.";

pub(crate) fn server_switch(host: &str, url: &str) -> String {
    format!(
        r#"<div class="server-switch" role="note">
  <div class="switch-kicker">Important: use this server</div>
  <div class="switch-row">
    <span class="switch-old">matrix.org</span>
    <span class="switch-arrow" aria-hidden="true">→</span>
    <a class="switch-new" href="{}" target="_blank" rel="noreferrer">{}</a>
    <button type="button" class="btn small secondary" data-copy-text="{}">Copy</button>
  </div>
  <p>When Element asks for a server, enter <strong>{}</strong>, not matrix.org.</p>
</div>"#,
        crate::encode_minimal(url),
        crate::encode_minimal(host),
        crate::encode_minimal(url),
        crate::encode_minimal(host),
    )
}

pub(crate) fn server_note(host: &str, url: &str) -> String {
    format!(
        r#"<div class="server-note">
  <span class="switch-kicker">Your server</span>
  <a href="{}" target="_blank" rel="noreferrer">{}</a>
  <span>Element will ask for this address later. It is not matrix.org.</span>
</div>"#,
        crate::encode_minimal(url),
        crate::encode_minimal(host),
    )
}

pub(crate) fn credential_row(label: &str, field: &str, copy_target: &str, value: &str) -> String {
    format!(
        r#"<div class="credential-row"><span class="credential-label">{}</span><code class="credential-value" data-summary-field="{}">{}</code><button type="button" class="btn small secondary" data-copy-target="{}">Copy</button></div>"#,
        crate::encode_minimal(label),
        crate::encode_minimal(field),
        crate::encode_minimal(value),
        crate::encode_minimal(copy_target),
    )
}
