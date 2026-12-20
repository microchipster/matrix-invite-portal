# Matrix Invite Portal

Standalone Ansible role for the Matrix Invite Portal, a closed-registration onboarding portal for Matrix homeservers.

This repository is intended to be consumed as an external role by the main playbook, where it is installed as `galaxy/matrix-invite-portal`.

## Usage

In the main playbook, install roles with:

```sh
just roles
```

The playbook's `requirements.yml` installs this role from:

```yaml
- src: git+https://github.com/microchipster/matrix-invite-portal.git
  version: v0.3.1
  name: matrix-invite-portal
```

You can also install it directly with `ansible-galaxy`:

```sh
ansible-galaxy role install git+https://github.com/microchipster/matrix-invite-portal.git -p roles/galaxy/ --force
```

## Build source pinning

The role builds its Docker image from this repository by default.

- `matrix_invite_portal_container_image_self_build: true`
- `matrix_invite_portal_container_image_self_build_repo_version: v0.3.1`

Pin both the Ansible role and the image build to the same tag or commit. The
role default is intentionally `v0.3.1`, not `main`: a moving branch lets the
playbook and the image disagree, and Ansible cannot tell that a reinstall is
needed.

## Admin UI

The portal now has a server-rendered admin UI at `/admin`.

- Sign in with the same admin token used by the JSON API. The token is posted to
  `/admin/login` and exchanged for a 12-hour signed, `HttpOnly`,
  `SameSite=Strict` cookie. The token itself is never placed in a cookie or URL.
- Every mutation is a normal HTML form POST. The admin UI contains no JavaScript.
- Actions: list invites and password resets, create with a note/TTL/use limit,
  force-expire, revoke, rotate an invite, and create/expire/revoke a reset link.
- Posted links are shown exactly once, on the response to the create/rotate
  action. Invite and reset tokens are stored only as SHA-256 hashes, so the
  original link cannot be recovered later. Rotate (invite) or create a new
  reset link instead; this is deliberate and keeps a database leak from handing
  out live capabilities.
- The JSON API remains available with `Authorization: Bearer <admin token>`.

## Invite flow UX

The portal invites people to **Matrix**, not to a particular app. Element X is
recommended and every platform gets its own row (App Store, Google Play,
desktop download, or a browser link to this server).

Three steps, three words each, used identically everywhere:

1. Create account
2. Get Element X
3. Save recovery key

- The landing page is a heading, one sentence, one button, and the three-step
  row. The server host appears once, in the heading.
- The form is one card. It names the server, says `matrix.org` is wrong, and
  asks only for username and password.
- The summary is two cards. Card 2 lists platforms, then the credentials, then
  the server as one inline copyable field with the `matrix.org` warning. Card 3
  is the recovery key with an acknowledgement checkbox.
- Detail lives behind a single "Before you start" disclosure, not a fact grid.
- The Matrix mark is a square SVG with a `viewBox`, so it scales instead of
  clipping in a fixed box.
- The password-reset flow shares the same shape: a hero landing, a one-card
  form, and a numbered summary (new password, sign-in reminder) with the same
  platform rows and server box. Reset pages are titled `Reset password · <host>`.
- Returning users recover the saved summary from tab-scoped `sessionStorage`.
  The summary script selects the block by `data-summary-token`. Credentials and
  draft state never use `window.name`.

## Admin UI and API

The admin UI at `/admin` and the JSON API expose the same operations:

- status filters, search (ID, preview, note, creator, user), and 50-row paging
- create, expire, revoke, rotate, and extend invites
- create, expire, revoke, rotate, and extend password resets
- detail pages and `GET /admin/invites/{id}` / `GET /admin/password-resets/{id}`
  with full event history (reset events are stored too)
- CSV export at `/admin/export/invites` and `/admin/export/resets`
- admin-only previews of public states at `/admin/preview/invite` and
  `/admin/preview/reset` (intro, form, summary, expired, revoked, used/redeemed)
- global revoke requires typing `revoke all` in the UI and sending
  `{"confirm":"revoke-all"}` through the API. The page shows the exact count
  that will be revoked before confirmation.
- failed admin logins are rate-limited (5 consecutive failures trigger a
  5-minute lockout with `Retry-After`).

Reset links now record events (`created`, `extended`, `rotated`, `expired`,
`revoked`, `redeemed`, `failed`) in `password_reset_events`, matching invite
events.

The database path is `DATABASE_PATH` (default `invite-portal.sqlite3`). Back it
up with SQLite's online backup while the service runs:

```sh
sqlite3 "$DATABASE_PATH" ".backup /path/to/invite-portal-backup.sqlite3"
```

Restore by stopping the service, replacing the file (keeping its ownership and
permissions), and starting it again. Never edit tokens or revocations by hand
unless recovering from a known operator mistake; if you do, keep a backup first.

## Browser smoke test

`scripts/browser-e2e.mjs` starts a temporary portal, drives headless Chromium
over CDP, and checks light/dark themes, mobile overflow, icon clipping, saved
summary restore, reset-intro redirect, and the admin dashboard. It uses only
Node 22 built-ins and a local `chromium`:

```sh
cargo build
node scripts/browser-e2e.mjs
```

It is intentionally not wired to CI.

## Colour scheme

The portal ships one styled light theme and one styled dark theme. It does not
guess from user agents.

- `<meta name="color-scheme" content="light dark">` and `color-scheme` on `:root`
  tell the browser the page supports both schemes. This also opts the page out
  of Chrome/Android Auto Dark, which would otherwise repaint a light-only page.
- `@media (prefers-color-scheme: dark)` switches the semantic CSS variables.
  Safari, Firefox/LibreWolf (including its website-appearance override),
  Android Chrome, Samsung Internet and in-app WebViews report the effective
  choice here.
- `prefers-contrast: more` and `forced-colors: active` use stronger borders or
  system colours. `prefers-reduced-motion` removes animation.
- No `darkreader-lock` is used. A complete native light/dark pair is the best
  compatibility contract: Dark Reader can darken the light page when its user
  asked for that, and can leave the dark page alone when it detects it.

## Key variables

The role is opt-in and expects a few explicit values in the consuming playbook:

- `matrix_invite_portal_enabled`
- `matrix_invite_portal_admin_token`
- `matrix_synapse_registration_shared_secret`
- `matrix_invite_portal_synapse_admin_access_token` for password reset flows that need Synapse admin API access

Refer to `defaults/main.yml` for the full list of supported variables.

## Repository layout

- `tasks/` contains the Ansible install and uninstall logic.
- `templates/` contains systemd and environment templates used by the playbook.
- `src/` contains the Rust application for the invite portal (`main.rs`,
  `password_reset.rs`, `admin.rs`, `copy.rs`).
- `assets/` contains bundled UI assets used by the application, including
  `portal.css`.
