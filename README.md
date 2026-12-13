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
  version: v0.2.3
  name: matrix-invite-portal
```

You can also install it directly with `ansible-galaxy`:

```sh
ansible-galaxy role install git+https://github.com/microchipster/matrix-invite-portal.git -p roles/galaxy/ --force
```

## Build source pinning

The role builds its Docker image from this repository by default.

- `matrix_invite_portal_container_image_self_build: true`
- `matrix_invite_portal_container_image_self_build_repo_version: v0.2.3`

Pin both the Ansible role and the image build to the same tag or commit. The
role default is intentionally `v0.2.3`, not `main`: a moving branch lets the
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

The public invite flow is deliberately Element-shaped and short:

- Landing page names the target server, shows Element + Matrix marks, states
  what the invite is for, and gives one primary action.
- The form asks only for username/password and says the account lives on this
  server, not `matrix.org`.
- The summary is a numbered checklist: credentials, open Element, sign in with
  the correct server, save the recovery key. Credentials can be copied; the
  `matrix.org` → real-server switch is a highlighted block with a copy button.
- Technical detail lives behind a closed "Before you start" / "Privacy and
  help" disclosure instead of a wall of prose.
- Returning users recover the saved summary from origin-scoped localStorage.
  The summary script selects the block by `data-summary-token` (the old selector
  used the storage key and silently failed). Credentials and draft state are
  never written to `window.name`: it survives cross-origin navigation and is
  readable by any site opened in the same tab.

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
