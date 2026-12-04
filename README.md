# django-unfold-webauthn-yubi

[![CI](https://github.com/lanarka/django-unfold-webauthn-yubi/actions/workflows/ci.yml/badge.svg)](https://github.com/lanarka/django-unfold-webauthn-yubi/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.12.13-blue)
![Django](https://img.shields.io/badge/django-5.2%20LTS-0c4b33)
![django-unfold](https://img.shields.io/badge/django--unfold-0.110.1-6366f1)


A small, readable reference project that adds **YubiKey two-factor authentication**
to a Django 5.2 LTS site using **WebAuthn / FIDO U2F**, with every page rendered in the
[django-unfold](https://github.com/unfoldadmin/django-unfold) theme.

Sign in with a **username and password**, then **touch your YubiKey**. No third-party
service (such as YubiCloud) is involved: verification happens entirely on your server with
[py_webauthn](https://github.com/duo-labs/py_webauthn).

> **Status:** demo / reference implementation. Read [Limitations](#limitations).

## Features

- Two-step login: password first, security key second. The user is **not** signed in until
  the key has been verified.
- Works with the **YubiKey 4** (U2F only) and with any other WebAuthn authenticator
  (YubiKey 5, Security Key, ...).
- Self-service page to register, name and remove multiple keys per user.
- Admin integration: per-user key list, a "2FA" column, and a read-only overview of all keys
  where admins can revoke a lost key.
- Every screen (login, key verification, key management, admin) uses Unfold, including dark mode.
- The stock `/admin/login/` is redirected to the two-step login so the admin cannot be used to
  skip the second factor.
- No JavaScript dependencies; the browser side is one ~80-line file.
- Test suite with a **software authenticator**, so the full flow is tested without hardware.

## Requirements

| Component      | Version                          |
| -------------- | -------------------------------- |
| Python         | 3.12.13 (any 3.12.x should work) |
| Django         | 5.2 LTS (`>=5.2,<5.3`)           |
| django-unfold  | 0.110.1 (pinned)                 |
| py_webauthn    | 2.x (`>=2.5,<3`)                 |

A modern browser with WebAuthn support (Chrome, Edge, Firefox, Safari) and a hardware key.

## Quick start

```bash
git clone https://github.com/lanarka/django-unfold-webauthn-yubi.git
cd django-yubikey-demo

# Create a virtual environment (any tool works; uv shown here)
uv venv --python 3.12.13 .venv && source .venv/bin/activate
uv pip install -r requirements.txt

python manage.py migrate
python manage.py createsuperuser
python manage.py runserver localhost:8000
```


Then open **<http://localhost:8000>**.

> **Use `localhost`, not `127.0.0.1`.** WebAuthn credentials are bound to a domain, and
> `localhost` is the only host where browsers allow WebAuthn without HTTPS.

### Try it

1. Sign in with the account you created. You land on **Security keys** with a warning,
   because no key is registered yet.
2. Enter a name, click **Register key** and touch your YubiKey when the browser asks.
3. Sign out and sign in again: after the password you are asked to touch the key.
4. Register a second key as a backup, then try removing one.

## How it works

- `login_view` checks the password. If the user has keys, it only stores
   `{user_id, timestamp, next, attempts}` in the session and redirects to the verification page.
   `django.contrib.auth.login()` is **not** called yet.

- `auth_options` creates a one-time challenge for the user's registered  credentials. The browser asks the key to sign it. The signature is bound to the site's origin, so a look-alike phishing domain cannot obtain a valid response.

- `auth_verify` validates the signature, origin, RP ID and the signature counter, and only then signs the user in.


Registration follows the same pattern (`register_options` / `register_verify`) and is only
available to signed-in users.

## Configuration

All settings can be overridden with environment variables.

| Variable                | Default                    | Description                                                          |
| ----------------------- | -------------------------- | -------------------------------------------------------------------- |
| `DJANGO_SECRET_KEY`     | insecure dev key           | Required when `DJANGO_DEBUG` is off (startup fails otherwise).       |
| `DJANGO_DEBUG`          | `true`                     | Set to `false` in production.                                        |
| `DJANGO_ALLOWED_HOSTS`  | `localhost`                | Comma-separated host names.                                          |
| `WEBAUTHN_RP_ID`        | `localhost`                | Your bare domain, e.g. `example.com`. **Do not change it later.**    |
| `WEBAUTHN_ORIGIN`       | `http://localhost:8000`    | Exact origin users see, including scheme and port. HTTPS in production. |
| `WEBAUTHN_RP_NAME`      | `YubiKey Django Demo`      | Name shown by the browser when registering a key.                    |
| `WEBAUTHN_PENDING_TTL`  | `300`                      | Seconds allowed between the password and the key touch.              |
| `WEBAUTHN_MAX_ATTEMPTS` | `5`                        | Failed key checks before the user must sign in again.                |

Unfold itself is configured in the `UNFOLD` dictionary in `config/settings.py` (site title,
sidebar navigation, ...). See the [Unfold documentation](https://unfoldadmin.com/docs/).


## Supported hardware

| Authenticator                          | Works as second factor | Notes                                           |
| -------------------------------------- | :--------------------: | ----------------------------------------------- |
| YubiKey 4 (firmware 4.x, U2F only)     |           yes          | No PIN and no resident keys (see below).        |
| YubiKey 5 series, Security Key by Yubico |         yes          | Used here only as a second factor, with a touch.|
| Other FIDO2 / U2F keys                 |           yes          | Anything the browser exposes through WebAuthn.  |

To support a YubiKey 4, registration requests `residentKey: discouraged` and
`userVerification: discouraged`. Requiring either would make the key refuse to register.
**Passwordless login with passkeys is therefore not part of this demo** (it needs a FIDO2 key
and different options).

The legacy *Yubico OTP* mode (44-character codes validated by YubiCloud) is not used. WebAuthn
is phishing-resistant and works offline from any third party.

Run `ykman info` (from [YubiKey Manager](https://www.yubico.com/support/download/yubikey-manager/))
to see what your key supports.

## Testing

```bash
python manage.py test
```

The tests drive the real views with a software authenticator (an EC P-256 key pair that builds
registration and assertion responses). They cover registration, the password-then-key flow,
rejection of a wrong origin, replayed challenges, cloned keys (lower sign counter), attempt
limiting, expiry of the pending login, open-redirect protection, key ownership, and that the
pages render with Unfold. The browser-side JavaScript and real hardware are not covered by
automated tests.

## Limitations

- **No recovery path.** If a user loses every key, only an admin can remove the keys so the user
  can sign in with the password again. Register at least two keys, and consider adding recovery
  codes before real use.
- **Two-factor is opt-in per user.** A user with no registered key signs in with the password only
  (and sees a warning). Enforce registration if your policy requires it.
- **No rate limiting on the password step.** Add one, for example with
  [django-axes](https://github.com/jazzband/django-axes).
- **Attestation is not verified** (`none`), so any compliant authenticator is accepted rather than
  only specific YubiKey models.
- No password reset, e-mail verification or user sign-up; create users with `createsuperuser`
  or the admin.
- Uses SQLite and the development server by default.


## Troubleshooting

| Symptom                                           | Likely cause / fix                                                              |
| ------------------------------------------------- | -------------------------------------------------------------------------------- |
| "This browser does not support WebAuthn…"         | Not on `localhost`/HTTPS, or an old browser. Use `http://localhost:8000`.        |
| Registration fails with `InvalidStateError`       | That key is already registered for this account.                                 |
| `NotAllowedError`                                 | You cancelled, the prompt timed out, or the key was not touched.                 |
| Key not detected on Linux                         | Install the Yubico udev rules (`libu2f-udev` / `libfido2`), then re-plug the key.|
| Server rejects a key that worked before           | `WEBAUTHN_RP_ID` or `WEBAUTHN_ORIGIN` changed; credentials are bound to the RP ID.|
| `ImproperlyConfigured: Set DJANGO_SECRET_KEY…`    | `DJANGO_DEBUG=false` requires `DJANGO_SECRET_KEY`.                               |

## Contributing

Issues and pull requests are welcome. Before opening a pull request please run:

```bash
python manage.py check
python manage.py makemigrations --check --dry-run
python manage.py test
```

CI runs the same commands on Python 3.12.13. Keep changes focused, add a test for behaviour
changes, and write code, comments and UI text in English.


## Acknowledgements and disclaimer

Built on [Django](https://www.djangoproject.com/), [django-unfold](https://github.com/unfoldadmin/django-unfold)
and [py_webauthn](https://github.com/duo-labs/py_webauthn). This project is not affiliated with or
endorsed by Yubico. *YubiKey* is a trademark of Yubico AB.
