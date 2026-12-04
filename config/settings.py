"""
Django settings for the YubiKey / WebAuthn two-factor demo project.

Everything that differs between environments is read from environment
variables (see the "Configuration" table in README.md).
"""
import os
from pathlib import Path

from django.core.exceptions import ImproperlyConfigured
from django.urls import reverse_lazy

BASE_DIR = Path(__file__).resolve().parent.parent

SECRET_KEY = "insecure-development-only-key"

DEBUG = True
ALLOWED_HOSTS = ["localhost"]

INSTALLED_APPS = [
    "unfold",
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "twofa",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF = "config.urls"
WSGI_APPLICATION = "config.wsgi.application"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ],
        },
    },
]

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": BASE_DIR / "db.sqlite3",
    }
}

AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator"},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
]

LANGUAGE_CODE = "en-us"
TIME_ZONE = "UTC"
USE_I18N = True
USE_TZ = True

STATIC_URL = "static/"
STATIC_ROOT = BASE_DIR / "staticfiles"
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

LOGIN_URL = "login"
LOGIN_REDIRECT_URL = "security_keys"
LOGOUT_REDIRECT_URL = "login"

# WebAuthn
#
# The RP ID is the bare domain (no scheme, no port). Credentials are bound to
# it, so do not change it after users have registered keys.
# For local development open http://localhost:8000 (NOT 127.0.0.1): "localhost"
# is the only host where browsers allow WebAuthn without HTTPS.
#
WEBAUTHN_RP_ID = os.environ.get("WEBAUTHN_RP_ID", "localhost")
WEBAUTHN_RP_NAME = os.environ.get("WEBAUTHN_RP_NAME", "YubiKey Django Demo")
WEBAUTHN_ORIGIN = os.environ.get("WEBAUTHN_ORIGIN", "http://localhost:8000")

# Seconds a user has to touch the key after entering a correct password.
WEBAUTHN_PENDING_TTL = int(os.environ.get("WEBAUTHN_PENDING_TTL", "300"))

# Failed key verifications allowed before the user has to start over.
WEBAUTHN_MAX_ATTEMPTS = int(os.environ.get("WEBAUTHN_MAX_ATTEMPTS", "5"))

UNFOLD = {
    "SITE_TITLE": "YubiKey Demo",
    "SITE_HEADER": "YubiKey Demo",
    "SITE_SUBHEADER": "WebAuthn two-factor authentication",
    "SITE_URL": "/",
    "SITE_SYMBOL": "key",
    "SHOW_HISTORY": True,
    "SIDEBAR": {
        "show_search": False,
        "show_all_applications": False,
        "navigation": [
            {
                "title": "Account",
                "items": [
                    {
                        "title": "My security keys",
                        "icon": "key",
                        "link": reverse_lazy("security_keys"),
                    },
                ],
            },
            {
                "title": "Administration",
                "separator": True,
                "items": [
                    {
                        "title": "Users",
                        "icon": "person",
                        "link": reverse_lazy("admin:auth_user_changelist"),
                        "permission": lambda request: request.user.has_perm("auth.view_user"),
                    },
                    {
                        "title": "Groups",
                        "icon": "group",
                        "link": reverse_lazy("admin:auth_group_changelist"),
                        "permission": lambda request: request.user.has_perm("auth.view_group"),
                    },
                    {
                        "title": "Security keys",
                        "icon": "lock",
                        "link": reverse_lazy("admin:twofa_webauthncredential_changelist"),
                        "permission": lambda request: request.user.has_perm(
                            "twofa.view_webauthncredential"
                        ),
                    },
                ],
            },
        ],
    },
}
