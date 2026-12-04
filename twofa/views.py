import json
import logging
import time

from django.conf import settings
from django.contrib import admin, messages
from django.contrib.auth import get_user_model, login
from django.contrib.auth.decorators import login_required
from django.http import HttpResponse, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render, resolve_url
from django.utils import timezone
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.http import require_POST
from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from .forms import KeyNameForm, LoginForm
from .models import WebAuthnCredential

logger = logging.getLogger(__name__)

BACKEND = "django.contrib.auth.backends.ModelBackend"
PENDING_KEY = "pre2fa"  # session: {"user_id", "ts", "next", "attempts"}
AUTH_CHALLENGE = "webauthn_auth_challenge"
REG_CHALLENGE = "webauthn_reg_challenge"


# Helpers

def _unfold_context(request, **extra):
    """
    Context required by Unfold's layouts (colours, fonts, site title, ...).

    Unfold builds it in ``each_context()``; calling it lets pages that live
    outside the admin look exactly like the admin.
    """
    context = admin.site.each_context(request)
    context.update(extra)
    return context


def _safe_next(request, value):
    """Return ``value`` if it is a safe local URL, otherwise the default landing page."""
    if value and url_has_allowed_host_and_scheme(
        value, allowed_hosts={request.get_host()}, require_https=request.is_secure()
    ):
        return value
    return resolve_url(settings.LOGIN_REDIRECT_URL)


def _pending_user(request):
    """The user who passed the password step but not yet the key step (or None)."""
    data = request.session.get(PENDING_KEY)
    if not data:
        return None
    if time.time() - data["ts"] > settings.WEBAUTHN_PENDING_TTL:
        request.session.pop(PENDING_KEY, None)
        return None
    return get_user_model().objects.filter(pk=data["user_id"], is_active=True).first()


def _json_error(message, status=400):
    return JsonResponse({"error": message}, status=status)


# Step 1: username + password

def login_view(request):
    if request.user.is_authenticated:
        return redirect(settings.LOGIN_REDIRECT_URL)

    form = LoginForm(request, data=request.POST or None)
    next_url = request.POST.get("next") or request.GET.get("next", "")

    if request.method == "POST" and form.is_valid():
        user = form.get_user()
        next_url = _safe_next(request, next_url)

        if user.webauthn_credentials.exists():
            # Password is correct, but do NOT sign the user in yet:
            # remember them as "pending" until the key is verified.
            request.session[PENDING_KEY] = {
                "user_id": user.pk,
                "ts": time.time(),
                "next": next_url,
                "attempts": 0,
            }
            return redirect("verify")

        # No key registered: sign in with the password alone, but warn.
        login(request, user, backend=BACKEND)
        messages.warning(
            request,
            "You have no security key registered, so your account is not protected "
            "by two-factor authentication.",
        )
        return redirect(next_url)

    return render(
        request,
        "twofa/login.html",
        _unfold_context(request, form=form, next=next_url, title="Sign in", site_url=None),
    )


# Step 2: touch the security key

def verify_page(request):
    user = _pending_user(request)
    if user is None:
        messages.error(request, "Your sign-in attempt expired. Please enter your credentials again.")
        return redirect("login")
    return render(
        request,
        "twofa/verify.html",
        _unfold_context(request, pending_user=user, title="Two-step verification", site_url=None),
    )


@require_POST
def auth_options(request):
    user = _pending_user(request)
    if user is None:
        return _json_error("Session expired.", 401)

    options = generate_authentication_options(
        rp_id=settings.WEBAUTHN_RP_ID,
        allow_credentials=[
            PublicKeyCredentialDescriptor(id=c.id_bytes) for c in user.webauthn_credentials.all()
        ],
        # A YubiKey 4 has no PIN, so only a touch is required.
        user_verification=UserVerificationRequirement.DISCOURAGED,
    )
    request.session[AUTH_CHALLENGE] = bytes_to_base64url(options.challenge)
    return HttpResponse(options_to_json(options), content_type="application/json")


@require_POST
def auth_verify(request):
    user = _pending_user(request)
    challenge = request.session.pop(AUTH_CHALLENGE, None)  # single use
    if user is None or challenge is None:
        return _json_error("Session expired.", 401)

    pending = request.session[PENDING_KEY]
    pending["attempts"] += 1
    request.session.modified = True
    if pending["attempts"] > settings.WEBAUTHN_MAX_ATTEMPTS:
        request.session.pop(PENDING_KEY, None)
        return _json_error("Too many attempts. Please sign in again.", 429)

    try:
        credential = json.loads(request.body)
        db_cred = user.webauthn_credentials.get(credential_id=credential["id"])
        verification = verify_authentication_response(
            credential=credential,
            expected_challenge=base64url_to_bytes(challenge),
            expected_rp_id=settings.WEBAUTHN_RP_ID,
            expected_origin=settings.WEBAUTHN_ORIGIN,
            credential_public_key=bytes(db_cred.public_key),
            credential_current_sign_count=db_cred.sign_count,
            require_user_verification=False,
        )
    except Exception:
        logger.warning("WebAuthn verification failed for user id %s", user.pk, exc_info=True)
        return _json_error("Security key verification failed.")

    db_cred.sign_count = verification.new_sign_count
    db_cred.last_used_at = timezone.now()
    db_cred.save(update_fields=["sign_count", "last_used_at"])

    next_url = pending["next"]
    request.session.pop(PENDING_KEY, None)
    login(request, user, backend=BACKEND)  # only now is the user signed in
    return JsonResponse({"ok": True, "redirect": next_url})


# Key management (signed-in users only)

@login_required
def security_keys(request):
    return render(
        request,
        "twofa/security_keys.html",
        _unfold_context(
            request,
            keys=request.user.webauthn_credentials.all(),
            form=KeyNameForm(),
            title="Security keys",
            site_url="/",
        ),
    )


@login_required
@require_POST
def register_options(request):
    user = request.user
    options = generate_registration_options(
        rp_id=settings.WEBAUTHN_RP_ID,
        rp_name=settings.WEBAUTHN_RP_NAME,
        user_id=str(user.pk).encode(),
        user_name=user.get_username(),
        user_display_name=user.get_full_name() or user.get_username(),
        authenticator_selection=AuthenticatorSelectionCriteria(
            # A YubiKey 4 supports neither resident keys nor a PIN,
            # so both must stay "discouraged" or registration fails.
            resident_key=ResidentKeyRequirement.DISCOURAGED,
            user_verification=UserVerificationRequirement.DISCOURAGED,
        ),
        # Prevent registering the same physical key twice.
        exclude_credentials=[
            PublicKeyCredentialDescriptor(id=c.id_bytes) for c in user.webauthn_credentials.all()
        ],
    )
    request.session[REG_CHALLENGE] = bytes_to_base64url(options.challenge)
    return HttpResponse(options_to_json(options), content_type="application/json")


@login_required
@require_POST
def register_verify(request):
    challenge = request.session.pop(REG_CHALLENGE, None)  # single use
    if challenge is None:
        return _json_error("Missing challenge. Please try again.")
    try:
        body = json.loads(request.body)
        verification = verify_registration_response(
            credential=body["credential"],
            expected_challenge=base64url_to_bytes(challenge),
            expected_rp_id=settings.WEBAUTHN_RP_ID,
            expected_origin=settings.WEBAUTHN_ORIGIN,
            require_user_verification=False,
        )
    except Exception:
        logger.warning("WebAuthn registration failed for user id %s", request.user.pk, exc_info=True)
        return _json_error("Security key registration failed.")

    WebAuthnCredential.objects.create(
        user=request.user,
        name=(body.get("name") or "Security key").strip()[:100],
        credential_id=bytes_to_base64url(verification.credential_id),
        public_key=verification.credential_public_key,
        sign_count=verification.sign_count,
    )
    return JsonResponse({"ok": True})


@login_required
@require_POST
def delete_key(request, pk):
    key = get_object_or_404(WebAuthnCredential, pk=pk, user=request.user)
    key.delete()
    messages.success(request, f"Security key “{key.name}” was removed.")
    return redirect("security_keys")
