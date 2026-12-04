import hashlib
import json
import logging
import os
import struct
from unittest import mock

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from django.conf import settings
from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse
from webauthn.helpers import bytes_to_base64url as b64

from .models import WebAuthnCredential


PASSWORD = "0123456789AaBbCcDdEeFfGgHhIi"


class FakeAuthenticator:
    """A software U2F-style authenticator (EC P-256, "none" attestation)."""

    def __init__(self):
        self.private_key = ec.generate_private_key(ec.SECP256R1())
        self.credential_id = os.urandom(64)
        self.rp_hash = hashlib.sha256(settings.WEBAUTHN_RP_ID.encode()).digest()

    def registration_response(self, options):
        numbers = self.private_key.public_key().public_numbers()
        cose_key = cbor2.dumps(
            {1: 2, 3: -7, -1: 1, -2: numbers.x.to_bytes(32, "big"), -3: numbers.y.to_bytes(32, "big")}
        )
        auth_data = (
            self.rp_hash
            + bytes([0x41])  # user present + attested credential data
            + struct.pack(">I", 0)
            + b"\0" * 16  # AAGUID
            + struct.pack(">H", len(self.credential_id))
            + self.credential_id
            + cose_key
        )
        client_data = json.dumps(
            {
                "type": "webauthn.create",
                "challenge": options["challenge"],
                "origin": settings.WEBAUTHN_ORIGIN,
                "crossOrigin": False,
            }
        ).encode()
        attestation = cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": auth_data})
        return {
            "id": b64(self.credential_id),
            "rawId": b64(self.credential_id),
            "type": "public-key",
            "response": {
                "attestationObject": b64(attestation),
                "clientDataJSON": b64(client_data),
            },
            "clientExtensionResults": {},
        }

    def assertion_response(self, challenge, counter, origin=None):
        auth_data = self.rp_hash + bytes([0x01]) + struct.pack(">I", counter)
        client_data = json.dumps(
            {
                "type": "webauthn.get",
                "challenge": challenge,
                "origin": origin or settings.WEBAUTHN_ORIGIN,
                "crossOrigin": False,
            }
        ).encode()
        signature = self.private_key.sign(
            auth_data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256())
        )
        return {
            "id": b64(self.credential_id),
            "rawId": b64(self.credential_id),
            "type": "public-key",
            "response": {
                "authenticatorData": b64(auth_data),
                "clientDataJSON": b64(client_data),
                "signature": b64(signature),
                "userHandle": None,
            },
            "clientExtensionResults": {},
        }


class TwoFactorTestCase(TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        # Failed verifications are logged on purpose; keep the test output clean.
        logging.disable(logging.CRITICAL)
        cls.addClassCleanup(logging.disable, logging.NOTSET)

    def setUp(self):
        self.user = get_user_model().objects.create_user("alice", password=PASSWORD)
        self.authenticator = FakeAuthenticator()

    # -- helpers --
    def post_json(self, url, payload=None):
        return self.client.post(
            url,
            data=json.dumps(payload) if payload is not None else "",
            content_type="application/json",
        )

    def register_key(self):
        """Register the fake key for ``self.user`` through the real views."""
        self.client.force_login(self.user)
        options = self.client.post(reverse("register_options")).json()
        response = self.post_json(
            reverse("register_verify"),
            {"name": "Test key", "credential": self.authenticator.registration_response(options)},
        )
        self.client.post(reverse("logout"))
        return response

    def password_login(self, **extra):
        return self.client.post(
            reverse("login"), {"username": "alice", "password": PASSWORD, **extra}
        )

    def touch_key(self, counter, origin=None):
        options = self.client.post(reverse("auth_options")).json()
        return self.post_json(
            reverse("auth_verify"),
            self.authenticator.assertion_response(options["challenge"], counter, origin),
        )


class LoginFlowTests(TwoFactorTestCase):
    def test_user_without_key_signs_in_with_password_only(self):
        response = self.password_login()
        self.assertRedirects(response, reverse("security_keys"))
        self.assertEqual(self.client.get(reverse("security_keys")).status_code, 200)

    def test_password_alone_does_not_sign_in_user_with_key(self):
        self.register_key()
        response = self.password_login()
        self.assertRedirects(response, reverse("verify"))
        self.assertEqual(self.client.get(reverse("security_keys")).status_code, 302)

    def test_full_two_factor_login(self):
        self.register_key()
        self.password_login()
        response = self.touch_key(counter=5)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["redirect"], reverse("security_keys"))
        self.assertEqual(self.client.get(reverse("security_keys")).status_code, 200)
        self.assertEqual(WebAuthnCredential.objects.get().sign_count, 5)

    def test_wrong_password_is_rejected(self):
        self.register_key()
        response = self.client.post(reverse("login"), {"username": "alice", "password": "nope"})
        self.assertEqual(response.status_code, 200)
        self.assertNotIn("pre2fa", self.client.session)

    def test_phishing_origin_is_rejected(self):
        self.register_key()
        self.password_login()
        response = self.touch_key(counter=1, origin="https://rock.example")
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.client.get(reverse("security_keys")).status_code, 302)

    def test_lower_sign_count_is_rejected_as_clone(self):
        self.register_key()
        self.password_login()
        self.assertEqual(self.touch_key(counter=10).status_code, 200)
        self.client.post(reverse("logout"))
        self.password_login()
        self.assertEqual(self.touch_key(counter=3).status_code, 400)

    def test_challenge_cannot_be_reused(self):
        self.register_key()
        self.password_login()
        options = self.client.post(reverse("auth_options")).json()
        payload = self.authenticator.assertion_response(options["challenge"], 1, "https://rock.example")
        self.post_json(reverse("auth_verify"), payload)
        # The challenge was consumed by the first attempt.
        self.assertEqual(self.post_json(reverse("auth_verify"), payload).status_code, 401)

    def test_too_many_failed_attempts_reset_the_login(self):
        self.register_key()
        self.password_login()
        for _ in range(settings.WEBAUTHN_MAX_ATTEMPTS):
            self.assertEqual(self.touch_key(1, "https://rock.example").status_code, 400)
        self.assertEqual(self.touch_key(1).status_code, 429)
        self.assertEqual(self.client.get(reverse("verify")).status_code, 302)

    def test_pending_login_expires(self):
        self.register_key()
        self.password_login()
        with mock.patch("twofa.views.time") as fake_time:
            fake_time.time.return_value = 2**31  # far in the future
            self.assertRedirects(self.client.get(reverse("verify")), reverse("login"))

    def test_next_url_is_honoured_only_when_local(self):
        response = self.password_login(next="https://rock.example/")
        self.assertRedirects(response, reverse("security_keys"))
        self.client.post(reverse("logout"))
        response = self.password_login(next="/admin/")
        self.assertEqual(response.url, "/admin/")


class KeyManagementTests(TwoFactorTestCase):
    def test_registration_stores_the_key(self):
        response = self.register_key()
        self.assertEqual(response.status_code, 200)
        key = WebAuthnCredential.objects.get()
        self.assertEqual((key.user, key.name), (self.user, "Test key"))

    def test_registration_requires_login(self):
        self.assertEqual(self.client.post(reverse("register_options")).status_code, 302)

    def test_registration_does_not_require_pin_or_resident_key(self):
        self.client.force_login(self.user)
        options = self.client.post(reverse("register_options")).json()
        self.assertEqual(options["authenticatorSelection"]["userVerification"], "discouraged")
        self.assertEqual(options["authenticatorSelection"]["residentKey"], "discouraged")

    def test_user_can_delete_only_own_keys(self):
        self.register_key()
        key = WebAuthnCredential.objects.get()
        mallory = get_user_model().objects.create_user("mallory", password=PASSWORD)
        self.client.force_login(mallory)
        self.assertEqual(self.client.post(reverse("delete_key", args=[key.pk])).status_code, 404)
        self.client.force_login(self.user)
        self.client.post(reverse("delete_key", args=[key.pk]))
        self.assertFalse(WebAuthnCredential.objects.exists())


class UnfoldThemeTests(TwoFactorTestCase):
    def assertUnfold(self, response):
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "unfold/css/styles.css")
        self.assertContains(response, "material-symbols")

    def test_login_page_uses_unfold(self):
        response = self.client.get(reverse("login"))
        self.assertUnfold(response)
        self.assertContains(response, "Sign in to")

    def test_verify_page_uses_unfold(self):
        self.register_key()
        self.password_login()
        response = self.client.get(reverse("verify"))
        self.assertUnfold(response)
        self.assertContains(response, "Touch your security key")

    def test_security_keys_page_uses_unfold(self):
        self.client.force_login(self.user)
        response = self.client.get(reverse("security_keys"))
        self.assertUnfold(response)
        self.assertContains(response, "Add a security key")
        self.assertNotContains(response, "Administration")  # not a staff user

    def test_admin_login_redirects_to_two_step_login(self):
        response = self.client.get("/admin/login/?next=/admin/")
        self.assertRedirects(response, "/login/?next=/admin/", fetch_redirect_response=False)

    def test_admin_is_themed_and_lists_security_keys(self):
        admin_user = get_user_model().objects.create_superuser("root", password=PASSWORD)
        self.client.force_login(admin_user)
        self.assertContains(self.client.get("/admin/"), "My security keys")
        self.assertUnfold(self.client.get(reverse("admin:auth_user_changelist")))
        self.assertUnfold(self.client.get(reverse("admin:twofa_webauthncredential_changelist")))
        self.assertUnfold(self.client.get(reverse("admin:auth_user_change", args=[self.user.pk])))
        self.assertContains(self.client.get(reverse("security_keys")), "Administration")
