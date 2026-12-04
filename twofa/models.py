from django.conf import settings
from django.db import models
from webauthn.helpers import base64url_to_bytes


class WebAuthnCredential(models.Model):
    """A WebAuthn / FIDO U2F credentialregistered by a user."""

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="webauthn_credentials",
    )
    name = models.CharField(max_length=100)
    # base64url
    credential_id = models.CharField(max_length=512, unique=True)
    # COSE-encoded public key
    public_key = models.BinaryField()
    sign_count = models.PositiveBigIntegerField(default=0)
    created_at = models.DateTimeField(auto_now_add=True)
    last_used_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["created_at"]
        verbose_name = "security key"
        verbose_name_plural = "security keys"

    def __str__(self):
        return f"{self.user} - {self.name}"

    @property
    def id_bytes(self):
        return base64url_to_bytes(self.credential_id)
