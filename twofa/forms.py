from django import forms
from django.contrib.auth.forms import AuthenticationForm
from unfold.widgets import UnfoldAdminPasswordToggleWidget, UnfoldAdminTextInputWidget


class LoginForm(AuthenticationForm):
    """
    Django's stock login form rendered with Unfold widgets.

    Unfold's own admin form is not used because it only accepts staff users,
    while this login is meant for every user of the site.
    """

    def __init__(self, request=None, *args, **kwargs):
        super().__init__(request, *args, **kwargs)
        self.fields["username"].widget = UnfoldAdminTextInputWidget(
            attrs={"autofocus": True, "autocomplete": "username"}
        )
        self.fields["password"].widget = UnfoldAdminPasswordToggleWidget(
            attrs={"autocomplete": "current-password"}
        )


class KeyNameForm(forms.Form):
    """Friendly name for a security key that is about to be registered."""

    name = forms.CharField(
        label="Key name",
        max_length=100,
        initial="YubiKey 4",
        help_text="Helps you tell your keys apart, e.g. “YubiKey 4 (keychain)”.",
        widget=UnfoldAdminTextInputWidget(),
    )
