from django.contrib.auth.views import LogoutView
from django.urls import path

from . import views

urlpatterns = [
    path("", views.security_keys, name="security_keys"),
    path("login/", views.login_view, name="login"),
    path("logout/", LogoutView.as_view(), name="logout"),
    # Step 2 of the login: touch the security key
    path("2fa/verify/", views.verify_page, name="verify"),
    path("2fa/auth/options/", views.auth_options, name="auth_options"),
    path("2fa/auth/verify/", views.auth_verify, name="auth_verify"),
    # Key management (signed-in users only)
    path("2fa/register/options/", views.register_options, name="register_options"),
    path("2fa/register/verify/", views.register_verify, name="register_verify"),
    path("2fa/keys/<int:pk>/delete/", views.delete_key, name="delete_key"),
]
