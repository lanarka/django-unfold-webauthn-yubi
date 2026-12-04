from django.contrib import admin
from django.urls import include, path
from django.views.generic import RedirectView

urlpatterns = [
    # The stock admin login has no second factor. Send it to our two-step
    # login instead, so the admin cannot be used to bypass the security key.
    path("admin/login/", RedirectView.as_view(pattern_name="login", query_string=True)),
    path("admin/", admin.site.urls),
    path("", include("twofa.urls")),
]
