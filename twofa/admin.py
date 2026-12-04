from django.contrib import admin
from django.contrib.auth.admin import GroupAdmin as BaseGroupAdmin
from django.contrib.auth.admin import UserAdmin as BaseUserAdmin
from django.contrib.auth.models import Group, User
from django.db.models import Exists, OuterRef
from unfold.admin import ModelAdmin, TabularInline
from unfold.decorators import display
from unfold.forms import AdminPasswordChangeForm, UserChangeForm, UserCreationForm

from .models import WebAuthnCredential

admin.site.unregister(User)
admin.site.unregister(Group)


class WebAuthnCredentialInline(TabularInline):
    model = WebAuthnCredential
    extra = 0
    fields = ("name", "created_at", "last_used_at", "sign_count")
    readonly_fields = fields

    def has_add_permission(self, request, obj=None):
        return False

    def has_change_permission(self, request, obj=None):
        return False


@admin.register(User)
class UserAdmin(BaseUserAdmin, ModelAdmin):
    form = UserChangeForm
    add_form = UserCreationForm
    change_password_form = AdminPasswordChangeForm
    list_display = ("username", "email", "is_staff", "has_security_key")
    inlines = [WebAuthnCredentialInline]

    def get_queryset(self, request):
        keys = WebAuthnCredential.objects.filter(user=OuterRef("pk"))
        return super().get_queryset(request).annotate(_has_key=Exists(keys))

    @display(description="2FA", boolean=True)
    def has_security_key(self, obj):
        return obj._has_key


@admin.register(Group)
class GroupAdmin(BaseGroupAdmin, ModelAdmin):
    pass


@admin.register(WebAuthnCredential)
class WebAuthnCredentialAdmin(ModelAdmin):
    list_display = ("user", "name", "sign_count", "created_at", "last_used_at")
    search_fields = ("user__username", "name")
    fields = ("user", "name", "credential_id", "sign_count", "created_at", "last_used_at")

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False
