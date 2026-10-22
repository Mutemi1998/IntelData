from django.urls import path

from . import views


urlpatterns = [
    path(
        "login/",
        views.login_view,
        name="login"
    ),

    path(
        "register/",
        views.register_view,
        name="register"
    ),

    path(
        "logout/",
        views.logout_view,
        name="logout"
    ),
    path(
        "pending/",
        views.pending_approval_view,
        name="pending_approval"
    ),

    path(
        "platform/",
        views.platform_accounts_view,
        name="platform_accounts"
    ),
]
