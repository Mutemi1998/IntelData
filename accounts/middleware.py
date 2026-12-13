"""
Blocks users of unapproved organisations from everything except the
waiting page, sign-in/out and static files.
"""
from django.http import JsonResponse
from django.shortcuts import redirect

from .membership import get_membership, is_platform_admin

ALLOWED_PREFIXES = ("/accounts/", "/doc/", "/static/", "/admin/", "/subscriptions/webhook/")


class ApprovalGateMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        user = getattr(request, "user", None)
        if (user is not None and user.is_authenticated
                and not is_platform_admin(user)
                and not request.path.startswith(ALLOWED_PREFIXES)):
            m = get_membership(request)
            if m and not m.tenant.is_approved:
                if "/api/" in request.path:
                    return JsonResponse(
                        {"error": "Your organisation is awaiting admin approval."}, status=403)
                return redirect("pending_approval")
        return self.get_response(request)
