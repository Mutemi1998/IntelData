"""
Organisation approval workflow.

New sign-ups start as "pending": their users can log in but only see a
waiting page, and no subscription exists yet. A platform admin approves the
organisation, which starts its trial subscription.
"""
import logging
from datetime import timedelta

from django.conf import settings
from django.core.mail import send_mail
from django.db import transaction
from django.utils import timezone

log = logging.getLogger(__name__)

TRIAL_DAYS = 14


def _notify(subject, body, recipients):
    recipients = [r for r in set(recipients) if r]
    if not recipients:
        return
    try:
        send_mail(subject, body, settings.DEFAULT_FROM_EMAIL, recipients, fail_silently=True)
    except Exception:  # mail problems must never block approval
        log.exception("Approval notification failed")


def _org_admin_emails(tenant):
    from accounts.models import TenantUser
    return list(
        TenantUser.objects.filter(tenant=tenant, role="tenant_admin")
        .values_list("user__email", flat=True)
    )


def notify_platform_admins_of_signup(tenant, user):
    from accounts.models import User
    from django.db.models import Q
    emails = User.objects.filter(
        Q(is_superuser=True) | Q(is_platform_admin=True), is_active=True,
    ).values_list("email", flat=True)
    _notify(
        f"[IntelData] New organisation awaiting approval: {tenant.name}",
        f"{user.username} <{user.email}> registered the organisation "
        f"\"{tenant.name}\".\n\nReview it under Platform Admin -> Accounts & Approvals.",
        list(emails),
    )


@transaction.atomic
def approve_tenant(tenant, by_user):
    """Approve an organisation and start its trial if it has no subscription."""
    from subscriptions.models import Subscription, SubscriptionPlan

    tenant.approval_status = "approved"
    tenant.approved_at = timezone.now()
    tenant.approved_by = by_user
    tenant.save(update_fields=["approval_status", "approved_at", "approved_by"])

    sub = Subscription.objects.filter(tenant=tenant).first()
    today = timezone.now().date()
    if sub is None:
        plan = SubscriptionPlan.objects.filter(name="Trial").first()
        if plan:
            Subscription.objects.create(
                tenant=tenant, plan=plan, status="trial",
                start_date=today, end_date=today + timedelta(days=TRIAL_DAYS),
            )
    elif sub.status == "suspended":
        sub.status = "trial" if sub.plan.name == "Trial" else "active"
        sub.save(update_fields=["status"])

    _notify(
        "[IntelData] Your organisation has been approved",
        f"Good news - \"{tenant.name}\" has been approved. You can now sign in "
        f"and start your {TRIAL_DAYS}-day trial.",
        _org_admin_emails(tenant),
    )


@transaction.atomic
def reject_tenant(tenant, by_user):
    """Reject (or revoke) an organisation and suspend any subscription."""
    from subscriptions.models import Subscription

    tenant.approval_status = "rejected"
    tenant.approved_at = None
    tenant.approved_by = by_user
    tenant.save(update_fields=["approval_status", "approved_at", "approved_by"])
    Subscription.objects.filter(tenant=tenant).exclude(
        status__in=["cancelled", "expired"]).update(status="suspended")
