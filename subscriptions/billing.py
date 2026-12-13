"""
Billing / payments.

Uses Stripe Checkout + Billing Portal when STRIPE_SECRET_KEY is configured.
With no Stripe keys the module runs in **demo mode**: a plan change is applied
immediately (no real charge) so the whole subscription flow is usable for
development, demos and self-hosted installs without a payment processor.
"""
from __future__ import annotations

import logging
from datetime import timedelta

from django.conf import settings
from django.utils import timezone

logger = logging.getLogger(__name__)


def stripe_enabled() -> bool:
    return bool(getattr(settings, "STRIPE_SECRET_KEY", ""))


def _stripe():
    import stripe
    stripe.api_key = settings.STRIPE_SECRET_KEY
    return stripe


def _unit_amount(plan, cycle: str) -> int:
    price = plan.yearly_price if cycle == "yearly" and plan.yearly_price else plan.monthly_price
    return int(round(float(price) * 100))


def ensure_customer(tenant, email: str = "") -> str | None:
    """Return the tenant's Stripe customer id, creating one if needed."""
    if not stripe_enabled():
        return None
    if tenant.stripe_customer_id:
        return tenant.stripe_customer_id
    stripe = _stripe()
    customer = stripe.Customer.create(
        name=tenant.name, email=email or None,
        metadata={"tenant_id": tenant.id, "schema": tenant.schema_name},
    )
    tenant.stripe_customer_id = customer.id
    tenant.save(update_fields=["stripe_customer_id"])
    return customer.id


def create_checkout_session(tenant, plan, cycle, success_url, cancel_url, email=""):
    """
    Create a Stripe Checkout Session for a subscription to *plan*.
    Returns the session URL. Raises if Stripe is not enabled.
    """
    stripe = _stripe()
    customer_id = ensure_customer(tenant, email)
    interval = "year" if cycle == "yearly" else "month"
    session = stripe.checkout.Session.create(
        mode="subscription",
        customer=customer_id,
        line_items=[{
            "quantity": 1,
            "price_data": {
                "currency": getattr(settings, "BILLING_CURRENCY", "usd"),
                "product_data": {"name": f"IntelData {plan.name} plan"},
                "unit_amount": _unit_amount(plan, cycle),
                "recurring": {"interval": interval},
            },
        }],
        success_url=success_url,
        cancel_url=cancel_url,
        metadata={"tenant_id": tenant.id, "plan_id": plan.id, "cycle": cycle},
        subscription_data={"metadata": {"tenant_id": tenant.id, "plan_id": plan.id}},
    )
    return session.url


def create_portal_session(tenant, return_url):
    """Create a Stripe Billing Portal session so a customer can manage billing."""
    stripe = _stripe()
    if not tenant.stripe_customer_id:
        return None
    session = stripe.billing_portal.Session.create(
        customer=tenant.stripe_customer_id, return_url=return_url,
    )
    return session.url


def apply_plan(tenant, plan, cycle="monthly", status="active", stripe_sub_id=""):
    """
    Apply a plan to the tenant's Subscription row (create it if missing).
    Used by both the Stripe webhook and demo mode.
    """
    from .models import Subscription
    days = 365 if cycle == "yearly" else 30
    sub, _ = Subscription.objects.get_or_create(
        tenant=tenant,
        defaults={"plan": plan, "status": status,
                  "start_date": timezone.now().date(),
                  "end_date": timezone.now().date() + timedelta(days=days)},
    )
    sub.plan = plan
    sub.status = status
    sub.start_date = timezone.now().date()
    sub.end_date = timezone.now().date() + timedelta(days=days)
    sub.active = status in ("active", "trial")
    sub.save()
    if stripe_sub_id and tenant.stripe_subscription_id != stripe_sub_id:
        tenant.stripe_subscription_id = stripe_sub_id
        tenant.save(update_fields=["stripe_subscription_id"])
    return sub


def handle_webhook_event(event: dict):
    """Process a verified Stripe webhook event. Returns a short status string."""
    from customers.models import Tenant
    from .models import SubscriptionPlan

    etype = event.get("type", "")
    obj = event.get("data", {}).get("object", {})

    def _tenant_from(meta):
        tid = (meta or {}).get("tenant_id")
        return Tenant.objects.filter(id=tid).first() if tid else None

    if etype == "checkout.session.completed":
        meta = obj.get("metadata", {})
        tenant = _tenant_from(meta)
        plan = SubscriptionPlan.objects.filter(id=meta.get("plan_id")).first()
        if tenant and plan:
            apply_plan(tenant, plan, cycle=meta.get("cycle", "monthly"),
                       status="active", stripe_sub_id=obj.get("subscription", ""))
            return f"activated {plan.name} for {tenant.schema_name}"

    elif etype in ("customer.subscription.updated", "customer.subscription.deleted"):
        meta = obj.get("metadata", {})
        tenant = _tenant_from(meta) or Tenant.objects.filter(
            stripe_subscription_id=obj.get("id", "")).first()
        if tenant and hasattr(tenant, "subscription"):
            sub = tenant.subscription
            status = obj.get("status", "")
            if etype.endswith("deleted") or status in ("canceled", "unpaid"):
                sub.status = "cancelled"
                sub.active = False
            elif status == "past_due":
                sub.status = "suspended"
            elif status == "active":
                sub.status = "active"
                sub.active = True
            sub.save()
            return f"subscription {status} for {tenant.schema_name}"

    return f"ignored {etype}"
