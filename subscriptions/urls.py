from django.urls import path

from . import views

urlpatterns = [
    # Billing / checkout
    path("billing/",                        views.billing_home,          name="billing_home"),
    path("billing/checkout/<int:plan_id>/", views.billing_checkout,      name="billing_checkout"),
    path("billing/success/",                views.billing_success,       name="billing_success"),
    path("billing/portal/",                 views.billing_portal,        name="billing_portal"),
    path("webhook/stripe/",                 views.stripe_webhook,        name="stripe_webhook"),

    # Plan / service management (legacy helpers, still used by settings page)
    path("upgrade/<int:plan_id>/",             views.upgrade_subscription,  name="upgrade_subscription"),
    path("services/<int:service_id>/add/",     views.add_service,           name="add_service"),
    path("services/<int:service_id>/remove/",  views.remove_service,        name="remove_service"),

    # Catalogue pages (now served by the billing overview)
    path("plans/",                          views.billing_home,          name="plan_list"),
    path("current/",                        views.billing_home,          name="current_subscription"),
    path("catalog/",                        views.billing_home,          name="service_catalog"),
]
