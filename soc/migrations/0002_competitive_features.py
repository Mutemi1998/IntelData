from django.conf import settings
from django.db import migrations, models
import django.db.models.deletion
import django.utils.timezone


class Migration(migrations.Migration):

    dependencies = [
        ("soc", "0001_initial"),
        ("customers", "0003_remove_tenant_on_trial_remove_tenant_paid_until"),
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]

    operations = [
        # TenantRiskScore
        migrations.CreateModel(
            name="TenantRiskScore",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("score", models.IntegerField(default=0)),
                ("grade", models.CharField(default="A", max_length=2)),
                ("incident_pts", models.IntegerField(default=0)),
                ("monitor_pts", models.IntegerField(default=0)),
                ("patch_pts", models.IntegerField(default=0)),
                ("brand_pts", models.IntegerField(default=0)),
                ("computed_at", models.DateTimeField(auto_now=True)),
                ("tenant", models.OneToOneField(on_delete=django.db.models.deletion.CASCADE, related_name="risk_score", to="customers.tenant")),
            ],
            options={"verbose_name": "Tenant risk score"},
        ),
        # SLAPolicy
        migrations.CreateModel(
            name="SLAPolicy",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("severity", models.CharField(choices=[("critical","Critical"),("high","High"),("medium","Medium"),("low","Low"),("info","Info")], max_length=20)),
                ("ack_minutes", models.IntegerField(default=15)),
                ("resolve_hours", models.IntegerField(default=4)),
                ("tenant", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name="sla_policies", to="customers.tenant")),
            ],
        ),
        migrations.AlterUniqueTogether(name="slapolicy", unique_together={("tenant", "severity")}),
        # IncidentSLA
        migrations.CreateModel(
            name="IncidentSLA",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("ack_deadline", models.DateTimeField(blank=True, null=True)),
                ("resolve_deadline", models.DateTimeField(blank=True, null=True)),
                ("ack_at", models.DateTimeField(blank=True, null=True)),
                ("ack_met", models.BooleanField(blank=True, null=True)),
                ("resolve_met", models.BooleanField(blank=True, null=True)),
                ("incident", models.OneToOneField(on_delete=django.db.models.deletion.CASCADE, related_name="sla", to="soc.incident")),
            ],
        ),
        # IOCWatchlist
        migrations.CreateModel(
            name="IOCWatchlist",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("ioc_type", models.CharField(choices=[("ip","IP Address"),("domain","Domain"),("hash","File Hash"),("url","URL"),("email","Email"),("cve","CVE ID")], max_length=20)),
                ("value", models.CharField(max_length=512)),
                ("description", models.TextField(blank=True)),
                ("severity", models.CharField(default="high", max_length=20)),
                ("source", models.CharField(blank=True, max_length=100)),
                ("active", models.BooleanField(default=True)),
                ("hit_count", models.IntegerField(default=0)),
                ("last_hit", models.DateTimeField(blank=True, null=True)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                ("added_by", models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, to=settings.AUTH_USER_MODEL)),
                ("tenant", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name="ioc_watchlist", to="customers.tenant")),
            ],
            options={"ordering": ["-created_at"]},
        ),
        migrations.AlterUniqueTogether(name="iocwatchlist", unique_together={("tenant", "ioc_type", "value")}),
        # ThreatFeedEntry
        migrations.CreateModel(
            name="ThreatFeedEntry",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("feed", models.CharField(choices=[("misp","MISP"),("otx","AlienVault OTX"),("abuseipdb","AbuseIPDB"),("greynoise","GreyNoise"),("emergingthreats","Emerging Threats"),("feodo","Feodo Tracker"),("urlhaus","URLhaus")], max_length=30)),
                ("ioc_type", models.CharField(max_length=20)),
                ("value", models.CharField(max_length=512)),
                ("context", models.JSONField(default=dict)),
                ("confidence", models.IntegerField(default=0)),
                ("severity", models.CharField(default="medium", max_length=20)),
                ("first_seen", models.DateTimeField(auto_now_add=True)),
                ("last_seen", models.DateTimeField(auto_now=True)),
                ("expires_at", models.DateTimeField(blank=True, null=True)),
            ],
            options={"ordering": ["-last_seen"]},
        ),
        migrations.AlterUniqueTogether(name="threatfeedentry", unique_together={("feed", "ioc_type", "value")}),
        # ContainerScan
        migrations.CreateModel(
            name="ContainerScan",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("image", models.CharField(max_length=500)),
                ("status", models.CharField(choices=[("pending","Pending"),("running","Running"),("done","Done"),("failed","Failed")], default="pending", max_length=20)),
                ("critical", models.IntegerField(default=0)),
                ("high", models.IntegerField(default=0)),
                ("medium", models.IntegerField(default=0)),
                ("low", models.IntegerField(default=0)),
                ("total", models.IntegerField(default=0)),
                ("report", models.JSONField(blank=True, default=dict)),
                ("error_msg", models.TextField(blank=True)),
                ("scanned_at", models.DateTimeField(auto_now=True)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                ("tenant", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name="container_scans", to="customers.tenant")),
            ],
            options={"ordering": ["-scanned_at"]},
        ),
        # AuditLog
        migrations.CreateModel(
            name="AuditLog",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("action", models.CharField(choices=[("incident_create","Incident Created"),("incident_update","Incident Updated"),("incident_close","Incident Closed"),("ioc_search","IOC Searched"),("ioc_watchlist","IOC Added to Watchlist"),("brand_scan","Brand Scan Run"),("monitor_add","Monitor Added"),("patch_sync","Patch Sync Run"),("report_export","Report Exported"),("user_login","User Login"),("settings_change","Settings Changed")], max_length=40)),
                ("detail", models.TextField(blank=True)),
                ("ip_address", models.GenericIPAddressField(blank=True, null=True)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                ("tenant", models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, to="customers.tenant")),
                ("user", models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, to=settings.AUTH_USER_MODEL)),
            ],
            options={"ordering": ["-created_at"]},
        ),
    ]
