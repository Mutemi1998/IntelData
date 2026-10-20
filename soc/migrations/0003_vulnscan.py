from django.conf import settings
from django.db import migrations, models
import django.db.models.deletion


class Migration(migrations.Migration):

    dependencies = [
        ("customers", "0001_initial"),
        ("soc", "0002_competitive_features"),
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]

    operations = [
        migrations.CreateModel(
            name="VulnScan",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("tool", models.CharField(
                    choices=[
                        ("nuclei", "Nuclei"),
                        ("nikto", "Nikto"),
                        ("zap", "OWASP ZAP"),
                        ("sqlmap", "SQLMap"),
                        ("testssl", "testssl.sh"),
                        ("openvas", "OpenVAS/GVM"),
                    ],
                    max_length=20,
                )),
                ("target", models.CharField(max_length=500)),
                ("status", models.CharField(
                    choices=[
                        ("pending", "Pending"),
                        ("running", "Running"),
                        ("done", "Done"),
                        ("failed", "Failed"),
                    ],
                    default="pending",
                    max_length=20,
                )),
                ("critical", models.IntegerField(default=0)),
                ("high", models.IntegerField(default=0)),
                ("medium", models.IntegerField(default=0)),
                ("low", models.IntegerField(default=0)),
                ("total", models.IntegerField(default=0)),
                ("report", models.JSONField(blank=True, default=dict)),
                ("error_msg", models.TextField(blank=True)),
                ("scanned_at", models.DateTimeField(auto_now=True)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                ("tenant", models.ForeignKey(
                    on_delete=django.db.models.deletion.CASCADE,
                    related_name="vuln_scans",
                    to="customers.tenant",
                )),
                ("initiated_by", models.ForeignKey(
                    blank=True,
                    null=True,
                    on_delete=django.db.models.deletion.SET_NULL,
                    related_name="vuln_scans",
                    to=settings.AUTH_USER_MODEL,
                )),
            ],
            options={
                "ordering": ["-scanned_at"],
            },
        ),
    ]
