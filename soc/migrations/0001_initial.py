from django.conf import settings
from django.db import migrations, models
import django.db.models.deletion


class Migration(migrations.Migration):

    initial = True

    dependencies = [
        ('customers', '0003_remove_tenant_on_trial_remove_tenant_paid_until'),
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]

    operations = [
        migrations.CreateModel(
            name='Incident',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('title', models.CharField(max_length=300)),
                ('description', models.TextField(blank=True)),
                ('severity', models.CharField(choices=[('critical', 'Critical'), ('high', 'High'), ('medium', 'Medium'), ('low', 'Low'), ('info', 'Info')], default='medium', max_length=20)),
                ('status', models.CharField(choices=[('open', 'Open'), ('investigating', 'Investigating'), ('contained', 'Contained'), ('resolved', 'Resolved'), ('false_positive', 'False Positive')], default='open', max_length=30)),
                ('category', models.CharField(choices=[('intrusion', 'Intrusion Attempt'), ('malware', 'Malware'), ('phishing', 'Phishing'), ('dos', 'Denial of Service'), ('data_exfil', 'Data Exfiltration'), ('insider', 'Insider Threat'), ('vuln', 'Vulnerability Exploited'), ('brand_abuse', 'Brand Abuse'), ('other', 'Other')], default='other', max_length=30)),
                ('wazuh_alert_id', models.CharField(blank=True, help_text='Wazuh alert ID if from SIEM', max_length=100)),
                ('source_ip', models.GenericIPAddressField(blank=True, null=True)),
                ('affected_host', models.CharField(blank=True, max_length=255)),
                ('mitre_tactic', models.CharField(blank=True, max_length=100)),
                ('mitre_technique', models.CharField(blank=True, max_length=100)),
                ('detected_at', models.DateTimeField(blank=True, null=True)),
                ('resolved_at', models.DateTimeField(blank=True, null=True)),
                ('created_at', models.DateTimeField(auto_now_add=True)),
                ('updated_at', models.DateTimeField(auto_now=True)),
                ('assigned_to', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name='incidents', to=settings.AUTH_USER_MODEL)),
            ],
            options={'ordering': ['-created_at']},
        ),
        migrations.CreateModel(
            name='IncidentComment',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('body', models.TextField()),
                ('created_at', models.DateTimeField(auto_now_add=True)),
                ('author', models.ForeignKey(null=True, on_delete=django.db.models.deletion.SET_NULL, to=settings.AUTH_USER_MODEL)),
                ('incident', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name='comments', to='soc.incident')),
            ],
            options={'ordering': ['created_at']},
        ),
        migrations.CreateModel(
            name='BrandDomain',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('domain', models.CharField(max_length=255)),
                ('fuzzer_type', models.CharField(blank=True, help_text='dnstwist fuzzer name', max_length=100)),
                ('dns_a', models.CharField(blank=True, max_length=100)),
                ('dns_mx', models.CharField(blank=True, max_length=255)),
                ('registrar', models.CharField(blank=True, max_length=255)),
                ('country', models.CharField(blank=True, max_length=100)),
                ('risk', models.CharField(choices=[('critical', 'Critical'), ('high', 'High'), ('medium', 'Medium'), ('low', 'Low')], default='low', max_length=20)),
                ('status', models.CharField(choices=[('new', 'New'), ('confirmed', 'Confirmed Abuse'), ('takedown_requested', 'Takedown Requested'), ('taken_down', 'Taken Down'), ('false_positive', 'False Positive'), ('monitoring', 'Monitoring')], default='new', max_length=30)),
                ('notes', models.TextField(blank=True)),
                ('first_seen', models.DateTimeField(auto_now_add=True)),
                ('last_seen', models.DateTimeField(auto_now=True)),
                ('tenant', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name='brand_domains', to='customers.tenant')),
            ],
            options={'ordering': ['-first_seen'], 'unique_together': {('tenant', 'domain')}},
        ),
        migrations.CreateModel(
            name='MonitorCheck',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('name', models.CharField(max_length=255)),
                ('target', models.CharField(help_text='URL, IP, or hostname', max_length=500)),
                ('check_type', models.CharField(choices=[('http', 'HTTP/HTTPS'), ('ping', 'Ping'), ('tcp', 'TCP Port'), ('dns', 'DNS')], default='http', max_length=30)),
                ('status', models.CharField(choices=[('up', 'Up'), ('down', 'Down'), ('degraded', 'Degraded'), ('unknown', 'Unknown')], default='unknown', max_length=20)),
                ('response_ms', models.IntegerField(blank=True, null=True)),
                ('last_check', models.DateTimeField(blank=True, null=True)),
                ('uptime_24h', models.FloatField(blank=True, help_text='% uptime last 24h', null=True)),
                ('uptime_7d', models.FloatField(blank=True, help_text='% uptime last 7d', null=True)),
                ('created_at', models.DateTimeField(auto_now_add=True)),
                ('tenant', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name='monitor_checks', to='customers.tenant')),
            ],
            options={'ordering': ['name']},
        ),
        migrations.CreateModel(
            name='PatchStatus',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('agent_id', models.CharField(max_length=20)),
                ('hostname', models.CharField(max_length=255)),
                ('os_platform', models.CharField(blank=True, max_length=100)),
                ('os_version', models.CharField(blank=True, max_length=255)),
                ('status', models.CharField(choices=[('patched', 'Patched'), ('missing', 'Missing Patches'), ('pending', 'Pending Reboot'), ('unknown', 'Unknown')], default='unknown', max_length=20)),
                ('cve_count', models.IntegerField(default=0)),
                ('sca_score', models.IntegerField(blank=True, help_text='SCA % compliance score', null=True)),
                ('last_sync', models.DateTimeField(blank=True, null=True)),
                ('created_at', models.DateTimeField(auto_now_add=True)),
                ('tenant', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name='patch_statuses', to='customers.tenant')),
            ],
            options={'ordering': ['hostname'], 'unique_together': {('tenant', 'agent_id')}},
        ),
        migrations.CreateModel(
            name='BackupJob',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('name', models.CharField(max_length=255)),
                ('target', models.CharField(blank=True, help_text='What is being backed up', max_length=500)),
                ('destination', models.CharField(blank=True, max_length=500)),
                ('status', models.CharField(choices=[('success', 'Success'), ('failed', 'Failed'), ('running', 'Running'), ('pending', 'Pending'), ('warning', 'Warning')], default='pending', max_length=20)),
                ('size_gb', models.FloatField(blank=True, null=True)),
                ('duration_min', models.IntegerField(blank=True, null=True)),
                ('last_run', models.DateTimeField(blank=True, null=True)),
                ('next_run', models.DateTimeField(blank=True, null=True)),
                ('verified', models.BooleanField(default=False, help_text='Restore verification passed')),
                ('error_msg', models.TextField(blank=True)),
                ('created_at', models.DateTimeField(auto_now_add=True)),
                ('tenant', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name='backup_jobs', to='customers.tenant')),
            ],
            options={'ordering': ['-last_run']},
        ),
    ]
