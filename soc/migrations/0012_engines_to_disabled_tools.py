from django.db import migrations

# The old "Enabled Scan Engines" checkboxes only covered these six tools.
LEGACY_ENGINES = ["nuclei", "nikto", "zap", "sqlmap", "testssl", "openvas"]


def forwards(apps, schema_editor):
    TS = apps.get_model("customers", "TenantSettings")
    for ts in TS.objects.all():
        cfg = dict(ts.scan_config or {})
        if "engines" not in cfg:
            continue
        engines = cfg.pop("engines") or []
        cfg["disabled_tools"] = sorted(k for k in LEGACY_ENGINES if k not in engines)
        ts.scan_config = cfg
        ts.save(update_fields=["scan_config"])


class Migration(migrations.Migration):
    dependencies = [("soc", "0011_fix_tlsx_commands"), ("customers", "0004_tenant_stripe_customer_id_and_more")]
    operations = [migrations.RunPython(forwards, migrations.RunPython.noop)]
