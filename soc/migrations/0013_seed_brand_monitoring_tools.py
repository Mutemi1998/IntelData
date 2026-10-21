from django.db import migrations


def seed(apps, schema_editor):
    # Adds the new brand-protection and monitoring built-ins; existing rows are untouched.
    from soc.tools import ensure_builtin_tools
    ensure_builtin_tools(apps.get_model("soc", "ScannerTool"))


class Migration(migrations.Migration):
    dependencies = [("soc", "0012_engines_to_disabled_tools")]
    operations = [migrations.RunPython(seed, migrations.RunPython.noop)]
