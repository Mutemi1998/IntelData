from django.db import migrations


def seed(apps, schema_editor):
    from soc.tools import ensure_builtin_tools
    ensure_builtin_tools(apps.get_model("soc", "ScannerTool"))


class Migration(migrations.Migration):
    dependencies = [("soc", "0008_scanner_tools")]
    operations = [migrations.RunPython(seed, migrations.RunPython.noop)]
