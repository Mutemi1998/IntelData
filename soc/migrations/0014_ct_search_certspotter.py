from django.db import migrations

# crt.sh is frequently overloaded (HTTP 502). Move CT log search to Cert Spotter,
# only for rows still on the previous default so admin edits are kept.
OLD = "-sS -f --retry 3 --retry-all-errors --max-time {maxtime} https://crt.sh/?q={host}&output=json"
NEW = ("-sS -f --retry 3 --retry-all-errors --max-time {maxtime} "
       "https://api.certspotter.com/v1/issuances?domain={host}&include_subdomains=true&expand=dns_names")
DESC = ("Certificates issued for your domain and its subdomains (Cert Spotter CT logs). "
        "Spots unexpected or rogue certificates.")


def forwards(apps, schema_editor):
    T = apps.get_model("soc", "ScannerTool")
    T.objects.filter(key="ct_search", command=OLD).update(command=NEW, description=DESC)


class Migration(migrations.Migration):
    dependencies = [("soc", "0013_seed_brand_monitoring_tools")]
    operations = [migrations.RunPython(forwards, migrations.RunPython.noop)]
