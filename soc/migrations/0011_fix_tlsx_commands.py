from django.db import migrations

# tlsx refuses -cn/-san combined with other probes; update the seeded defaults
# (only rows still on the original command, so admin edits are kept).
FIXES = {
    "tlsx": ("-u {host} -silent -san -cn -expired -self-signed -no-color",
             "-u {host} -silent -san -cn -no-color"),
    "tls_check": ("-u {host} -p {port} -silent -ex -ss -mm -cn -tv -no-color",
                  "-u {host} -p {port} -silent -ex -ss -mm -tv -no-color"),
    "ct_search": ("-sS --max-time {maxtime} https://crt.sh/?q={host}&output=json",
                  "-sS -f --retry 3 --retry-all-errors --max-time {maxtime} https://crt.sh/?q={host}&output=json"),
}


def forwards(apps, schema_editor):
    T = apps.get_model("soc", "ScannerTool")
    for key, (old, new) in FIXES.items():
        T.objects.filter(key=key, command=old).update(command=new)


class Migration(migrations.Migration):
    dependencies = [("soc", "0010_audit_actions")]
    operations = [migrations.RunPython(forwards, migrations.RunPython.noop)]
