"""
Run any vulnerability scans whose schedule is due. Intended to be invoked by
cron or Celery beat, e.g. every 15 minutes:

    */15 * * * * /home/env/bin/python /home/inteldata/manage.py run_scheduled_scans
"""
from datetime import timedelta

from django.core.management.base import BaseCommand
from django.utils import timezone


FREQ = {
    "hourly": timedelta(hours=1),
    "daily": timedelta(days=1),
    "weekly": timedelta(weeks=1),
    "monthly": timedelta(days=30),
}


class Command(BaseCommand):
    help = "Launch scheduled vulnerability scans that are due."

    def handle(self, *args, **opts):
        from soc.models import ScanSchedule, VulnScan, ScannerTool
        from soc.scan_runner import run_scan_async
        from soc import tenant_config

        now = timezone.now()
        launched = 0
        threads = []
        for sched in ScanSchedule.objects.filter(active=True):
            interval = FREQ.get(sched.frequency, timedelta(weeks=1))
            due = sched.last_run is None or (now - sched.last_run) >= interval
            if not due:
                continue
            tool = ScannerTool.resolve(sched.tool or "nuclei", sched.tenant)
            if tool is None or not tool.enabled or not tenant_config.tool_enabled_for(sched.tenant, tool.key):
                self.stdout.write(f"Skipping {sched}: tool '{sched.tool}' is missing or disabled.")
                continue
            scan = VulnScan.objects.create(
                tenant=sched.tenant, tool=tool.key,
                target=sched.target, status="running",
            )
            # Same defaults as a manual run (Settings → Scan Defaults), with the
            # schedule's own profile.
            threads.append(run_scan_async(scan.id, scan.tool, scan.target,
                           tenant_config.scan_options(sched.tenant, profile=sched.profile)))
            sched.last_run = now
            sched.next_run = now + interval
            sched.save(update_fields=["last_run", "next_run"])
            launched += 1
            self.stdout.write(f"Launched {scan.tool} scan of {sched.target} (tenant {sched.tenant_id})")
        self.stdout.write(self.style.SUCCESS(f"{launched} scheduled scan(s) launched."))

        # Scans run in daemon threads; wait for them, or they die when this
        # command exits.
        for t in threads:
            t.join()
        if threads:
            self.stdout.write(self.style.SUCCESS("Scheduled scans finished."))

        # Retention piggybacks on the scheduler's cron entry.
        from django.core.management import call_command
        call_command("apply_retention", stdout=self.stdout)

        # Threat feeds piggyback too: refresh any feed older than an hour.
        try:
            call_command("sync_threat_feeds", stale=True, stdout=self.stdout)
        except Exception as exc:  # never block scans/retention on a feed outage
            self.stderr.write(f"Threat feed sync failed: {exc}")
