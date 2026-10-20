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
        from soc.models import ScanSchedule, VulnScan
        from soc.scan_runner import run_scan_async

        now = timezone.now()
        launched = 0
        for sched in ScanSchedule.objects.filter(active=True):
            interval = FREQ.get(sched.frequency, timedelta(weeks=1))
            due = sched.last_run is None or (now - sched.last_run) >= interval
            if not due:
                continue
            scan = VulnScan.objects.create(
                tenant=sched.tenant, tool=sched.tool or "nuclei",
                target=sched.target, status="running",
            )
            run_scan_async(scan.id, scan.tool, scan.target, {})
            sched.last_run = now
            sched.next_run = now + interval
            sched.save(update_fields=["last_run", "next_run"])
            launched += 1
            self.stdout.write(f"Launched {scan.tool} scan of {sched.target} (tenant {sched.tenant_id})")
        self.stdout.write(self.style.SUCCESS(f"{launched} scheduled scan(s) launched."))
