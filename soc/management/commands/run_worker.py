"""
Background worker: runs every scheduled job of the platform so nothing depends
on someone having a page open.

    manage.py run_worker              # run forever (systemd: inteldata-worker.service)
    manage.py run_worker --once JOB   # run one job now and exit (JOB name or "all")
    manage.py run_worker --status     # last run of every job

Each job runs in its own thread; a job is skipped while its previous run is
still going, so a slow threat-feed sync never delays alert notifications.
Run exactly one worker per database.
"""
import logging
import signal
import threading
import time
import traceback
from concurrent.futures import ThreadPoolExecutor

from django.core.management import call_command
from django.core.management.base import BaseCommand
from django.db import close_old_connections
from django.utils import timezone

logger = logging.getLogger("inteldata.worker")


def _tenants():
    from customers.models import Tenant
    return list(Tenant.objects.filter(approval_status="approved").exclude(schema_name="public"))


def _per_tenant(fn):
    """Run fn(tenant) for every tenant; one tenant's failure doesn't stop the others."""
    done, errors = 0, []
    for t in _tenants():
        try:
            fn(t)
            done += 1
        except Exception as exc:  # noqa: BLE001 - keep going for the other tenants
            logger.exception("job failed for tenant %s", t.pk)
            errors.append(f"{t.name}: {exc}")
    if errors:
        raise RuntimeError("; ".join(errors)[:2000])
    return f"{done} tenant(s)"


# ── jobs ────────────────────────────────────────────────────────────────────

def job_alerts():
    """Pull new Wazuh alerts for every tenant, then notify."""
    from intergration.wazuh import indexer
    from soc import alerting
    stats = {"new": 0, "notified": 0}

    def one(t):
        r = indexer.sync_tenant_alerts(t, force=True)
        if r.get("error") and r["error"] != "not_configured":
            raise RuntimeError(r["error"])
        stats["new"] += r.get("new", 0)
        stats["notified"] += alerting.notify_new_alerts(t)
    _per_tenant(one)
    return f"{stats['new']} new alert(s), {stats['notified']} notified"


def job_endpoint_vulns():
    """Sync Wazuh vulnerability-detector CVEs into Vuln Management, then notify KEV hits."""
    from soc import alerting, vuln_mgmt
    found = {"kev": 0}

    def one(t):
        vuln_mgmt.sync_wazuh_vulnerabilities(t, force=True)
        found["kev"] += alerting.notify_exploited_vulns(t)
    _per_tenant(one)
    return f"{found['kev']} newly exploited CVE(s) notified"


def job_monitors():
    """Probe every service check, then notify on down/recovered."""
    from soc.models import MonitorCheck
    from soc.views import _probe_monitor
    from soc import alerting
    checks = list(MonitorCheck.objects.select_related("tenant").all())

    def probe(c):
        try:
            _probe_monitor(c)
        finally:
            close_old_connections()
    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(probe, checks))
    changes = {"n": 0}
    _per_tenant(lambda t: changes.__setitem__("n", changes["n"] + alerting.notify_monitor_changes(t)))
    return f"{len(checks)} check(s) probed, {changes['n']} change(s) notified"


def job_threat_feeds():
    from intergration.threat_intel import feeds
    feeds.sync_all(only_stale=True)
    return "stale feeds refreshed"


def job_scheduled_scans():
    call_command("run_scheduled_scans")
    return "due scans started"


def job_scheduled_reports():
    call_command("send_scheduled_reports")
    return "due reports sent"


def job_retention():
    call_command("apply_retention")
    return "retention applied"


# name: (interval seconds, function, delay before first run)
JOBS = {
    "alerts":            (60,      job_alerts,            5),
    "monitors":          (300,     job_monitors,          20),
    "endpoint_vulns":    (600,     job_endpoint_vulns,    40),
    "scheduled_scans":   (300,     job_scheduled_scans,   60),
    "scheduled_reports": (900,     job_scheduled_reports, 90),
    "threat_feeds":      (3600,    job_threat_feeds,      120),
    "retention":         (86400,   job_retention,         600),
}


def run_job(name):
    """Run one job and record the outcome in JobRun. Returns True on success."""
    from soc.models import JobRun
    fn = JOBS[name][1]
    close_old_connections()
    row, _ = JobRun.objects.get_or_create(name=name)
    JobRun.objects.filter(pk=row.pk).update(last_start=timezone.now())
    t0 = time.monotonic()
    try:
        msg = fn() or ""
        ok = True
    except Exception as exc:  # noqa: BLE001
        logger.error("job %s failed: %s\n%s", name, exc, traceback.format_exc())
        msg, ok = f"{type(exc).__name__}: {exc}", False
    took = time.monotonic() - t0
    row.refresh_from_db()
    row.last_end, row.ok, row.message = timezone.now(), ok, f"{msg} ({took:.1f}s)"[:2000]
    row.runs += 1
    row.failures += 0 if ok else 1
    row.save()
    logger.info("job %s %s in %.1fs: %s", name, "ok" if ok else "FAILED", took, msg)
    close_old_connections()
    return ok


class Command(BaseCommand):
    help = "Run IntelData's background jobs (alert sync + notifications, monitors, scans, feeds, reports)."

    def add_arguments(self, parser):
        parser.add_argument("--once", metavar="JOB", help=f"run one job now and exit: all, {', '.join(JOBS)}")
        parser.add_argument("--status", action="store_true", help="show the last run of every job")

    def handle(self, *args, **opts):
        if opts["status"]:
            return self._status()
        if opts["once"]:
            names = list(JOBS) if opts["once"] == "all" else [opts["once"]]
            for n in names:
                if n not in JOBS:
                    self.stderr.write(f"Unknown job {n!r}. Jobs: {', '.join(JOBS)}")
                    return
                ok = run_job(n)
                self.stdout.write(f"{n}: {'ok' if ok else 'FAILED'}")
            return self._status() if len(names) > 1 else None
        self._loop()

    def _status(self):
        from soc.models import JobRun
        rows = {r.name: r for r in JobRun.objects.all()}
        for name, (every, _, _) in JOBS.items():
            r = rows.get(name)
            when = timezone.localtime(r.last_end).strftime("%Y-%m-%d %H:%M:%S") if r and r.last_end else "never"
            state = ("ok" if r.ok else "FAILED") if r and r.last_end else "-"
            self.stdout.write(f"{name:18} every {every:>5}s  last {when}  {state:6}  {r.message if r else ''}")

    def _loop(self):
        stop = threading.Event()
        for sig in (signal.SIGTERM, signal.SIGINT):
            signal.signal(sig, lambda *_: stop.set())
        start = time.monotonic()
        next_at = {n: start + delay for n, (_, _, delay) in JOBS.items()}
        running = {}
        pool = ThreadPoolExecutor(max_workers=len(JOBS), thread_name_prefix="job")
        logger.info("worker started with jobs: %s", ", ".join(JOBS))
        self.stdout.write(f"IntelData worker started: {', '.join(JOBS)}")
        while not stop.is_set():
            now = time.monotonic()
            for name, (every, _, _) in JOBS.items():
                if now >= next_at[name] and not (name in running and not running[name].done()):
                    running[name] = pool.submit(run_job, name)
                    next_at[name] = now + every
            stop.wait(2)
        logger.info("worker stopping; waiting for running jobs")
        pool.shutdown(wait=True, cancel_futures=True)
