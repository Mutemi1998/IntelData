"""
Email scheduled reports that are due (Reports → Schedules). Run from cron,
e.g. every 15 minutes:

    */15 * * * *  python manage.py send_scheduled_reports
"""
from django.conf import settings
from django.core.mail import EmailMessage
from django.core.management.base import BaseCommand
from django.utils import timezone


def send_one(sched, advance=True):
    """Build and email one scheduled report. Returns an error string or ''."""
    from soc import reports as R
    from soc.models import GeneratedReport

    error = ""
    try:
        if sched.report_key not in R.REPORTS:
            raise ValueError("This report type no longer exists.")
        report = R.build(sched.report_key, sched.tenant, sched.params)
        body, ctype, fname = R.render(report, sched.fmt)
        summary = "\n".join(f"  {k}: {v}" for k, v in report["summary"])
        msg = EmailMessage(
            subject=f"IntelData SOC — {report['title']} — {sched.tenant}",
            body=(f"{report['title']} for {sched.tenant}\n{report['period']}"
                  f"{' · ' + report['filters'] if report['filters'] else ''}\n\n{summary}\n\n"
                  f"The full report is attached ({fname}).\n"
                  f"Manage this schedule under Reports in IntelData SOC."),
            from_email=settings.DEFAULT_FROM_EMAIL, to=sched.recipient_list())
        msg.attach(fname, body, ctype)
        msg.send(fail_silently=False)
        GeneratedReport.objects.create(
            tenant=sched.tenant, report_key=sched.report_key, title=report["title"], params=sched.params,
            snapshot=report, row_count=report["row_count"], created_by=sched.created_by, scheduled=True)
    except Exception as exc:  # keep going with other schedules
        error = f"Send failed: {exc}"[:300]
    sched.last_error = error
    fields = ["last_error"]
    if advance:
        sched.last_run = timezone.now()
        sched.next_run = sched.compute_next_run()
        fields += ["last_run", "next_run"]
    sched.save(update_fields=fields)
    return error


class Command(BaseCommand):
    help = "Email scheduled reports that are due."

    def handle(self, *args, **opts):
        from soc.models import ScheduledReport
        due = ScheduledReport.objects.filter(enabled=True, next_run__lte=timezone.now()).select_related("tenant")
        sent = failed = 0
        for sched in due:
            if send_one(sched):
                failed += 1
            else:
                sent += 1
        self.stdout.write(f"Scheduled reports: {sent} sent, {failed} failed.")
