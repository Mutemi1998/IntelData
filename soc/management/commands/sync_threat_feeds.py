"""
Download public threat feeds into IntelData.

    python manage.py sync_threat_feeds            # every feed
    python manage.py sync_threat_feeds --stale    # only feeds older than an hour
    python manage.py sync_threat_feeds feodo tor  # specific feeds
"""
from django.core.management.base import BaseCommand


class Command(BaseCommand):
    help = "Sync public threat-intelligence feeds."

    def add_arguments(self, parser):
        parser.add_argument("feeds", nargs="*")
        parser.add_argument("--stale", action="store_true", help="Only feeds not synced in the last hour")

    def handle(self, *args, feeds=None, stale=False, **opts):
        from intergration.threat_intel import feeds as F
        from soc.models import ThreatFeedStatus
        keys = [k for k in (feeds or []) if k in F.FEEDS] or None
        result = F.sync_all(keys, only_stale=stale)
        for key, status in result.items():
            st = ThreatFeedStatus.objects.get(feed=key)
            self.stdout.write(f"{key:16} {status:10} {st.total:6} IOCs (+{st.added}, -{st.removed}) {st.error}")
        if not result:
            self.stdout.write("Nothing to sync (feeds are fresh or a sync is already running).")
