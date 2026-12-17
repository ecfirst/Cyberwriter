"""Reclaim files and quota left behind by dead Scan Processing jobs."""

# Django Imports
from django.core.management.base import BaseCommand

# Ghostwriter Libraries
from ghostwriter.rolodex import scan_processing


class Command(BaseCommand):
    help = (
        "Delete parked Scan Processing uploads that no live job can still need, orphaned "
        "rendered workbooks in the temp directory, and retention-ledger entries whose "
        "results the cache no longer holds. The same work runs every 15 minutes as the "
        "Django-Q schedule 'Scan Processing Housekeeping'; run this by hand (or from cron) "
        "when the queue container is not running. Rendered workbooks live in the temp "
        "directory of the container that ran the job, so run it in the queue container "
        "to reclaim those."
    )

    def handle(self, *args, **options):
        summary = scan_processing.run_housekeeping()
        for name, count in summary.items():
            self.stdout.write(f"{name}: {count}")
