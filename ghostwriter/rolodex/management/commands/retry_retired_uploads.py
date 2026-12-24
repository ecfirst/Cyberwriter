"""Delete the uploaded files whose rows were replaced or removed and whose bytes are still stored.

Each such file has a record (``RetiredSourceFile``), written when its row went
(review CW-CC-02-R1). A settle of the project deletes the file and the record;
where storage or the database could not be reached, the record stays. This
command tries every record left, those past the settles' attempts included. A
file a stored row of any project names is kept, and so is one that is not the
file that was retired (another size or time). Safe to run at any time, any
number of times. Nothing of a file's name is printed: only the record numbers.
"""

# Django Imports
from django.core.management.base import BaseCommand

# Ghostwriter Libraries
from ghostwriter.rolodex import artifact_storage
from ghostwriter.rolodex.models import RetiredSourceFile


class Command(BaseCommand):
    help = "Delete the bytes of uploaded files whose rows were replaced or removed, where a settle could not."

    def add_arguments(self, parser):
        parser.add_argument("--project", type=int, help="Only this project's records.")
        parser.add_argument("--limit", type=int, default=500, help="At most this many records (500).")

    def handle(self, *args, **options):
        projects = [options["project"]] if options.get("project") else None
        outcomes = artifact_storage.retry_retired(projects, bounded=False, limit=max(1, options["limit"]))
        for outcome in (artifact_storage.DELETED, artifact_storage.GONE, artifact_storage.KEPT):
            self.stdout.write(f"{outcome}: {outcomes.get(outcome, 0)}")
        left = RetiredSourceFile.objects.all()
        if projects:
            left = left.filter(project_id__in=projects)
        failed = list(left.order_by("id").values_list("id", "attempts", "last_error")[:50])
        if failed:
            self.stdout.write(f"left: {left.count()}")
            for record_id, attempts, last_error in failed:
                self.stdout.write(f"record {record_id}: {attempts} failed attempts, last {last_error or 'unknown'}")
        else:
            self.stdout.write("left: 0")
