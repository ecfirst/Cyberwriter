"""Delete the uploaded files whose rows were replaced or removed and whose bytes are still stored.

Each such file has a record (``RetiredSourceFile``), written when its row went
(review CW-CC-02-R1). A settle of the project deletes the file and the record;
where storage or the database could not be reached, the record stays. This
command tries every record left, those past the settles' attempts included. A
file a stored row of any project names is kept, and so is one that is not the
file that was retired (its bytes differ from the digest kept as it was retired).

A record with no digest (its file could not be read as it was retired) cannot
show that what is at its name is that file (review CW-CC-02-R2): the file is
kept, and the record is listed as unverified until someone checks the file.
``--forget`` then closes such a record, keeping the file. Safe to run at any
time, any number of times. Nothing of a file's name is printed: only the record
numbers.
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
        parser.add_argument(
            "--forget",
            type=int,
            action="append",
            default=[],
            metavar="RECORD",
            help="Close this record without deleting its file (once the file has been checked). Repeatable.",
        )

    def handle(self, *args, **options):
        if options["forget"]:
            closed = RetiredSourceFile.objects.filter(pk__in=options["forget"]).delete()[0]
            self.stdout.write(f"forgotten: {closed} (their files are kept)")
            return
        projects = [options["project"]] if options.get("project") else None
        outcomes = artifact_storage.retry_retired(projects, bounded=False, limit=max(1, options["limit"]))
        for outcome in (
            artifact_storage.DELETED,
            artifact_storage.GONE,
            artifact_storage.KEPT,
            artifact_storage.UNVERIFIED,
        ):
            self.stdout.write(f"{outcome}: {outcomes.get(outcome, 0)}")
        left = RetiredSourceFile.objects.all()
        if projects:
            left = left.filter(project_id__in=projects)
        held = list(left.order_by("id").values_list("id", "attempts", "last_error", "sha256")[:50])
        if not held:
            self.stdout.write("left: 0")
            return
        self.stdout.write(f"left: {left.count()}")
        for record_id, attempts, last_error, digest in held:
            if not digest:
                self.stdout.write(
                    f"record {record_id}: unverified, its file could not be read as it was retired and is kept; "
                    f"check it, delete it by hand if it is that file, then run --forget {record_id}"
                )
            else:
                self.stdout.write(f"record {record_id}: {attempts} failed attempts, last {last_error or 'unknown'}")
