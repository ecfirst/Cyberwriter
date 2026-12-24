"""Delete the uploaded files whose rows were replaced or removed and whose bytes are still stored.

Each such file has a record (``RetiredSourceFile``), written when its row went
(review CW-CC-02-R1). A settle of the project deletes the file and the record;
where storage or the database could not be reached, the record stays. This
command tries every record left, those past the settles' attempts included. A
file a stored row of any project names is that row's, and its record goes.

A file not shown to be the one retired is kept, and its record stays, held
(reviews CW-CC-02-R2, CW-CC-02-R3): its record has no digest (the file could
not be read as it was retired), or the file at its name is another (its bytes
differ from the digest kept as it was retired). While a record exists, in any
state, nothing deletes the file at its name but the record, by its digest: not
the sweep of a project's staged uploads either, nor another record for the same
name (rows of two projects named one file): a record whose file another record
holds or keeps is blocked, and deletes the file only once that hold is released
(review CW-CC-02-R4). Someone checks each held record, then:

``--keep RECORD``     the file stays. The record stays too, marked kept, so no
                      cleanup ever deletes the file; no retry takes it again.
                      (``--forget``, its earlier name, does the same.)
``--release RECORD``  drop the record: the explicit act that gives the file
                      up. Nothing is deleted then, but a file in a project's
                      staged uploads is an upload no row names, and the next
                      sweep of that project deletes it once it is past the
                      grace (24 hours). A file in the shared upload folder is
                      never swept: delete it by hand if it is to go. A file a
                      stored row names stays that row's, and one another
                      record holds stays that record's.

Safe to run at any time, any number of times. Nothing of a file's name is
printed: only the record numbers.
"""

# Django Imports
from django.core.management.base import BaseCommand, CommandError

# Ghostwriter Libraries
from ghostwriter.rolodex import artifact_storage
from ghostwriter.rolodex.models import RetiredSourceFile

RELEASED = {
    artifact_storage.LEFT_GONE: "its file is gone",
    artifact_storage.LEFT_IN_USE: "a stored row names its file, which stays that row's",
    artifact_storage.LEFT_HELD: "another record still holds its file, which stays until that record is released",
    artifact_storage.LEFT_PENDING: (
        "another record is still to settle its file, and deletes it once it shows it is the file that record retired"
    ),
    artifact_storage.LEFT_TO_SWEEP: (
        "its file is an upload no row names now: the next sweep of its project deletes it once it is past the grace"
    ),
    artifact_storage.LEFT_IN_PLACE: (
        "its file stays where it is, in a folder no sweep reads: delete it by hand if it is to go"
    ),
}


class Command(BaseCommand):
    help = "Delete the bytes of uploaded files whose rows were replaced or removed, where a settle could not."

    def add_arguments(self, parser):
        parser.add_argument("--project", type=int, help="Only this project's records.")
        parser.add_argument("--limit", type=int, default=500, help="At most this many records (500).")
        parser.add_argument(
            "--keep",
            "--forget",
            dest="keep",
            type=int,
            action="append",
            default=[],
            metavar="RECORD",
            help="Keep this record's file, checked: the record stays, so no cleanup deletes it. Repeatable.",
        )
        parser.add_argument(
            "--release",
            type=int,
            action="append",
            default=[],
            metavar="RECORD",
            help=(
                "Drop this record. A file in a project's staged uploads is then deleted by that project's next "
                "sweep once it is past the grace. Repeatable."
            ),
        )

    def handle(self, *args, **options):
        if options["keep"] and options["release"]:
            raise CommandError("Give --keep or --release, not both.")
        if options["keep"]:
            kept = artifact_storage.keep_retired(options["keep"])
            for record_id, present in kept:
                if present:
                    self.stdout.write(f"record {record_id} kept: its file stays, and no cleanup deletes it")
                else:
                    self.stdout.write(
                        f"record {record_id} kept: its file is gone already, so nothing is kept; "
                        f"--release {record_id} closes the record"
                    )
            self.stdout.write(f"kept: {len(kept)}")
            return
        if options["release"]:
            released = artifact_storage.release_retired(options["release"])
            for record_id, left in released:
                self.stdout.write(f"record {record_id} released: {RELEASED[left]}")
            self.stdout.write(f"released: {len(released)}")
            return
        projects = [options["project"]] if options.get("project") else None
        outcomes = artifact_storage.retry_retired(projects, bounded=False, limit=max(1, options["limit"]))
        for outcome in (
            artifact_storage.DELETED,
            artifact_storage.GONE,
            artifact_storage.IN_USE,
            artifact_storage.UNVERIFIED,
            artifact_storage.DIFFERENT,
            artifact_storage.BLOCKED,
        ):
            self.stdout.write(f"{outcome}: {outcomes.get(outcome, 0)}")
        records = RetiredSourceFile.objects.all()
        if projects:
            records = records.filter(project_id__in=projects)
        kept = records.filter(state=RetiredSourceFile.KEPT)
        if kept.exists():
            storage = artifact_storage.source_storage()
            self.stdout.write(f"kept by hand: {kept.count()} (--release drops a record)")
            for record_id, name in kept.order_by("id").values_list("id", "name")[:50]:
                there = "its file is there" if storage.exists(name) else "its file is gone"
                self.stdout.write(f"record {record_id}: kept by hand, {there}")
        left = records.exclude(state=RetiredSourceFile.KEPT)
        listed = list(left.order_by("id").values_list("id", "state", "attempts", "last_error")[:50])
        self.stdout.write(f"left: {left.count() if listed else 0}")
        for record_id, state, attempts, last_error in listed:
            if last_error == artifact_storage.HELD_BY_ANOTHER:
                self.stdout.write(
                    f"record {record_id}: blocked, another record for its file is held or kept; its file stays "
                    f"until that record is released"
                )
            elif state != RetiredSourceFile.HELD:
                self.stdout.write(f"record {record_id}: {attempts} failed attempts, last {last_error or 'unknown'}")
            elif last_error == artifact_storage.ANOTHER_FILE:
                self.stdout.write(
                    f"record {record_id}: held, the file at its name is not the one retired (another was written "
                    f"there since) and is kept; check it, then --keep {record_id} or --release {record_id}"
                )
            else:
                self.stdout.write(
                    f"record {record_id}: held, its file could not be read as it was retired and is kept; "
                    f"check it, then --keep {record_id} or --release {record_id}"
                )
