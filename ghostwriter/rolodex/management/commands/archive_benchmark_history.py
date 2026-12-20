"""Write a project's benchmark decision history to a file, and optionally make room in it."""

# Standard Libraries
import hashlib
import json
import os

# Django Imports
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction
from django.utils.dateparse import parse_date

# Ghostwriter Libraries
from ghostwriter.rolodex import benchmark_results as results
from ghostwriter.rolodex.models import Project
from ghostwriter.rolodex.models_benchmarks import EVENT_ARCHIVED, BenchmarkCheckEvent

FIELDS = (
    "id",
    "platform",
    "benchmark",
    "area",
    "run",
    "item_number",
    "item",
    "action",
    "from_status",
    "to_status",
    "note",
    "by",
    "at",
    "file_sha256",
    "position",
    "from_file_sha256",
    "from_position",
    "evidence_sha256",
    "details_sha256",
)


class Command(BaseCommand):
    help = (
        "Write the history of decisions on a project's cloud benchmark checks to a file, one entry per line "
        "(JSON Lines). The history of one project is kept to a fixed number of entries "
        "(CA_BENCHMARK_LIMITS['MAX_PROJECT_EVENTS']); once it is full no further decision can be saved, and "
        "nothing is ever dropped from it to make room. With --remove, the entries written to the file are "
        "then removed from the history and one entry is added saying how many were written where, with the "
        "file's SHA-256, so the history still accounts for them. Keep the file with the project's records. "
        "Without --remove nothing is changed. The decisions on the checks themselves are never touched."
    )

    def add_arguments(self, parser):
        parser.add_argument("--project-id", type=int, required=True, help="The project whose history to write.")
        parser.add_argument("--output", required=True, help="The file to write. It must not exist yet.")
        parser.add_argument(
            "--before",
            help="Only entries written before this date (YYYY-MM-DD). Default: every entry.",
        )
        parser.add_argument(
            "--remove",
            action="store_true",
            help="Remove the entries from the history once they are safely in the file.",
        )

    def handle(self, *args, **options):
        project = Project.objects.filter(pk=options["project_id"]).first()
        if project is None:
            raise CommandError("No such project.")
        before = None
        if options.get("before"):
            before = parse_date(options["before"])
            if before is None:
                raise CommandError("--before is not a date (YYYY-MM-DD).")
        path = options["output"]
        with transaction.atomic():
            events = BenchmarkCheckEvent.objects.select_for_update().filter(project=project)
            if before is not None:
                events = events.filter(at__date__lt=before)
            # An entry saying that others were archived stays: it is what accounts for them.
            events = events.exclude(action=EVENT_ARCHIVED).order_by("id")
            digest = hashlib.sha256()
            written = 0
            first = last = None
            try:
                handle = open(path, "x", encoding="utf-8", newline="\n")
            except FileExistsError as exc:
                raise CommandError("The output file already exists. Nothing was written or removed.") from exc
            except OSError as exc:
                raise CommandError(f"The output file could not be created ({type(exc).__name__}).") from exc
            ids = []
            with handle:
                for event in events.iterator(chunk_size=500):
                    row = {field: getattr(event, field) for field in FIELDS}
                    row["at"] = event.at.isoformat() if event.at else None
                    line = json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n"
                    handle.write(line)
                    digest.update(line.encode("utf-8"))
                    written += 1
                    first = event.pk if first is None else first
                    last = event.pk
                    ids.append(event.pk)
                handle.flush()
                os.fsync(handle.fileno())
            if not written:
                os.remove(path)
                self.stdout.write("No entry to write. Nothing was written or removed.")
                return
            self.stdout.write(f"{written} entries written to {path} (sha256 {digest.hexdigest()}).")
            if not options["remove"]:
                self.stdout.write("Nothing was removed from the history (--remove was not given).")
                return
            # Read back before anything is removed: what is on disk is what was written.
            check = hashlib.sha256()
            with open(path, "rb") as stored:
                for block in iter(lambda: stored.read(1024 * 1024), b""):
                    check.update(block)
            if check.hexdigest() != digest.hexdigest():
                raise CommandError("The file read back is not what was written. Nothing was removed.")
            for start in range(0, len(ids), 1000):
                BenchmarkCheckEvent.objects.filter(project=project, pk__in=ids[start : start + 1000]).delete()
            BenchmarkCheckEvent.objects.create(
                project=project,
                platform="",
                benchmark="",
                area="",
                run="",
                action=EVENT_ARCHIVED,
                note=(
                    f"{written} entries of this history (numbers {first} to {last}) were written to "
                    f"{results.clean_name(path)} (sha256 {digest.hexdigest()}) and removed from it."
                ),
                by="archive_benchmark_history",
            )
            self.stdout.write(f"{written} entries removed from the history. One entry records the archive.")
