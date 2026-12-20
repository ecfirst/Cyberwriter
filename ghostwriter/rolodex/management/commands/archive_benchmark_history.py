"""Write a project's benchmark decision history to a file, and optionally make room in it.

The history names analysts, tenants and accounts, and holds the notes
written on checks. The file it is written to is therefore private from the
moment it exists: it is created for its owner alone (mode 0600), never over
another file and never through a link, in a directory that only the account
running the command can write to. Nothing of an entry is printed or logged.
"""

# Standard Libraries
import hashlib
import json
import os
import stat

# Django Imports
from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction
from django.utils.dateparse import parse_date

# Ghostwriter Libraries
from ghostwriter.rolodex import benchmark_results as results
from ghostwriter.rolodex.models import Project, ProjectBusyError
from ghostwriter.rolodex.models_benchmarks import EVENT_ARCHIVED, BenchmarkCheckEvent
from ghostwriter.rolodex.scoring.overrides import user_label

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
# The file is its owner's alone.
FILE_MODE = 0o600
# Roles that may have history removed in their name.
OPERATOR_ROLES = ("admin", "manager")


class ArchiveError(Exception):
    """The file could not be written safely. ``str()`` says why, without any of its contents."""


def _open_directory(path):
    """Open the directory a file is to be written in, and check that it is a private place.

    Returns the directory's descriptor and the file's name in it. The file
    is then created and removed through the descriptor, so the directory it
    lands in is the one that was checked, whatever happens to the path.
    """

    if os.name != "posix":
        raise ArchiveError("This command needs a POSIX system: it cannot make the file private on this one.")
    parent, name = os.path.split(os.path.abspath(path))
    if not name or name in (".", ".."):
        raise ArchiveError("Give the name of a file to write.")
    try:
        descriptor = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
    except OSError as exc:
        raise ArchiveError(f"The directory of the output file could not be opened ({type(exc).__name__}).") from exc
    try:
        held = os.fstat(descriptor)
        if held.st_uid != os.geteuid():
            raise ArchiveError(
                "The directory of the output file belongs to another account. Write to a directory that the "
                "account running this command owns."
            )
        if held.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise ArchiveError(
                "The directory of the output file can be written to by other accounts, who could replace the "
                "file. Write to a directory that only the account running this command can write to."
            )
    except ArchiveError:
        os.close(descriptor)
        raise
    return descriptor, name


def _create_private(directory, name):
    """Create the file for its owner alone. Never over a file that exists, never through a link."""

    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        descriptor = os.open(name, flags, FILE_MODE, dir_fd=directory)
    except FileExistsError as exc:
        raise ArchiveError("The output file already exists. Nothing was written or removed.") from exc
    except OSError as exc:
        raise ArchiveError(f"The output file could not be created ({type(exc).__name__}).") from exc
    try:
        # Whatever the process's mask is, and whatever the file system made of the mode asked for.
        os.fchmod(descriptor, FILE_MODE)
        held = os.fstat(descriptor)
        if not stat.S_ISREG(held.st_mode) or stat.S_IMODE(held.st_mode) != FILE_MODE:
            raise ArchiveError("The output file could not be made private to its owner. Nothing was removed.")
        if held.st_uid != os.geteuid():
            raise ArchiveError("The output file is not owned by the account running this command.")
    except (ArchiveError, OSError) as exc:
        os.close(descriptor)
        _discard(directory, name)
        if isinstance(exc, ArchiveError):
            raise
        raise ArchiveError(f"The output file could not be made private ({type(exc).__name__}).") from exc
    return descriptor


def _discard(directory, name):
    """Remove a file that was not written whole. Best effort: the caller is already failing."""

    try:
        os.unlink(name, dir_fd=directory)
    except OSError:
        pass


def _digest_of(directory, name, expected_inode):
    """Read the file back from the directory it was written in, and say what is in it now."""

    descriptor = os.open(name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0), dir_fd=directory)
    try:
        if os.fstat(descriptor).st_ino != expected_inode:
            raise ArchiveError("The output file was replaced while it was being written. Nothing was removed.")
        digest = hashlib.sha256()
        while True:
            block = os.read(descriptor, 1024 * 1024)
            if not block:
                break
            digest.update(block)
        return digest.hexdigest()
    finally:
        os.close(descriptor)


class Command(BaseCommand):
    help = (
        "Write the history of decisions on a project's cloud benchmark checks to a file, one entry per line "
        "(JSON Lines), each naming its project. The history of one project is kept to a fixed number of "
        "entries (CA_BENCHMARK_LIMITS['MAX_PROJECT_EVENTS']); once it is full no further decision can be "
        "saved, and nothing is ever dropped from it to make room. With --remove, the entries written to the "
        "file are then removed from the history and one entry is added saying how many were written where, "
        "for which project, by whom, with the file's SHA-256, so the history still accounts for them. Keep "
        "the file with the project's records. Without --remove nothing is changed. The decisions on the "
        "checks themselves are never touched. The file holds analysts' names and notes: it is created "
        "readable by its owner only, and only in a directory no other account can write to."
    )

    def add_arguments(self, parser):
        parser.add_argument("--project-id", type=int, required=True, help="The project whose history to write.")
        parser.add_argument(
            "--output",
            required=True,
            help="The file to write. It must not exist yet, and its directory must be writable by you alone.",
        )
        parser.add_argument(
            "--before",
            help="Only entries written before this date (YYYY-MM-DD). Default: every entry.",
        )
        parser.add_argument(
            "--remove",
            action="store_true",
            help="Remove the entries from the history once they are safely in the file. Needs --operator.",
        )
        parser.add_argument(
            "--operator",
            help=(
                "The Cyberwriter account in whose name entries are removed: an active manager or "
                "administrator. Recorded in the history with the removal."
            ),
        )

    def _operator(self, options):
        if not options.get("remove"):
            return None
        username = (options.get("operator") or "").strip()
        if not username:
            raise CommandError("--remove needs --operator: the account in whose name the entries are removed.")
        user = get_user_model().objects.filter(username=username, is_active=True).first()
        allowed = user is not None and (user.is_superuser or getattr(user, "role", "") in OPERATOR_ROLES)
        if not allowed:
            raise CommandError("--operator has to name an active manager or administrator account.")
        return user

    def handle(self, *args, **options):
        project = Project.objects.filter(pk=options["project_id"]).first()
        if project is None:
            raise CommandError("No such project.")
        before = None
        if options.get("before"):
            before = parse_date(options["before"])
            if before is None:
                raise CommandError("--before is not a date (YYYY-MM-DD).")
        operator = self._operator(options)
        path = options["output"]
        try:
            directory, name = _open_directory(path)
        except ArchiveError as exc:
            raise CommandError(str(exc)) from exc
        try:
            outcome = self._archive(project, before, operator, directory, name, bool(options["remove"]))
        except ArchiveError as exc:
            raise CommandError(str(exc)) from exc
        finally:
            os.close(directory)
        # Said only now: whatever was removed has been committed.
        for line in outcome:
            self.stdout.write(line)

    def _archive(self, project, before, operator, directory, name, remove):
        """Write the file and, with ``remove``, take the entries out of the history. Returns what to report.

        The entries are removed in the same transaction that read them, under
        the lock every change to the project's benchmark results takes, and
        only once the file is whole, private, on disk with its directory
        entry, and read back as written. Anything that fails before that
        leaves the history as it was; a file not written whole is removed.
        """

        with transaction.atomic():
            try:
                # The lock every change to the project's benchmark results takes.
                project.lock_for_data_update()
            except ProjectBusyError as exc:
                raise ArchiveError("The project is being changed by someone else. Try again shortly.") from exc
            events = BenchmarkCheckEvent.objects.select_for_update().filter(project=project)
            if before is not None:
                events = events.filter(at__date__lt=before)
            # An entry saying that others were archived stays: it is what accounts for them.
            events = events.exclude(action=EVENT_ARCHIVED).order_by("id")
            digest = hashlib.sha256()
            written = 0
            first = last = None
            descriptor = _create_private(directory, name)
            inode = os.fstat(descriptor).st_ino
            try:
                with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
                    for event in events.iterator(chunk_size=500):
                        row = {field: getattr(event, field) for field in FIELDS}
                        row["at"] = event.at.isoformat() if event.at else None
                        row["project_id"] = project.pk
                        line = json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n"
                        handle.write(line)
                        digest.update(line.encode("utf-8"))
                        written += 1
                        first = event.pk if first is None else first
                        last = event.pk
                    handle.flush()
                    os.fsync(handle.fileno())
                # The file's name in its directory has to be on disk too before anything is removed.
                os.fsync(directory)
            except OSError as exc:
                _discard(directory, name)
                raise ArchiveError(
                    f"The output file could not be written ({type(exc).__name__}). Nothing was removed."
                ) from exc
            except Exception:
                _discard(directory, name)
                raise
            if not written:
                _discard(directory, name)
                return ["No entry to write. Nothing was written or removed."]
            lines = [f"{written} entries written to {name} (sha256 {digest.hexdigest()})."]
            if not remove:
                return lines + ["Nothing was removed from the history (--remove was not given)."]
            # Read back before anything is removed: what is on disk is what was written.
            try:
                stored = _digest_of(directory, name, inode)
            except OSError as exc:
                raise ArchiveError(
                    f"The output file could not be read back ({type(exc).__name__}). Nothing was removed."
                ) from exc
            if stored != digest.hexdigest():
                raise ArchiveError("The file read back is not what was written. Nothing was removed.")
            # The same entries, by their range: no list of them is held in memory.
            removed, _by_model = events.filter(pk__gte=first, pk__lte=last).delete()
            if removed != written:
                raise ArchiveError(
                    "The history changed while it was being written to the file. Nothing was removed; the "
                    "file holds the entries as they were read."
                )
            window = f" written before {before.isoformat()}" if before is not None else ""
            BenchmarkCheckEvent.objects.create(
                project=project,
                platform="",
                benchmark="",
                area="",
                run="",
                action=EVENT_ARCHIVED,
                note=(
                    f"{written} entries of the history of project {project.pk}{window} (numbers {first} to "
                    f"{last}) were written to {results.clean_name(name)} (sha256 {digest.hexdigest()}) and "
                    "removed from the history, by archive_benchmark_history."
                ),
                by=user_label(operator),
            )
            lines.append(f"{written} entries removed from the history. One entry records the archive.")
        return lines
