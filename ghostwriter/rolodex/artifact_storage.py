"""When the generated workbook files behind ``ProjectArtifactFile`` rows are written and deleted.

A database rollback, of a savepoint or of a whole request, restores rows, never
storage (review CW-AD-02-R1, round 6). A workbook made again during a request
that is then refused must not cost the project the file its stored row still
refers to. So a replacement never touches the bytes of the file it replaces:

1. The new file is written under a name of its own (``project_artifact_name``
   gives every file a random suffix) and the row is pointed at it in the
   caller's transaction. The previous file stays where it is.
2. Both names are remembered for this thread, the new one before the row
   changes, so a failure at any point still leaves a name to settle.
3. Once the transaction is over (right after it commits, at the end of the
   request, or where a caller rolled a savepoint back and asks for it), every
   remembered name is checked against the rows as stored. A name a stored row
   refers to is kept; any other is deleted. On a commit the previous file goes
   and the new one stays. On a rollback the new one goes and the previous one
   stays. Of several replacements in one transaction only the kept one stays.
4. Work that never reaches step 3 (a worker that is killed, a background job
   whose transaction rolls back and is not settled) leaves files that no row
   refers to. Every settle therefore also sweeps the folders of the projects it
   settled. A file there that no stored row refers to and that is older than
   ``ORPHAN_GRACE`` is deleted. The grace keeps the files of requests still
   running elsewhere, which no stored row refers to yet.

A file is deleted only after the rows as stored have been read and none refers
to it; a stored row's file is never deleted here. Deleting a row (removing a
scan, clearing the workbook, deleting the project) still deletes its file
straight away: see ``rolodex.signals``.

The same lifecycle keeps a file the assessor uploaded (``ProjectDataFile``)
where a request replaces or removes it (review CW-CC-02): the wireless survey
workbooks of a project with a scope. Such a file cannot be made again from
anything stored, so its bytes outlive its row until a commit keeps the change:

* ``stage_source_file`` writes the new file under a name of its own, in the
  project's own folder (``project_source_folder``), and remembers the name
  before the row is saved.
* ``retire_source_file`` deletes the row without deleting the bytes (the
  delete signal leaves this one file alone: ``source_delete_deferred``), and
  writes a record of the file (``RetiredSourceFile``) in the same transaction.

Settling then checks each staged name against the ``ProjectDataFile`` rows as
stored: a rollback deletes the staged file. The retired files are kept by their
records, not by this thread's memory (review CW-CC-02-R1): a rollback takes the
record back with the row, so the file is never deleted; a commit keeps it, and
the settle that follows deletes the file at the record's exact name once no
stored row of any project names it, and then the record. Where that fails (the
storage or the database not reachable), the record stays: a later settle of the
same project tries again, up to ``RETIRE_ATTEMPTS`` times, and
``manage.py retry_retired_uploads`` tries any record, from any process. A file
already gone counts as deleted. The sweep of a project's folder of staged files
deletes only what no stored row of any project names, past the grace; nothing
else is swept, so a file retired from the shared upload folder (one uploaded
before files were staged) is deleted only by its record.

A file's identity is the digest of its bytes, read from the file as it is
retired and kept on its record (review CW-CC-02-R2). Before a delete the file at
the name is read again: another digest (or size) is another file written there
since, and is kept. A file that could not be read as it was retired has no
identity: whatever is found at its name later is kept, and its record stays,
listed by ``retry_retired_uploads`` for someone to check (``--forget`` closes
it, keeping the file). The storage offers no delete that holds only while the
bytes are unchanged (neither ``FileSystemStorage`` nor an S3 bucket without
object versions does), so the digest is read right before the delete, under the
record's lock; a write to the same name between the two is not excluded. Names
are not reused here (uploads get names of their own), which leaves that to a
restore or a hand copy made at that moment.
"""

# Standard Libraries
import hashlib
import logging
import threading
import uuid
from collections import Counter
from datetime import timedelta

# Django Imports
from django.apps import apps
from django.core.files.base import File
from django.db import transaction
from django.db.models import F
from django.utils import timezone

logger = logging.getLogger(__name__)

#: What a remembered name is checked against: the generated files' rows, or the uploaded files' rows.
ARTIFACT = "artifact"
SOURCE = "source"
_MODELS = {ARTIFACT: "ProjectArtifactFile", SOURCE: "ProjectDataFile"}

#: How old a file no stored row refers to must be before a sweep deletes it.
#: No request or background rebuild runs this long, so a younger one may
#: belong to work still in progress.
ORPHAN_GRACE = timedelta(hours=24)
#: Failed attempts a settle makes at a retired file; past them only ``retry_retired_uploads`` tries it.
RETIRE_ATTEMPTS = 10
#: What became of a retired file (``retry_retired``). ``UNVERIFIED``: a file is at the name, and the
#: record has no identity to check it against (the file could not be read as it was retired); it is
#: kept, and so is the record.
DELETED, GONE, KEPT, FAILED, BUSY, UNVERIFIED = "deleted", "gone", "kept", "failed", "busy", "unverified"
#: The record's note for that outcome.
IDENTITY_UNKNOWN = "identity unknown"

_state = threading.local()


def project_artifact_folder(project_id) -> str:
    """The storage folder of a project's generated files; nothing else is written there."""

    return f"project_artifacts/{project_id}"


def project_artifact_name(project_id, artifact_key, extension) -> str:
    """A new storage name for a generated file, never the name of one already written."""

    return f"{project_artifact_folder(project_id)}/{artifact_key}-{uuid.uuid4().hex[:12]}{extension}"


def project_source_folder(project_id) -> str:
    """The storage folder of a project's uploads that are staged here; nothing else is written there."""

    return f"project_data/staged/{project_id}"


def _pending() -> list:
    names = getattr(_state, "names", None)
    if names is None:
        names = _state.names = []
    return names


def _remember(storage, name, project_id, kind=ARTIFACT) -> None:
    if name:
        _pending().append((storage, name, project_id, kind))


def replace_generated_file(artifact_file, filename, handle, *, byte_size) -> None:
    """Point ``artifact_file`` at a new file holding ``handle``'s bytes; the previous file stays in storage.

    Runs in the caller's transaction, which should hold the row locked. The
    previous file is deleted once a commit has kept the change, the new one if
    the change is not kept: see the module.
    """

    storage = artifact_file.file.storage
    previous = artifact_file.file.name or ""
    artifact_file.file.save(filename, File(handle), save=False)
    _remember(storage, artifact_file.file.name, artifact_file.project_id)
    artifact_file.filename = filename
    artifact_file.byte_size = byte_size
    try:
        artifact_file.save(update_fields=["file", "filename", "byte_size", "generated_at"])
    except Exception:
        artifact_file.file.name = previous
        raise
    _remember(storage, previous, artifact_file.project_id)
    settle_when_done()


def stage_source_file(data_file, filename, content) -> None:
    """Write ``content`` as ``data_file``'s file, under a name of its own; the row is the caller's to save.

    The name is remembered before the row is saved, so a failure at any point
    after the bytes are written still leaves it to be settled: a row that is
    never kept leaves no file behind. ``filename`` is the uploaded name; only
    its last part is used.
    """

    storage = data_file.file.storage
    base = str(filename or "").replace("\\", "/").rsplit("/", 1)[-1].strip() or "upload"
    wanted = f"{project_source_folder(data_file.project_id)}/{uuid.uuid4().hex[:12]}/{storage.get_valid_name(base)}"
    name = storage.save(wanted, content, max_length=data_file.file.field.max_length)
    _remember(storage, name, data_file.project_id, SOURCE)
    data_file.file.name = name
    settle_when_done()


def retire_source_file(data_file) -> None:
    """Delete ``data_file``'s row and keep its bytes until the change is kept.

    A record of the file is written in the caller's transaction, before the
    row goes. The file goes once a commit has kept both (``retry_retired``);
    on a rollback the row comes back, the record goes, and the file is still
    there. A file another stored row names is never deleted.
    """

    name = data_file.file.name or ""
    if name:
        _record_retirement(data_file, name)
        _retired_projects().add(data_file.project_id)
    deferred = _deferred()
    deferred.add(name)
    try:
        data_file.delete()
    finally:
        deferred.discard(name)
    settle_when_done()


def file_digest(storage, name) -> str:
    """The SHA-256 digest of the bytes stored at ``name``, read in parts."""

    digest = hashlib.sha256()
    with storage.open(name, "rb") as handle:
        for chunk in handle.chunks():
            digest.update(chunk)
    return digest.hexdigest()


def _record_retirement(data_file, name) -> None:
    """Write the record of a retired file, with its identity read from the file itself (review CW-CC-02-R2)."""

    storage = data_file.file.storage
    byte_size = modified_at = None
    digest = failure = ""
    try:
        byte_size = storage.size(name)
        modified_at = storage.get_modified_time(name)
        digest = file_digest(storage, name)
    except Exception as exc:  # pylint: disable=broad-except
        # Not there now, or a storage that cannot say. Without its digest nothing found at the
        # name later can be shown to be this file: it is never deleted by the record.
        digest, failure = "", type(exc).__name__
    record = apps.get_model("rolodex", "RetiredSourceFile").objects.create(
        project_id=data_file.project_id, name=name, byte_size=byte_size, modified_at=modified_at, sha256=digest
    )
    if failure:
        logger.warning(
            "A retired upload (record %s) could not be read as it was retired (%s), so its file is kept for "
            "checking: run manage.py retry_retired_uploads to list it",
            record.pk,
            failure,
        )


def _retired_projects() -> set:
    projects = getattr(_state, "retired", None)
    if projects is None:
        projects = _state.retired = set()
    return projects


def _deferred() -> set:
    names = getattr(_state, "deferred", None)
    if names is None:
        names = _state.deferred = set()
    return names


def source_delete_deferred(data_file) -> bool:
    """Whether the delete signal leaves ``data_file``'s bytes for settling (``retire_source_file`` is deleting it)."""

    name = getattr(getattr(data_file, "file", None), "name", None)
    return bool(name) and name in _deferred()


def settle_when_done() -> None:
    """Settle the remembered names once the current transaction commits (at once outside one).

    A caller that rolled a savepoint back calls this again: a commit callback
    registered inside that savepoint went with it.
    """

    if _pending() or _retired_projects():
        transaction.on_commit(_settle, robust=True)


def settle() -> None:
    """Settle the remembered names now, unless a transaction is still open.

    For the end of a request and of a background job, where a rollback leaves
    no commit callback to do it.
    """

    if transaction.get_connection().in_atomic_block:
        return
    _settle()


def _stored_names(names, kind=ARTIFACT) -> set:
    model = apps.get_model("rolodex", _MODELS[kind])
    return set(model.objects.filter(file__in=list(names)).values_list("file", flat=True))


def _delete(storage, name) -> None:
    try:
        storage.delete(name)
    except Exception as exc:  # pylint: disable=broad-except
        logger.warning("A generated file no stored row refers to could not be deleted: %s", type(exc).__name__)


def _settle() -> None:
    pending = _pending()
    retired = _retired_projects()
    if not pending and not retired:
        return
    remembered = list(pending)
    del pending[:]
    projects = set(retired)
    retired.clear()
    for kind in (ARTIFACT, SOURCE):
        names = [entry for entry in remembered if entry[3] == kind]
        if names:
            _settle_kind(kind, names)
    if projects:
        retry_retired(projects)
        storage = apps.get_model("rolodex", "ProjectDataFile")._meta.get_field("file").storage
        swept = {project_id for _storage, _name, project_id, kind in remembered if kind == SOURCE}
        for project_id in projects - swept:
            sweep_source_folder(project_id, storage)


def retry_retired(project_ids=None, *, bounded=True, limit=500) -> Counter:
    """Delete the retired files of ``project_ids`` (every project's when ``None``) and their records.

    ``bounded``: leave a record that has failed ``RETIRE_ATTEMPTS`` times
    already, and one with no identity (``retry_retired_uploads`` passes
    ``False``, and takes both). Each record is taken on its own, locked, so
    two settles never work on one. Returns how many records came to each
    outcome. Safe to run any number of times, from any process.
    """

    model = apps.get_model("rolodex", "RetiredSourceFile")
    outcomes: Counter = Counter()
    try:
        records = model.objects.all()
        if project_ids is not None:
            records = records.filter(project_id__in=list(project_ids))
        if bounded:
            records = records.filter(attempts__lt=RETIRE_ATTEMPTS).exclude(sha256="")
        record_ids = list(records.order_by("id").values_list("id", flat=True)[:limit])
    except Exception as exc:  # pylint: disable=broad-except
        logger.error("Retired uploads could not be read; they are tried again later: %s", type(exc).__name__)
        return outcomes
    for record_id in record_ids:
        outcomes[_retire_one(model, record_id)] += 1
    return outcomes


def _retire_one(model, record_id) -> str:
    data_model = apps.get_model("rolodex", "ProjectDataFile")
    storage = data_model._meta.get_field("file").storage
    try:
        with transaction.atomic():
            record = model.objects.select_for_update(skip_locked=True).filter(pk=record_id).first()
            if record is None:
                return BUSY
            outcome = _delete_retired(record, storage)
            if outcome == UNVERIFIED:
                # Kept, file and record: someone checks it (``retry_retired_uploads --forget``).
                model.objects.filter(pk=record.pk).update(
                    last_error=IDENTITY_UNKNOWN, last_attempt_at=timezone.now()
                )
                return outcome
            record.delete()
            return outcome
    except Exception as exc:  # pylint: disable=broad-except
        _note_failure(model, record_id, exc)
        return FAILED


def _referenced(name) -> bool:
    """Whether a stored row of any project names the file."""

    return apps.get_model("rolodex", "ProjectDataFile").objects.filter(file=name).exists()


def _delete_retired(record, storage) -> str:
    if _referenced(record.name):
        # A stored row names the file now (the same file kept by another row): it is that row's.
        return KEPT
    if not storage.exists(record.name):
        return GONE
    if not record.sha256:
        # No identity to check the file against: what is there may have been written since.
        return UNVERIFIED
    if _another_file(record, storage):
        return KEPT
    storage.delete(record.name)
    return DELETED


def _another_file(record, storage) -> bool:
    """Whether the file at the record's name is not the one retired (the name was taken again since).

    By its bytes (review CW-CC-02-R2): another size, else another digest.
    Read right before the delete; see the module notes for what the storage
    cannot rule out.
    """

    if record.byte_size is not None and storage.size(record.name) != record.byte_size:
        return True
    return file_digest(storage, record.name) != record.sha256


def _note_failure(model, record_id, exc) -> None:
    """Count a failed attempt on the record; named by its number and the error's kind only."""

    kind = type(exc).__name__[:100]
    try:
        model.objects.filter(pk=record_id).update(
            attempts=F("attempts") + 1, last_error=kind, last_attempt_at=timezone.now()
        )
        attempts = model.objects.filter(pk=record_id).values_list("attempts", flat=True).first()
    except Exception as note_exc:  # pylint: disable=broad-except
        logger.error(
            "A retired upload (record %s) could not be deleted (%s), nor the attempt counted (%s); "
            "run manage.py retry_retired_uploads once the database and storage are reachable",
            record_id,
            kind,
            type(note_exc).__name__,
        )
        return
    if attempts is not None and attempts >= RETIRE_ATTEMPTS:
        logger.error(
            "A retired upload (record %s) could not be deleted after %s attempts (%s); settles leave it now: "
            "run manage.py retry_retired_uploads once storage is reachable",
            record_id,
            attempts,
            kind,
        )
    else:
        logger.warning(
            "A retired upload (record %s) could not be deleted (attempt %s, %s); a later settle of its project "
            "tries again",
            record_id,
            attempts,
            kind,
        )


def _settle_kind(kind, remembered) -> None:
    try:
        stored = _stored_names({name for _storage, name, _project_id, _kind in remembered}, kind)
    except Exception as exc:  # pylint: disable=broad-except
        # Nothing is deleted that a stored row might refer to; the sweep finds what is left.
        logger.error("Stored files could not be checked against the stored rows: %s", type(exc).__name__)
        return
    folders = {}
    for storage, name, project_id, _kind in remembered:
        folders[project_id] = storage
        if name not in stored:
            _delete(storage, name)
    for project_id, storage in folders.items():
        if kind == SOURCE:
            sweep_source_folder(project_id, storage)
        else:
            sweep_project_folder(project_id, storage)


def sweep_project_folder(project_id, storage, *, now=None) -> None:
    """Delete the files in a project's folder that no stored row refers to and that are older than the grace."""

    folder = project_artifact_folder(project_id)
    try:
        _folders, files = storage.listdir(folder)
    except (FileNotFoundError, NotImplementedError):
        return
    except Exception as exc:  # pylint: disable=broad-except
        logger.warning("A project's generated files could not be listed: %s", type(exc).__name__)
        return
    _sweep([f"{folder}/{name}" for name in files], storage, ARTIFACT, now)


def sweep_source_folder(project_id, storage, *, now=None) -> None:
    """Delete the staged uploads of a project that no stored row refers to and that are older than the grace.

    Each staged file has a folder of its own (``stage_source_file``), so the
    files are one level down. Only this project's staged folder is read.
    """

    folder = project_source_folder(project_id)
    try:
        subfolders, _files = storage.listdir(folder)
    except (FileNotFoundError, NotImplementedError):
        return
    except Exception as exc:  # pylint: disable=broad-except
        logger.warning("A project's staged uploads could not be listed: %s", type(exc).__name__)
        return
    names = []
    for subfolder in subfolders:
        try:
            _inner, files = storage.listdir(f"{folder}/{subfolder}")
        except Exception:  # pylint: disable=broad-except
            continue
        names.extend(f"{folder}/{subfolder}/{name}" for name in files)
    _sweep(names, storage, SOURCE, now)


def _sweep(names, storage, kind, now) -> None:
    if not names:
        return
    try:
        stored = _stored_names(names, kind)
    except Exception as exc:  # pylint: disable=broad-except
        logger.error("Stored files could not be checked against the stored rows: %s", type(exc).__name__)
        return
    cutoff = (now or timezone.now()) - ORPHAN_GRACE
    for name in names:
        if name in stored:
            continue
        try:
            modified = storage.get_modified_time(name)
        except Exception:  # pylint: disable=broad-except
            continue
        if modified > cutoff:
            continue
        _delete(storage, name)
