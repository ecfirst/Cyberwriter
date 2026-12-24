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
deletes only what no stored row of any project names and no record holds, past
the grace; nothing else is swept, so a file retired from the shared upload
folder (one uploaded before files were staged) is deleted only by its record.

A file's identity is the digest of its bytes, read from the file as it is
retired and kept on its record (review CW-CC-02-R2). Before a delete the file at
the name is read again: another digest (or size) is another file written there
since. A file that could not be read as it was retired has no identity: nothing
found at its name later can be shown to be it. Either way the file is kept and
the record stays, ``held`` (review CW-CC-02-R3), and is listed by
``retry_retired_uploads`` for someone to check.

A record is the one owner of the file at its name, in every state: settling a
staged name and sweeping a staged folder both leave a name a record holds
(``protected_names``, read with the rows; where either cannot be read, nothing
is deleted). Where several records hold one name (rows of two projects named
the same file), they decide together (review CW-CC-02-R4): a record deletes
the file only while no other record for the name is held or kept, and leaves
it otherwise (``BLOCKED``), to delete it once that hold is released. A retry
locks every record for the name without waiting (it is busy while another
process holds one); a keep or a release locks them all in the same order. A
record written for the name while a retry decides is looked for again right
before the delete, which then waits for the next retry; one committed between
that look and the delete is not seen (the database locks no row that is not
yet written).

So the file of a held record is never deleted as an abandoned upload, nor by
another record, and neither is one someone checked and kept
(``retry_retired_uploads --keep``, which keeps the record for that). Only
``retry_retired_uploads --release`` gives a file up: it drops the record, and
once no other record holds the name, a file in a project's staged folder is
an upload no row names, which the next sweep of that project deletes once it
is past the grace. Retired files are settled before the folders are swept.

The storage offers no delete that holds only while the bytes are unchanged
(neither ``FileSystemStorage`` nor an S3 bucket without object versions does),
so the digest is read right before the delete, under the record's lock; a write
to the same name between the two is not excluded. Names are not reused here
(uploads get names of their own), which leaves that to a restore or a hand copy
made at that moment.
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
#: What became of a retired file (``retry_retired``). ``IN_USE``: a stored row names the file now,
#: and it is that row's; the record goes. ``UNVERIFIED``: a file is at the name, and the record has
#: no identity to check it against (the file could not be read as it was retired). ``DIFFERENT``: the
#: file at the name is not the one retired (another was written there since). Both of those keep the
#: file, and the record stays, held (review CW-CC-02-R3).
DELETED, GONE, IN_USE, FAILED, BUSY = "deleted", "gone", "in use", "failed", "busy"
UNVERIFIED, DIFFERENT = "unverified", "different"
#: ``BLOCKED``: another record for the same name is held or kept, so this one leaves the file
#: (review CW-CC-02-R4). It stays as it was, and deletes the file once nothing holds it.
BLOCKED = "blocked"
#: The held record's note for each.
IDENTITY_UNKNOWN = "identity unknown"
ANOTHER_FILE = "another file"
#: The note of a record another record's hold keeps from its file.
HELD_BY_ANOTHER = "held by another record"
_HELD_NOTES = {UNVERIFIED: IDENTITY_UNKNOWN, DIFFERENT: ANOTHER_FILE}
#: Where staged uploads are kept: the only uploads a sweep reads (``project_source_folder``).
STAGED_PREFIX = "project_data/staged/"

_state = threading.local()


def project_artifact_folder(project_id) -> str:
    """The storage folder of a project's generated files; nothing else is written there."""

    return f"project_artifacts/{project_id}"


def project_artifact_name(project_id, artifact_key, extension) -> str:
    """A new storage name for a generated file, never the name of one already written."""

    return f"{project_artifact_folder(project_id)}/{artifact_key}-{uuid.uuid4().hex[:12]}{extension}"


def project_source_folder(project_id) -> str:
    """The storage folder of a project's uploads that are staged here; nothing else is written there."""

    return f"{STAGED_PREFIX}{project_id}"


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
        # name later can be shown to be this file: it is never deleted by the record, and the
        # record is held from the start, which keeps every cleanup from the file.
        digest, failure = "", type(exc).__name__
    model = apps.get_model("rolodex", "RetiredSourceFile")
    record = model.objects.create(
        project_id=data_file.project_id,
        name=name,
        byte_size=byte_size,
        modified_at=modified_at,
        sha256=digest,
        state=model.HELD if failure else model.PENDING,
        last_error=IDENTITY_UNKNOWN if failure else "",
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
    folders = {}
    for kind in (ARTIFACT, SOURCE):
        names = [entry for entry in remembered if entry[3] == kind]
        if names:
            folders.update(_settle_kind(kind, names))
    if projects:
        # The retired files first, each by its record: the sweep then finds each one deleted,
        # or still held by its record (review CW-CC-02-R3).
        retry_retired(projects)
        storage = apps.get_model("rolodex", "ProjectDataFile")._meta.get_field("file").storage
        for project_id in projects:
            folders.setdefault((SOURCE, project_id), storage)
    for (kind, project_id), storage in folders.items():
        if kind == SOURCE:
            sweep_source_folder(project_id, storage)
        else:
            sweep_project_folder(project_id, storage)


def retry_retired(project_ids=None, *, bounded=True, limit=500) -> Counter:
    """Delete the retired files of ``project_ids`` (every project's when ``None``) and their records.

    ``bounded``: take only pending records that have failed fewer than
    ``RETIRE_ATTEMPTS`` times (``retry_retired_uploads`` passes ``False``,
    and takes the held ones too). A record someone kept is never taken. Each
    record is taken on its own, locked, so two settles never work on one.
    Returns how many records came to each outcome. Safe to run any number of
    times, from any process.
    """

    model = apps.get_model("rolodex", "RetiredSourceFile")
    outcomes: Counter = Counter()
    try:
        records = model.objects.filter(state__in=[model.PENDING, model.HELD])
        if project_ids is not None:
            records = records.filter(project_id__in=list(project_ids))
        if bounded:
            records = records.filter(state=model.PENDING, attempts__lt=RETIRE_ATTEMPTS).exclude(sha256="")
        record_ids = list(records.order_by("id").values_list("id", flat=True)[:limit])
    except Exception as exc:  # pylint: disable=broad-except
        logger.error("Retired uploads could not be read; they are tried again later: %s", type(exc).__name__)
        return outcomes
    for record_id in record_ids:
        outcomes[_retire_one(model, record_id)] += 1
    return outcomes


def _lock_name(model, record_id):
    """Every record for the record's name, locked, or ``None`` while another process holds one of them.

    The records of one name decide together whether its file goes (review
    CW-CC-02-R4): a retry takes them all, in one order, without waiting, so
    two retries never wait on each other, and a keep or a release (which
    wait, in the same order) is never decided past.
    """

    name = model.objects.filter(pk=record_id).values_list("name", flat=True).first()
    if name is None:
        return None
    group = list(model.objects.select_for_update(skip_locked=True).filter(name=name).order_by("id"))
    if len(group) != model.objects.filter(name=name).count():
        return None
    return group


def _retire_one(model, record_id) -> str:
    data_model = apps.get_model("rolodex", "ProjectDataFile")
    storage = data_model._meta.get_field("file").storage
    try:
        with transaction.atomic():
            group = _lock_name(model, record_id) or []
            record = next((member for member in group if member.pk == record_id), None)
            if record is None or record.state not in (model.PENDING, model.HELD):
                return BUSY
            outcome = _delete_retired(record, storage, [member for member in group if member.pk != record_id])
            if outcome == BUSY:
                return outcome
            if outcome == BLOCKED:
                # Left as it was: the other record's hold decides, and this one settles once it is released.
                # A held record keeps its own note: its hold is the stricter decision.
                note = HELD_BY_ANOTHER if record.state == model.PENDING else record.last_error
                model.objects.filter(pk=record.pk).update(last_error=note, last_attempt_at=timezone.now())
                return outcome
            if outcome in _HELD_NOTES:
                # Kept, file and record, held: no cleanup takes the file while the record stands,
                # and someone checks it (``retry_retired_uploads --keep`` or ``--release``).
                model.objects.filter(pk=record.pk).update(
                    state=model.HELD, last_error=_HELD_NOTES[outcome], last_attempt_at=timezone.now()
                )
                if record.state != model.HELD:
                    logger.warning(
                        "A retired upload (record %s) is kept for checking (%s): run manage.py "
                        "retry_retired_uploads to list it",
                        record.pk,
                        _HELD_NOTES[outcome],
                    )
                return outcome
            record.delete()
            return outcome
    except Exception as exc:  # pylint: disable=broad-except
        _note_failure(model, record_id, exc)
        return FAILED


#: What a released record leaves of its file (``release_retired``).
LEFT_GONE, LEFT_IN_USE, LEFT_TO_SWEEP, LEFT_IN_PLACE = "gone", "in use", "swept later", "left in place"
LEFT_HELD, LEFT_PENDING = "still held", "still pending"


def source_storage():
    """The storage uploaded files (``ProjectDataFile``) are kept in."""

    return apps.get_model("rolodex", "ProjectDataFile")._meta.get_field("file").storage


def _lock_records_of(model, record_ids) -> list:
    """The records for the names of ``record_ids``, every one of them, locked in one order (waits)."""

    names = set(model.objects.filter(pk__in=list(record_ids)).values_list("name", flat=True))
    return list(model.objects.select_for_update().filter(name__in=names).order_by("id"))


def keep_retired(record_ids) -> list:
    """Mark the records ``record_ids`` kept: someone checked each file and it stays (``--keep``).

    The record stays, for that: while it exists no cleanup deletes the file
    at its name, nor another record for the name (review CW-CC-02-R4), and no
    retry takes it. Taken with every record for the name locked, so a retry
    is never decided past it. Returns ``(record number, whether its file is
    there)`` pairs: a file already gone is said to be.
    """

    model = apps.get_model("rolodex", "RetiredSourceFile")
    storage = apps.get_model("rolodex", "ProjectDataFile")._meta.get_field("file").storage
    wanted = set(record_ids)
    kept = []
    with transaction.atomic():
        for record in _lock_records_of(model, wanted):
            if record.pk not in wanted:
                continue
            model.objects.filter(pk=record.pk).update(state=model.KEPT, last_attempt_at=timezone.now())
            kept.append((record.pk, storage.exists(record.name)))
    return kept


def release_retired(record_ids) -> list:
    """Drop the records ``record_ids``, and say what each leaves of its file (``--release``).

    The one action that gives a held or kept file up, and only by dropping
    its record: nothing is deleted here, and every other record for the name
    stands (review CW-CC-02-R4). A file a stored row names stays that row's
    (``LEFT_IN_USE``); one another record holds or keeps stays that record's
    (``LEFT_HELD``); one another record is still to settle goes when that
    record shows it is the file it retired (``LEFT_PENDING``); one in a
    project's staged uploads is then an upload no row names, which the next
    sweep of that project deletes once it is past the grace
    (``LEFT_TO_SWEEP``); one elsewhere, the shared upload folder, is never
    swept (``LEFT_IN_PLACE``). Returns ``(record number, what is left)`` pairs.
    """

    model = apps.get_model("rolodex", "RetiredSourceFile")
    storage = apps.get_model("rolodex", "ProjectDataFile")._meta.get_field("file").storage
    wanted = set(record_ids)
    released = []
    with transaction.atomic():
        for record in _lock_records_of(model, wanted):
            if record.pk not in wanted:
                continue
            record_id, name = record.pk, record.name
            record.delete()
            others = set(model.objects.filter(name=name).values_list("state", flat=True))
            if _referenced(name):
                left = LEFT_IN_USE
            elif others & {model.HELD, model.KEPT}:
                left = LEFT_HELD
            elif others:
                left = LEFT_PENDING
            elif not storage.exists(name):
                left = LEFT_GONE
            elif name.startswith(STAGED_PREFIX):
                left = LEFT_TO_SWEEP
            else:
                left = LEFT_IN_PLACE
            released.append((record_id, left))
    return released


def _referenced(name) -> bool:
    """Whether a stored row of any project names the file."""

    return apps.get_model("rolodex", "ProjectDataFile").objects.filter(file=name).exists()


def protected_names(names) -> set:
    """The names among ``names`` that a retirement record holds, in any state, of any project (review CW-CC-02-R3).

    Such a file is its record's: deleted by the record once it is shown to
    be the file retired, else kept. No other cleanup deletes it.
    """

    model = apps.get_model("rolodex", "RetiredSourceFile")
    return set(model.objects.filter(name__in=list(names)).values_list("name", flat=True))


def _delete_retired(record, storage, others=()) -> str:
    """Settle one record; ``others``: the other records for its name, locked with it."""

    if _referenced(record.name):
        # A stored row names the file now (the same file kept by another row): it is that row's.
        return IN_USE
    if not storage.exists(record.name):
        return GONE
    if not record.sha256:
        # No identity to check the file against: what is there may have been written since.
        return UNVERIFIED
    model = type(record)
    if any(other.state in (model.HELD, model.KEPT) for other in others):
        # Another record holds the file, kept by someone or held for checking: the stricter
        # decision stands until it is released (review CW-CC-02-R4).
        return BLOCKED
    if _another_file(record, storage):
        return DIFFERENT
    if model.objects.filter(name=record.name).exclude(pk__in=[record.pk, *(other.pk for other in others)]).exists():
        # A record for the name was written since they were locked: the next retry decides with it.
        return BUSY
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


def _kept_names(names, kind) -> set:
    """The names a stored row refers to, and for uploads also those a retirement record holds."""

    kept = _stored_names(names, kind)
    if kind == SOURCE:
        kept |= protected_names(names)
    return kept


def _settle_kind(kind, remembered) -> dict:
    """Delete the remembered names nothing keeps; returns the folders to sweep, by kind and project."""

    try:
        kept = _kept_names({name for _storage, name, _project_id, _kind in remembered}, kind)
    except Exception as exc:  # pylint: disable=broad-except
        # Nothing is deleted that a stored row or a record might keep; a later sweep finds what is left.
        logger.error("Stored files could not be checked against the stored rows: %s", type(exc).__name__)
        return {}
    folders = {}
    for storage, name, project_id, _kind in remembered:
        folders[(kind, project_id)] = storage
        if name not in kept:
            _delete(storage, name)
    return folders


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
    """Delete the staged uploads of a project that nothing keeps and that are older than the grace.

    Each staged file has a folder of its own (``stage_source_file``), so the
    files are one level down. Only this project's staged folder is read. A
    file a stored row of any project names is kept, and so is one a
    retirement record holds, in any state (review CW-CC-02-R3).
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
        kept = _kept_names(names, kind)
    except Exception as exc:  # pylint: disable=broad-except
        # Nothing is swept that might be kept; the next sweep tries again.
        logger.error("Stored files could not be checked against the stored rows: %s", type(exc).__name__)
        return
    cutoff = (now or timezone.now()) - ORPHAN_GRACE
    for name in names:
        if name in kept:
            continue
        try:
            modified = storage.get_modified_time(name)
        except Exception:  # pylint: disable=broad-except
            continue
        if modified > cutoff:
            continue
        _delete(storage, name)
