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
* ``retire_source_file`` deletes the row and remembers its name, without
  deleting the bytes: the delete signal leaves this one file alone
  (``source_delete_deferred``).

Settling then checks each name against the ``ProjectDataFile`` rows as stored.
A rollback brings the old row back and keeps its file, and deletes the staged
one; a commit deletes the retired file. The sweep of a project's folder of such
files deletes only what no stored row of any project names, past the grace.
"""

# Standard Libraries
import logging
import threading
import uuid
from datetime import timedelta

# Django Imports
from django.apps import apps
from django.core.files.base import File
from django.db import transaction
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

    The file goes once a commit has kept the deletion; on a rollback the row
    comes back and its file is still there. A file another stored row names
    is never deleted.
    """

    name = data_file.file.name or ""
    if name:
        _remember(data_file.file.storage, name, data_file.project_id, SOURCE)
    deferred = _deferred()
    deferred.add(name)
    try:
        data_file.delete()
    finally:
        deferred.discard(name)
    settle_when_done()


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

    if _pending():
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
    if not pending:
        return
    remembered = list(pending)
    del pending[:]
    for kind in (ARTIFACT, SOURCE):
        names = [entry for entry in remembered if entry[3] == kind]
        if names:
            _settle_kind(kind, names)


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
