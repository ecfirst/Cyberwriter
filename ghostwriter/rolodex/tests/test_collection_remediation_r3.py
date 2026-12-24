"""Tests for the fourth review of the collection additions (CW-CC-02-R3, CW-CC-03-R3).

Every value here is made up.
"""

# Standard Libraries
import copy
import hashlib
import importlib
import io
import json
import os
import shutil
import tempfile
import uuid
from datetime import timedelta
from types import SimpleNamespace
from unittest import mock

# Django Imports
from django.apps import apps as django_apps
from django.core.files.base import ContentFile
from django.core.files.storage import FileSystemStorage, default_storage
from django.core.files.uploadedfile import SimpleUploadedFile
from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import Client, SimpleTestCase, TestCase, TransactionTestCase, override_settings
from django.utils import timezone

# Ghostwriter Libraries
from ghostwriter.factories import MgrFactory
from ghostwriter.reporting.views2.report import ReportDetailView
from ghostwriter.rolodex import artifact_storage
from ghostwriter.rolodex.constants import WIRELESS_DATA_FILE_NAME_KEY
from ghostwriter.rolodex.models import Project, ProjectDataFile, RetiredSourceFile
from ghostwriter.rolodex.scoring import wireless_extra
from ghostwriter.rolodex.tests.test_collection_remediation import PASSWORD, logged_in, workbook_url
from ghostwriter.rolodex.tests.test_collection_remediation_r2 import SURVEY_KEYS, delivered_surveys, report_parts
from ghostwriter.rolodex.tests.test_wireless_facilities import ca_project as wireless_project
from ghostwriter.rolodex.tests.test_wireless_facilities import page_rows, survey_bytes
from ghostwriter.rolodex.workbook import WIRELESS_DATA_REQUIREMENT_SLUG

HELD, KEPT, PENDING = RetiredSourceFile.HELD, RetiredSourceFile.KEPT, RetiredSourceFile.PENDING


def temporary_media(test):
    """Point storage at a folder of the test's own, removed after it."""

    media = tempfile.mkdtemp()
    test.addCleanup(shutil.rmtree, media, ignore_errors=True)
    override = override_settings(MEDIA_ROOT=media)
    override.enable()
    test.addCleanup(override.disable)
    test.addCleanup(artifact_storage._state.__dict__.clear)
    return media


def read(name):
    with default_storage.open(name, "rb") as handle:
        return handle.read()


# ---------------------------------------------------------------------------
# CW-CC-02-R3: no cleanup deletes a file its retirement record holds
# ---------------------------------------------------------------------------


class StagedRetirementFixture(TransactionTestCase):
    """HQ's survey staged as every upload now is (real transactions and storage). No tests of its own."""

    def setUp(self):
        self.media = temporary_media(self)
        self.user = MgrFactory(password=PASSWORD)
        self.client_auth = logged_in(self.user)
        self.failing_client = Client(raise_request_exception=False)
        self.assertTrue(self.failing_client.login(username=self.user.username, password=PASSWORD))
        self.project = wireless_project(facilities=2, wifi_sites=2)
        self.url = workbook_url(self.project)
        rows = [{"name": "HQ"}, {"name": "Annex"}]
        response = self.client_auth.post(
            self.url, json.dumps({"areas": {"wireless": {"facilities": rows}}}), content_type="application/json"
        )
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual(self.upload("HQ", open_rows=1).status_code, 200)
        self.first = self.hq_row().file.name
        self.assertTrue(self.first.startswith(artifact_storage.project_source_folder(self.project.pk) + "/"))
        self.first_bytes = read(self.first)

    def upload(self, facility, client=None, **counts):
        data = {"wireless_xlsx": SimpleUploadedFile(f"{facility}.xlsx", survey_bytes(**counts)), "facility": facility}
        return (client or self.client_auth).post(self.url, data)

    def hq_row(self):
        return ProjectDataFile.objects.get(
            project=self.project,
            requirement_slug=WIRELESS_DATA_REQUIREMENT_SLUG,
            requirement_context=wireless_extra.survey_context("HQ"),
        )

    def restart(self):
        """A new process: nothing of the request is remembered."""

        artifact_storage._state.__dict__.clear()

    def write(self, name, content, when):
        path = os.path.join(self.media, name)
        with open(path, "wb") as handle:
            handle.write(content)
        os.utime(path, (when.timestamp(), when.timestamp()))

    def stray(self, filename, content, when, project=None):
        """A file in a project's staged uploads that no row names."""

        folder = artifact_storage.project_source_folder((project or self.project).pk)
        name = default_storage.save(f"{folder}/{uuid.uuid4().hex[:12]}/{filename}", ContentFile(content))
        self.write(name, content, when)
        return name

    def staged_files(self):
        folder = artifact_storage.project_source_folder(self.project.pk)
        names = []
        for subfolder in default_storage.listdir(folder)[0]:
            names.extend(
                f"{folder}/{subfolder}/{name}" for name in default_storage.listdir(f"{folder}/{subfolder}")[1]
            )
        return sorted(names)

    def sweep(self, later=timedelta(0)):
        artifact_storage.sweep_source_folder(self.project.pk, default_storage, now=timezone.now() + later)

    def command(self, *args):
        out = io.StringIO()
        call_command("retry_retired_uploads", *args, stdout=out)
        return out.getvalue()

    @staticmethod
    def days_ago(days=3):
        return timezone.now() - timedelta(days=days)


class StagedRetirementTests(StagedRetirementFixture):
    """HQ's staged survey replaced, and what is found at its name later."""

    def test_a_file_held_for_its_unknown_identity_outlives_later_uploads_and_sweeps(self):
        # Reproduction A: the original's identity could not be read as it was retired.
        with mock.patch.object(FileSystemStorage, "get_modified_time", side_effect=OSError("busy")):
            self.assertEqual(self.upload("HQ", open_rows=0, psk_rows=1).status_code, 200)
        record = RetiredSourceFile.objects.get(name=self.first)
        self.assertEqual(
            (record.sha256, record.state, record.last_error), ("", HELD, artifact_storage.IDENTITY_UNKNOWN)
        )
        other = b"other bytes, restored with a time three days back"
        self.write(self.first, other, self.days_ago())
        self.restart()
        out = self.command()
        self.assertIn("unverified: 1", out)
        self.assertNotIn(os.path.basename(self.first), out)
        self.restart()
        # A later replacement settles the project and sweeps its staged uploads; so does a sweep past the grace.
        self.assertEqual(self.upload("HQ", open_rows=2).status_code, 200)
        self.sweep(later=timedelta(days=2))
        self.assertEqual(read(self.first), other)
        record.refresh_from_db()
        self.assertEqual(record.state, HELD)
        # Kept, once checked: still never swept, never taken by a retry, listed apart.
        self.assertIn("kept: 1", self.command("--keep", str(record.pk)))
        self.restart()
        self.assertEqual(self.upload("HQ", open_rows=3).status_code, 200)
        self.sweep(later=timedelta(days=2))
        self.assertEqual(artifact_storage.retry_retired(), {})
        out = self.command()
        self.assertIn("kept by hand: 1", out)
        self.assertIn("left: 0", out)
        self.assertEqual(read(self.first), other)
        # Released: the one act that gives the file up. The next sweep then deletes it.
        out = self.command("--release", str(record.pk))
        self.assertIn(f"record {record.pk} released: its file is an upload no row names now", out)
        self.assertEqual(read(self.first), other)
        self.sweep()
        self.assertFalse(default_storage.exists(self.first))
        self.assertEqual(self.staged_files(), [self.hq_row().file.name])

    def test_a_different_file_at_a_staged_name_stays_held_after_the_retry(self):
        # Reproduction B: the original's identity is known, and the retry finds other bytes at its name.
        with mock.patch.object(FileSystemStorage, "delete", side_effect=OSError("read only")):
            self.assertEqual(self.upload("HQ", open_rows=0, psk_rows=1).status_code, 200)
        record = RetiredSourceFile.objects.get(name=self.first)
        self.assertEqual((record.state, record.sha256), (PENDING, hashlib.sha256(self.first_bytes).hexdigest()))
        other = b"different bytes at the retired name"
        self.write(self.first, other, self.days_ago())
        self.restart()
        self.assertIn("different: 1", self.command())
        record.refresh_from_db()
        self.assertEqual((record.state, record.last_error), (HELD, artifact_storage.ANOTHER_FILE))
        self.restart()
        self.assertEqual(self.upload("HQ", open_rows=2).status_code, 200)
        self.sweep(later=timedelta(days=2))
        self.assertEqual(artifact_storage.retry_retired(), {})
        self.assertEqual(read(self.first), other)
        self.assertTrue(RetiredSourceFile.objects.filter(pk=record.pk, state=HELD).exists())
        self.assertIn(f"record {record.pk}: held, the file at its name is not the one retired", self.command())

    def test_other_bytes_of_the_same_size_and_time_are_held_by_an_ordinary_settle(self):
        modified = default_storage.get_modified_time(self.first)
        with mock.patch.object(FileSystemStorage, "delete", side_effect=OSError("read only")):
            self.assertEqual(self.upload("HQ", open_rows=0, psk_rows=1).status_code, 200)
        other = bytes(reversed(self.first_bytes))
        self.assertEqual(len(other), len(self.first_bytes))
        self.assertNotEqual(other, self.first_bytes)
        self.write(self.first, other, modified)
        self.restart()
        # The next replacement settles the project: its retry finds another file, and the record outlives it.
        self.assertEqual(self.upload("HQ", open_rows=2).status_code, 200)
        record = RetiredSourceFile.objects.get(name=self.first)
        self.assertEqual((record.state, record.last_error), (HELD, artifact_storage.ANOTHER_FILE))
        self.restart()
        self.assertEqual(self.upload("HQ", open_rows=3).status_code, 200)
        self.sweep(later=timedelta(days=2))
        self.assertEqual(read(self.first), other)

    def test_a_staged_file_known_by_its_bytes_is_deleted_by_the_next_settle(self):
        with mock.patch.object(FileSystemStorage, "delete", side_effect=OSError("read only")):
            self.assertEqual(self.upload("HQ", open_rows=0, psk_rows=1).status_code, 200)
        self.assertTrue(RetiredSourceFile.objects.filter(name=self.first, state=PENDING).exists())
        self.restart()
        self.assertEqual(self.upload("HQ", open_rows=2).status_code, 200)
        self.assertFalse(default_storage.exists(self.first))
        self.assertFalse(RetiredSourceFile.objects.exists())
        self.assertEqual(self.staged_files(), [self.hq_row().file.name])

    def test_a_rollback_keeps_the_staged_original_and_writes_no_record(self):
        with mock.patch.object(Project, "rebuild_data_artifacts", side_effect=RuntimeError("stopped")):
            response = self.upload("HQ", client=self.failing_client, open_rows=0)
        self.assertEqual(response.status_code, 500)
        self.assertFalse(RetiredSourceFile.objects.exists())
        self.assertEqual(self.hq_row().file.name, self.first)
        self.assertEqual(read(self.first), self.first_bytes)
        # The upload the rollback refused left nothing behind.
        self.assertEqual(self.staged_files(), [self.first])

    def test_settling_retires_first_then_sweeps_only_what_nothing_keeps(self):
        other_project = wireless_project()
        orphan = self.stray("abandoned.xlsx", b"abandoned", self.days_ago())
        young = self.stray("in-progress.xlsx", b"in progress", timezone.now())
        held = self.stray("held.xlsx", b"held", self.days_ago())
        RetiredSourceFile.objects.create(project=other_project, name=held, state=HELD, last_error="identity unknown")
        shared = self.stray("shared.xlsx", b"shared", self.days_ago())
        ProjectDataFile.objects.bulk_create([ProjectDataFile(project=other_project, file=shared)])
        theirs = self.stray("theirs.xlsx", b"theirs", self.days_ago(), project=other_project)
        # One settle stages HQ's new survey, retires its old one and sweeps.
        self.assertEqual(self.upload("HQ", open_rows=2).status_code, 200)
        self.assertFalse(default_storage.exists(self.first))
        self.assertFalse(RetiredSourceFile.objects.filter(name=self.first).exists())
        self.assertFalse(default_storage.exists(orphan))
        for kept in (young, held, shared, theirs, self.hq_row().file.name):
            self.assertTrue(default_storage.exists(kept), kept)

    def test_a_sweep_that_cannot_read_the_records_deletes_nothing_until_it_can(self):
        orphan = self.stray("abandoned.xlsx", b"abandoned", self.days_ago())
        held = self.stray("held.xlsx", b"held", self.days_ago())
        RetiredSourceFile.objects.create(project=self.project, name=held, state=HELD, last_error="identity unknown")
        with mock.patch.object(
            artifact_storage, "protected_names", side_effect=RuntimeError("database gone")
        ), mock.patch.object(artifact_storage, "logger") as logger:
            self.sweep()
            self.assertEqual(self.upload("Annex", open_rows=1).status_code, 200)
        self.assertTrue(default_storage.exists(orphan))
        self.assertTrue(default_storage.exists(held))
        self.assertNotIn("abandoned", json.dumps([str(call) for call in logger.mock_calls]))
        # The database back: the abandoned upload goes, the held one stays.
        self.sweep()
        self.assertFalse(default_storage.exists(orphan))
        self.assertTrue(default_storage.exists(held))

    def test_releasing_says_what_is_left_of_each_file(self):
        other_project = wireless_project()
        shared = self.stray("shared.xlsx", b"shared", self.days_ago())
        ProjectDataFile.objects.bulk_create([ProjectDataFile(project=other_project, file=shared)])
        legacy = default_storage.save("project_data/legacy-kept.xlsx", ContentFile(b"legacy"))
        records = [
            RetiredSourceFile.objects.create(project=self.project, name=shared, state=HELD),
            RetiredSourceFile.objects.create(project=self.project, name=f"{self.first}.gone", state=HELD),
            RetiredSourceFile.objects.create(project=self.project, name=legacy, state=KEPT),
        ]
        with self.assertRaises(CommandError):
            self.command("--keep", str(records[0].pk), "--release", str(records[1].pk))
        args = [part for record in records for part in ("--release", str(record.pk))]
        out = self.command(*args)
        self.assertIn(f"record {records[0].pk} released: a stored row names its file", out)
        self.assertIn(f"record {records[1].pk} released: its file is gone", out)
        self.assertIn(f"record {records[2].pk} released: its file stays where it is", out)
        self.assertIn("released: 3", out)
        self.assertFalse(RetiredSourceFile.objects.exists())
        # A file two records hold stays while either does.
        twice = self.stray("twice.xlsx", b"twice", self.days_ago())
        first, second = (
            RetiredSourceFile.objects.create(project=self.project, name=twice, state=HELD) for _record in range(2)
        )
        self.assertIn(
            f"record {first.pk} released: another record still holds", self.command("--release", str(first.pk))
        )
        self.sweep()
        self.assertTrue(default_storage.exists(twice))
        self.assertIn("next sweep of its project deletes it", self.command("--release", str(second.pk)))
        self.sweep()
        self.assertFalse(default_storage.exists(twice))
        self.sweep()
        self.assertTrue(default_storage.exists(shared))
        self.assertTrue(default_storage.exists(legacy))

    def test_records_without_a_digest_are_held_by_the_migration(self):
        undigested = RetiredSourceFile.objects.create(project=self.project, name="project_data/old.xlsx")
        digested = RetiredSourceFile.objects.create(
            project=self.project, name="project_data/new.xlsx", sha256="0" * 64
        )
        migration = importlib.import_module("ghostwriter.rolodex.migrations.0122_retired_source_file_state")
        migration.hold_undigested(django_apps, None)
        undigested.refresh_from_db()
        digested.refresh_from_db()
        self.assertEqual((undigested.state, undigested.last_error), (HELD, artifact_storage.IDENTITY_UNKNOWN))
        self.assertEqual(digested.state, PENDING)


# ---------------------------------------------------------------------------
# CW-CC-03-R3: the single-file key names a file the report takes, or nothing
# ---------------------------------------------------------------------------

LEGACY_NAME = "legacy-unassigned.xlsx"
MARKER = "REMOVED_SCOPED_ALIAS.xlsx"


class LegacyAliasTests(TestCase):
    """Two listed facilities and a survey from before, held for no facility."""

    @classmethod
    def setUpTestData(cls):
        cls.user = MgrFactory(password=PASSWORD)

    def setUp(self):
        temporary_media(self)
        self.client_auth = logged_in(self.user)
        self.project = wireless_project(facilities=2, wifi_sites=2)
        self.url = workbook_url(self.project)
        rows = page_rows(self.project, [{"name": "HQ"}, {"name": "Annex"}])
        self.assertEqual(self.post_json({"areas": {"wireless": {"facilities": rows}}}).status_code, 200)
        self.legacy_bytes = survey_bytes(open_rows=7, psk_rows=0, rogue_rows=0)
        self.legacy = ProjectDataFile(
            project=self.project,
            requirement_slug=WIRELESS_DATA_REQUIREMENT_SLUG,
            requirement_label="Wireless Data",
            requirement_context=wireless_extra.SURVEY_CONTEXT,
            description="",
        )
        # As the upload before facilities stored it, with its name in the single-file key.
        self.legacy.file.save(LEGACY_NAME, ContentFile(self.legacy_bytes))
        artifacts = dict(self.stored().data_artifacts or {}, **{WIRELESS_DATA_FILE_NAME_KEY: LEGACY_NAME})
        Project.objects.filter(pk=self.project.pk).update(data_artifacts=artifacts)

    def post_json(self, payload):
        return self.client_auth.post(self.url, json.dumps(payload), content_type="application/json")

    def stored(self):
        return Project.objects.get(pk=self.project.pk)

    def upload(self, facility, name, content):
        data = {"wireless_xlsx": SimpleUploadedFile(name, content), "facility": facility}
        self.assertEqual(self.client_auth.post(self.url, data).status_code, 200)
        return ProjectDataFile.objects.get(
            project=self.project, requirement_context=wireless_extra.survey_context(facility)
        ).file.name

    def remove(self, facility):
        with self.captureOnCommitCallbacks(execute=True):
            response = self.post_json({"remove_wireless_walkthru": True, "facility": facility})
        self.assertEqual(response.status_code, 200, response.content)
        return response.json()

    def wireless_missing(self):
        missing = ReportDetailView._build_missing_supplemental_files(self.stored())
        return [line for line in missing if line.startswith("Wireless Data file")]

    def assert_alias(self, expected, *absent):
        """The stored key, both reports' keys and the ZIP agree; no name in ``absent`` reaches a report."""

        stored = self.stored().data_artifacts
        self.assertEqual(stored.get(WIRELESS_DATA_FILE_NAME_KEY), expected)
        text, parts = report_parts(self.stored())
        for part in parts:
            self.assertEqual(part["data_artifacts"].get(WIRELESS_DATA_FILE_NAME_KEY), expected)
        for name in absent:
            self.assertNotIn(name, text)
        return delivered_surveys(self.stored())

    def test_removing_the_last_facility_survey_leaves_no_name_of_it(self):
        scoped = self.upload("HQ", MARKER, survey_bytes(open_rows=1, psk_rows=0, rogue_rows=0))
        self.assertEqual(self.stored().data_artifacts[WIRELESS_DATA_FILE_NAME_KEY], MARKER)
        answered = self.remove("HQ")
        self.assertNotIn(MARKER, json.dumps(answered["data_artifacts"]))
        self.assertFalse(set(SURVEY_KEYS[:2]) & set(self.stored().data_artifacts))
        # The scoped file is gone, the survey from before stays and is what the ZIP delivers.
        self.assertFalse(default_storage.exists(scoped))
        self.assertTrue(ProjectDataFile.objects.filter(pk=self.legacy.pk).exists())
        delivered = self.assert_alias(None, MARKER)
        self.assertEqual([content for _name, content in delivered], [self.legacy_bytes])
        self.assertEqual(self.wireless_missing(), [])

    def test_each_facility_survey_removed_in_turn(self):
        self.upload("HQ", "HQ_MARKER.xlsx", survey_bytes(open_rows=1, psk_rows=0, rogue_rows=0))
        annex_bytes = survey_bytes(open_rows=2, psk_rows=0, rogue_rows=0)
        self.upload("Annex", "ANNEX_MARKER.xlsx", annex_bytes)
        self.assertEqual(self.stored().data_artifacts[WIRELESS_DATA_FILE_NAME_KEY], "HQ_MARKER.xlsx")
        self.remove("HQ")
        delivered = self.assert_alias("ANNEX_MARKER.xlsx", "HQ_MARKER.xlsx")
        self.assertEqual([content for _name, content in delivered], [annex_bytes, self.legacy_bytes])
        self.remove("Annex")
        delivered = self.assert_alias(None, "HQ_MARKER.xlsx", "ANNEX_MARKER.xlsx")
        self.assertEqual([content for _name, content in delivered], [self.legacy_bytes])

    def test_a_survey_from_before_keeps_its_own_name(self):
        before = copy.deepcopy(self.stored().data_artifacts)
        delivered = self.assert_alias(LEGACY_NAME)
        self.assertEqual([content for _name, content in delivered], [self.legacy_bytes])
        self.assertEqual(self.stored().data_artifacts, before)
        self.stored().rebuild_data_artifacts(changed_file_ids=set())
        self.assertEqual(self.stored().data_artifacts[WIRELESS_DATA_FILE_NAME_KEY], LEGACY_NAME)
        self.assertEqual(self.wireless_missing(), [])

    def test_a_stale_name_stored_without_a_map_is_withheld_then_dropped(self):
        artifacts = dict(self.stored().data_artifacts, **{WIRELESS_DATA_FILE_NAME_KEY: MARKER})
        Project.objects.filter(pk=self.project.pk).update(data_artifacts=artifacts)
        text, parts = report_parts(self.stored())
        self.assertNotIn(MARKER, text)
        for part in parts:
            self.assertNotIn(WIRELESS_DATA_FILE_NAME_KEY, part["data_artifacts"])
        # A read changes nothing stored; the next rebuild drops the name.
        self.assertEqual(self.stored().data_artifacts, artifacts)
        self.stored().rebuild_data_artifacts(changed_file_ids=set())
        self.assertNotIn(WIRELESS_DATA_FILE_NAME_KEY, self.stored().data_artifacts)
        self.assertEqual([content for _name, content in delivered_surveys(self.stored())], [self.legacy_bytes])

    def test_with_no_survey_held_no_name_is_reported(self):
        ProjectDataFile.objects.filter(pk=self.legacy.pk).delete()
        artifacts = dict(self.stored().data_artifacts, **{WIRELESS_DATA_FILE_NAME_KEY: MARKER})
        Project.objects.filter(pk=self.project.pk).update(data_artifacts=artifacts)
        text, _parts = report_parts(self.stored())
        self.assertNotIn(MARKER, text)
        self.assertEqual(delivered_surveys(self.stored()), [])
        self.assertEqual(self.wireless_missing(), ["Wireless Data file for HQ", "Wireless Data file for Annex"])

    def test_a_facilitys_file_without_an_entry_is_no_survey_from_before(self):
        ProjectDataFile.objects.filter(pk=self.legacy.pk).delete()
        scoped = ProjectDataFile(
            project=self.project,
            requirement_slug=WIRELESS_DATA_REQUIREMENT_SLUG,
            requirement_context=wireless_extra.survey_context("Annex"),
            description="",
        )
        scoped.file.save("ANNEX_ONLY.xlsx", ContentFile(survey_bytes()))
        artifacts = dict(self.stored().data_artifacts, **{WIRELESS_DATA_FILE_NAME_KEY: "ANNEX_ONLY.xlsx"})
        Project.objects.filter(pk=self.project.pk).update(data_artifacts=artifacts)
        text, _parts = report_parts(self.stored())
        self.assertNotIn("ANNEX_ONLY", text)
        self.assertEqual(delivered_surveys(self.stored()), [])
        self.assertEqual(self.wireless_missing(), ["Wireless Data file for HQ", "Wireless Data file for Annex"])


class StoredNameTests(SimpleTestCase):
    """The single-file key against the name storage gave the one file from before (reviews CW-CC-03-R3, -R4)."""

    def setUp(self):
        self.storage = FileSystemStorage(location=tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.storage.location, ignore_errors=True)
        self.field = ProjectDataFile._meta.get_field("file")

    def stored(self, uploaded, pk=1):
        """Store ``uploaded`` as an upload before facilities was stored."""

        name = self.storage.save(
            self.field.generate_filename(None, uploaded), ContentFile(b"x"), max_length=self.field.max_length
        )
        file = SimpleNamespace(name=name, storage=self.storage, field=self.field)
        return SimpleNamespace(pk=pk, requirement_context=wireless_extra.SURVEY_CONTEXT, file=file)

    @staticmethod
    def alias(name, files):
        return wireless_extra.unassigned_alias({WIRELESS_DATA_FILE_NAME_KEY: name}, files)

    def test_the_exact_stored_name_of_the_one_file_from_before_is_kept(self):
        self.assertEqual(self.alias("survey.xlsx", [self.stored("survey.xlsx")]), "survey.xlsx")
        # An uploaded name that ends like a name storage gave is still its own name.
        literal = self.stored("SURVEY_Ab3dE9z.xlsx")
        self.assertEqual(literal.file.name, "project_data/SURVEY_Ab3dE9z.xlsx")
        self.assertEqual(self.alias("SURVEY_Ab3dE9z.xlsx", [literal]), "SURVEY_Ab3dE9z.xlsx")

    def test_a_name_only_like_the_stored_one_is_withheld(self):
        # The removed survey's name beside a file from before whose own name ends in seven letters.
        self.assertIsNone(self.alias("SURVEY.xlsx", [self.stored("SURVEY_Ab3dE9z.xlsx")]))
        # The name was taken, so storage added letters: what was uploaded cannot be told from what is stored.
        self.stored("taken.xlsx")
        renamed = self.stored("taken.xlsx")
        self.assertNotEqual(renamed.file.name, "project_data/taken.xlsx")
        self.assertIsNone(self.alias("taken.xlsx", [renamed]))
        # Cleaned, and cut short to fit.
        self.assertIsNone(self.alias("My Survey (1).xlsx", [self.stored("My Survey (1).xlsx")]))
        long_name = "w" * 250 + ".xlsx"
        cut = self.stored(long_name)
        self.assertLessEqual(len(cut.file.name), self.field.max_length)
        self.assertIsNone(self.alias(long_name, [cut]))
        for name in (MARKER, "", None):
            with self.subTest(name=name):
                self.assertIsNone(self.alias(name, [self.stored("legacy.xlsx")]))

    def test_with_two_files_from_before_or_a_survey_per_facility_no_name_is_kept(self):
        first, second = self.stored("first.xlsx", pk=1), self.stored("second.xlsx", pk=2)
        self.assertIsNone(self.alias("first.xlsx", [first, second]))
        artifacts = {
            WIRELESS_DATA_FILE_NAME_KEY: "first.xlsx",
            wireless_extra.SURVEY_KEY: {"hq": {"facility": "HQ", "file_name": "first.xlsx", "data_file_id": 9}},
        }
        self.assertIsNone(wireless_extra.unassigned_alias(artifacts, [first]))
