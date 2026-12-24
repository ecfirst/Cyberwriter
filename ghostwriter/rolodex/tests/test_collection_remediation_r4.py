"""Tests for the fifth review of the collection additions (CW-CC-02-R4, CW-CC-03-R4).

Every value here is made up.
"""

# Standard Libraries
import copy
import hashlib
import json
import threading
from datetime import timedelta
from unittest import mock

# Django Imports
from django.core.files.base import ContentFile
from django.core.files.storage import FileSystemStorage, default_storage
from django.core.files.uploadedfile import SimpleUploadedFile
from django.db import connection, transaction
from django.test import TestCase

# Ghostwriter Libraries
from ghostwriter.factories import MgrFactory
from ghostwriter.rolodex import artifact_storage
from ghostwriter.rolodex.constants import WIRELESS_DATA_FILE_NAME_KEY
from ghostwriter.rolodex.models import Project, ProjectDataFile, RetiredSourceFile
from ghostwriter.rolodex.scoring import wireless_extra
from ghostwriter.rolodex.tests.test_collection_remediation import PASSWORD, logged_in, workbook_url
from ghostwriter.rolodex.tests.test_collection_remediation_r2 import delivered_surveys, report_parts
from ghostwriter.rolodex.tests.test_collection_remediation_r3 import StagedRetirementFixture, read, temporary_media
from ghostwriter.rolodex.tests.test_wireless_facilities import ca_project as wireless_project
from ghostwriter.rolodex.tests.test_wireless_facilities import page_rows, survey_bytes
from ghostwriter.rolodex.workbook import WIRELESS_DATA_REQUIREMENT_SLUG

HELD, KEPT, PENDING = RetiredSourceFile.HELD, RetiredSourceFile.KEPT, RetiredSourceFile.PENDING


# ---------------------------------------------------------------------------
# CW-CC-02-R4: the records of one name decide together
# ---------------------------------------------------------------------------


class SharedNameRetirementTests(StagedRetirementFixture):
    """HQ's staged survey, also named by a row of a second project."""

    def share(self):
        """A second project whose HQ survey row names HQ's file here."""

        other = wireless_project(facilities=1, wifi_sites=1)
        rows = page_rows(other, [{"name": "HQ"}])
        response = self.client_auth.post(
            workbook_url(other),
            json.dumps({"areas": {"wireless": {"facilities": rows}}}),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 200, response.content)
        ProjectDataFile.objects.bulk_create(
            [
                ProjectDataFile(
                    project=other,
                    file=self.first,
                    requirement_slug=WIRELESS_DATA_REQUIREMENT_SLUG,
                    requirement_context=wireless_extra.survey_context("HQ"),
                )
            ]
        )
        return other

    def replace(self, project, **counts):
        data = {"wireless_xlsx": SimpleUploadedFile("HQ.xlsx", survey_bytes(**counts)), "facility": "HQ"}
        response = self.client_auth.post(workbook_url(project), data)
        self.assertEqual(response.status_code, 200, response.content)
        return ProjectDataFile.objects.get(
            project=project, requirement_context=wireless_extra.survey_context("HQ")
        ).file.name

    def record(self, name, project, state=PENDING, content=None):
        digest = hashlib.sha256(content).hexdigest() if content is not None else ""
        return RetiredSourceFile.objects.create(project=project, name=name, state=state, sha256=digest)

    def test_a_kept_record_outlives_another_projects_retirement_of_the_same_file(self):
        other = self.share()
        with mock.patch.object(FileSystemStorage, "get_modified_time", side_effect=OSError("busy")):
            self.replace(self.project, open_rows=0, psk_rows=1)
        kept = RetiredSourceFile.objects.get(name=self.first)
        self.assertEqual(kept.state, HELD)
        self.assertIn(f"record {kept.pk} kept: its file stays", self.command("--keep", str(kept.pk)))
        # The second project replaces its survey: its record knows the file by its bytes, and is blocked.
        replacement = self.replace(other, open_rows=4)
        theirs = RetiredSourceFile.objects.get(name=self.first, project=other)
        self.assertEqual(theirs.sha256, hashlib.sha256(self.first_bytes).hexdigest())
        self.assertEqual((theirs.state, theirs.last_error), (PENDING, artifact_storage.HELD_BY_ANOTHER))
        self.assertEqual(read(self.first), self.first_bytes)
        kept.refresh_from_db()
        self.assertEqual(kept.state, KEPT)
        self.assertTrue(default_storage.exists(replacement))
        # An explicit retry, a restart, the sweeps past the grace and another retirement change nothing.
        self.restart()
        out = self.command()
        self.assertIn("blocked: 1", out)
        self.assertIn(f"record {theirs.pk}: blocked", out)
        self.assertIn(f"record {kept.pk}: kept by hand, its file is there", out)
        self.restart()
        self.sweep(later=timedelta(days=2))
        artifact_storage.sweep_source_folder(other.pk, default_storage, now=artifact_storage.timezone.now())
        self.replace(other, open_rows=5)
        self.assertEqual(read(self.first), self.first_bytes)
        self.assertEqual(
            set(RetiredSourceFile.objects.values_list("pk", "state")), {(kept.pk, KEPT), (theirs.pk, PENDING)}
        )
        # Released, the keep gives way to the record that knows the file: it is deleted by its bytes.
        out = self.command("--release", str(kept.pk))
        self.assertIn(f"record {kept.pk} released: another record is still to settle its file", out)
        self.assertTrue(default_storage.exists(self.first))
        self.assertIn("deleted: 1", self.command())
        self.assertFalse(default_storage.exists(self.first))
        self.assertFalse(RetiredSourceFile.objects.exists())

    def test_a_held_or_kept_record_blocks_a_pending_one_in_either_order(self):
        other = wireless_project()
        content = b"one file named by two projects"
        name = self.stray("shared.xlsx", content, self.days_ago())
        for blocking in (KEPT, HELD):
            for pending_first in (True, False):
                with self.subTest(blocking=blocking, pending_first=pending_first):
                    if pending_first:
                        pending = self.record(name, other, content=content)
                        self.record(name, self.project, state=blocking)
                    else:
                        self.record(name, self.project, state=blocking)
                        pending = self.record(name, other, content=content)
                    self.assertEqual(artifact_storage.retry_retired(), {artifact_storage.BLOCKED: 1})
                    self.assertIn("blocked: 1", self.command())
                    self.sweep(later=timedelta(days=2))
                    self.assertEqual(read(name), content)
                    pending.refresh_from_db()
                    self.assertEqual((pending.state, pending.last_error), (PENDING, artifact_storage.HELD_BY_ANOTHER))
                    RetiredSourceFile.objects.all().delete()

    def test_a_lookup_of_the_names_records_that_fails_deletes_nothing(self):
        content = b"retired once"
        name = self.stray("retired.xlsx", content, self.days_ago())
        record = self.record(name, self.project, content=content)
        with mock.patch.object(artifact_storage, "_lock_name", side_effect=RuntimeError("database gone")):
            with mock.patch.object(artifact_storage, "logger"):
                self.assertEqual(artifact_storage.retry_retired(), {artifact_storage.FAILED: 1})
        self.assertEqual(read(name), content)
        record.refresh_from_db()
        self.assertEqual((record.attempts, record.last_error), (1, "RuntimeError"))
        self.assertEqual(artifact_storage.retry_retired(), {artifact_storage.DELETED: 1})
        self.assertFalse(default_storage.exists(name))

    def test_pending_records_of_one_file_settle_it_without_holding_each_other(self):
        other = wireless_project()
        content = b"retired by two projects"
        name = self.stray("twice.xlsx", content, self.days_ago())
        self.record(name, self.project, content=content)
        self.record(name, other, content=content)
        self.assertEqual(artifact_storage.retry_retired(), {artifact_storage.DELETED: 1, artifact_storage.GONE: 1})
        self.assertFalse(default_storage.exists(name))
        self.assertFalse(RetiredSourceFile.objects.exists())

    def test_two_projects_replacing_one_file_delete_it_once_neither_names_it(self):
        other = self.share()
        self.replace(self.project, open_rows=0)
        # The other project's row still names it: it is that row's, and this record closes.
        self.assertEqual(read(self.first), self.first_bytes)
        self.assertFalse(RetiredSourceFile.objects.exists())
        self.replace(other, open_rows=4)
        self.assertFalse(default_storage.exists(self.first))
        self.assertFalse(RetiredSourceFile.objects.exists())

    def test_a_retry_while_another_process_holds_a_record_of_the_name_is_busy(self):
        other = wireless_project()
        content = b"locked elsewhere"
        name = self.stray("locked.xlsx", content, self.days_ago())
        elsewhere = self.record(name, self.project, content=content)
        mine = self.record(name, other, content=content)
        locked, finish = threading.Event(), threading.Event()

        def hold():
            try:
                with transaction.atomic():
                    list(RetiredSourceFile.objects.select_for_update().filter(pk=elsewhere.pk))
                    locked.set()
                    finish.wait(30)
            finally:
                connection.close()

        worker = threading.Thread(target=hold)
        worker.start()
        try:
            self.assertTrue(locked.wait(30))
            self.assertEqual(artifact_storage.retry_retired([other.pk]), {artifact_storage.BUSY: 1})
            self.assertEqual(read(name), content)
        finally:
            finish.set()
            worker.join(30)
        self.assertTrue(RetiredSourceFile.objects.filter(pk=mine.pk).exists())
        self.assertEqual(artifact_storage.retry_retired([other.pk]), {artifact_storage.DELETED: 1})
        self.assertFalse(default_storage.exists(name))

    def test_releasing_one_of_two_holds_keeps_the_file(self):
        name = self.stray("held-twice.xlsx", b"held twice", self.days_ago())
        kept = self.record(name, self.project, state=KEPT)
        held = self.record(name, self.project, state=HELD)
        self.assertIn(
            f"record {kept.pk} released: another record still holds", self.command("--release", str(kept.pk))
        )
        self.sweep()
        self.assertIn("unverified: 1", self.command())
        self.assertTrue(default_storage.exists(name))
        self.assertIn("next sweep of its project deletes it", self.command("--release", str(held.pk)))
        self.sweep()
        self.assertFalse(default_storage.exists(name))

    def test_keeping_a_file_already_gone_says_so(self):
        record = self.record(f"{self.first}.gone", self.project, state=HELD)
        out = self.command("--keep", str(record.pk))
        self.assertIn(f"record {record.pk} kept: its file is gone already", out)
        self.assertIn(f"record {record.pk}: kept by hand, its file is gone", self.command())


# ---------------------------------------------------------------------------
# CW-CC-03-R4: a name that only looks like the stored one is no name of it
# ---------------------------------------------------------------------------

LITERAL = "SURVEY_Ab3dE9z.xlsx"
SCOPED = "SURVEY.xlsx"


class LiteralSuffixAliasTests(TestCase):
    """Two listed facilities, and a survey from before whose own uploaded name ends in seven letters."""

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
        self.legacy = self.from_before(LITERAL, self.legacy_bytes)
        self.assertEqual(self.legacy.file.name, f"project_data/{LITERAL}")
        self.set_alias(LITERAL)

    def from_before(self, name, content):
        data_file = ProjectDataFile(
            project=self.project,
            requirement_slug=WIRELESS_DATA_REQUIREMENT_SLUG,
            requirement_label="Wireless Data",
            requirement_context=wireless_extra.SURVEY_CONTEXT,
            description="",
        )
        data_file.file.save(name, ContentFile(content))
        return data_file

    def post_json(self, payload):
        return self.client_auth.post(self.url, json.dumps(payload), content_type="application/json")

    def stored(self):
        return Project.objects.get(pk=self.project.pk)

    def set_alias(self, name):
        artifacts = dict(self.stored().data_artifacts or {}, **{WIRELESS_DATA_FILE_NAME_KEY: name})
        Project.objects.filter(pk=self.project.pk).update(data_artifacts=artifacts)
        return artifacts

    def reported_aliases(self, *absent):
        text, parts = report_parts(self.stored())
        for name in absent:
            self.assertNotIn(name, text)
        return [part["data_artifacts"].get(WIRELESS_DATA_FILE_NAME_KEY) for part in parts]

    def rebuild(self):
        self.stored().rebuild_data_artifacts(changed_file_ids=set())
        return self.stored().data_artifacts.get(WIRELESS_DATA_FILE_NAME_KEY)

    def test_removing_the_last_facility_survey_drops_its_name(self):
        data = {"wireless_xlsx": SimpleUploadedFile(SCOPED, survey_bytes(open_rows=1)), "facility": "HQ"}
        self.assertEqual(self.client_auth.post(self.url, data).status_code, 200)
        self.assertEqual(self.stored().data_artifacts[WIRELESS_DATA_FILE_NAME_KEY], SCOPED)
        with self.captureOnCommitCallbacks(execute=True):
            response = self.post_json({"remove_wireless_walkthru": True, "facility": "HQ"})
        self.assertEqual(response.status_code, 200, response.content)
        self.assertNotIn(WIRELESS_DATA_FILE_NAME_KEY, self.stored().data_artifacts)
        self.assertEqual(self.reported_aliases(f'"{SCOPED}"'), [None, None])
        self.assertIsNone(self.rebuild())
        self.assertEqual([content for _name, content in delivered_surveys(self.stored())], [self.legacy_bytes])

    def test_a_facility_survey_of_the_legacy_files_exact_name_is_dropped_too(self):
        # The same name, uploaded for HQ: the key was worked out from HQ's entry, and goes with it.
        data = {"wireless_xlsx": SimpleUploadedFile(LITERAL, survey_bytes(open_rows=1)), "facility": "HQ"}
        self.assertEqual(self.client_auth.post(self.url, data).status_code, 200)
        with self.captureOnCommitCallbacks(execute=True):
            self.assertEqual(self.post_json({"remove_wireless_walkthru": True, "facility": "HQ"}).status_code, 200)
        self.assertNotIn(WIRELESS_DATA_FILE_NAME_KEY, self.stored().data_artifacts)
        self.assertEqual(self.reported_aliases(), [None, None])
        self.assertEqual([content for _name, content in delivered_surveys(self.stored())], [self.legacy_bytes])

    def test_a_stale_name_stored_without_a_map_is_withheld_then_dropped(self):
        artifacts = self.set_alias(SCOPED)
        self.assertEqual(self.reported_aliases(f'"{SCOPED}"'), [None, None])
        self.assertEqual(self.stored().data_artifacts, artifacts)
        self.assertIsNone(self.rebuild())
        self.assertEqual([content for _name, content in delivered_surveys(self.stored())], [self.legacy_bytes])

    def test_the_legacy_files_own_exact_name_is_kept(self):
        before = copy.deepcopy(self.stored().data_artifacts)
        self.assertEqual(self.reported_aliases(), [LITERAL, LITERAL])
        self.assertEqual(self.stored().data_artifacts, before)
        self.assertEqual(self.rebuild(), LITERAL)

    def test_a_name_storage_changed_is_withheld_and_the_file_still_delivered(self):
        ProjectDataFile.objects.filter(pk=self.legacy.pk).delete()
        default_storage.save("project_data/taken.xlsx", ContentFile(b"another file"))
        renamed = self.from_before("taken.xlsx", self.legacy_bytes)
        self.assertNotEqual(renamed.file.name, "project_data/taken.xlsx")
        self.set_alias("taken.xlsx")
        self.assertEqual(self.reported_aliases(), [None, None])
        self.assertEqual([content for _name, content in delivered_surveys(self.stored())], [self.legacy_bytes])

    def test_with_two_files_from_before_the_name_names_neither(self):
        second = survey_bytes(open_rows=3, psk_rows=0, rogue_rows=0)
        self.from_before("second.xlsx", second)
        self.assertEqual(self.reported_aliases(), [None, None])
        self.assertIsNone(self.rebuild())
        delivered = [content for _name, content in delivered_surveys(self.stored())]
        self.assertEqual(delivered, [self.legacy_bytes, second])
