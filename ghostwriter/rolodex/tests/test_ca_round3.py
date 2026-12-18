"""Regression tests for the third review: what was left of CW-02 and CW-03."""

# Standard Libraries
import json
import os
import threading
from datetime import date
from unittest import mock

# Django Imports
from django.core.exceptions import ValidationError
from django.core.files.uploadedfile import SimpleUploadedFile
from django.db import connection
from django.test import Client, TestCase, TransactionTestCase
from django.test.utils import CaptureQueriesContext
from django.urls import reverse

# Ghostwriter Libraries
from ghostwriter.factories import (
    ClientFactory,
    GenerateMockProject,
    ProjectFactory,
    UserFactory,
)
from ghostwriter.rolodex import data_parsers, tasks
from ghostwriter.rolodex.constants import (
    FIREWALL_AUDITS_KEY,
    FIREWALL_PARSE_ERROR_KEY,
    FIREWALL_POLICY_CHANGED_KEY,
    FIREWALL_SOURCE_KEY,
)
from ghostwriter.rolodex.forms_project import ProjectForm
from ghostwriter.rolodex.models import (
    FirewallArtifactsError,
    Project,
    ProjectDataFile,
)
from ghostwriter.rolodex.tests.ca_helpers import (
    apply_scope,
    ca_type,
    store_unchecked,
)
from ghostwriter.rolodex.tests.test_ca_followup import (
    ALL_AUDITS,
    PASSWORD,
    TWO_AUDITS,
    attach_firewall,
    ca_project,
    complexity,
    tier,
)
from ghostwriter.rolodex.tests.test_ca_remediation import (
    NIPPER_REPORT_ROOT,
    answers_for,
    record_for,
    scope_for,
)

EMPTY_REPORT = b"<report><sections></sections></report>"
MALFORMED_REPORT = b"<report><sections>"


def stored_state(project):
    return Project.objects.filter(pk=project.pk).values_list("project_type_id", "ca_scope").get()


def replace_in_place(data_file, content, seconds=10):
    """Write other content under the same upload record, as a later version of the file."""

    path = data_file.file.path
    with open(path, "wb") as handle:
        handle.write(content)
    stamp = os.path.getmtime(path) + seconds
    os.utime(path, (stamp, stamp))


# ---------------------------------------------------------------------------
# CW-02: what is checked is the row a save leaves, not the object in memory
# ---------------------------------------------------------------------------


class EffectivePersistedStateTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.ca = ca_type()
        cls.gold = tier("Gold")
        cls.platinum = tier("Platinum")
        cls.client_obj = ClientFactory()
        cls.user = UserFactory(username="analyst.two")

    def refused(self, action, text="saved together"):
        with self.assertRaises(ValidationError) as raised:
            action()
        self.assertIn(text, " ".join(raised.exception.messages))

    def converted_in_memory(self):
        """A stored tier project, changed in memory to the new type with a valid scope."""

        project = ProjectFactory(project_type=self.gold)
        before = stored_state(project)
        project.project_type = self.ca
        project.apply_ca_scope({"form": answers_for("Hybrid", "express")})
        return project, before

    def test_saving_only_the_type_of_a_full_conversion_is_refused(self):
        for name in ("project_type", "project_type_id"):
            with self.subTest(field=name):
                project, before = self.converted_in_memory()
                self.refused(lambda: project.save(update_fields=[name]))
                self.refused(lambda: project.save(update_fields=[name, "codename", "scoping"]))
                # Never the new type with no scope.
                self.assertEqual(stored_state(project), before)
                self.assertEqual(before, (self.gold.pk, None))

    def test_saving_only_the_scope_of_a_full_conversion_is_refused(self):
        project, before = self.converted_in_memory()
        self.refused(lambda: project.save(update_fields=["ca_scope"]))
        self.refused(lambda: project.save(update_fields=["ca_scope", "scoping"]))
        self.assertEqual(stored_state(project), before)

    def test_the_other_direction_is_refused_too(self):
        for fields in (["project_type"], ["project_type_id"], ["ca_scope"]):
            with self.subTest(fields=fields):
                project = ca_project("express")
                before = stored_state(project)
                project.project_type = self.gold
                project.apply_ca_scope(None)
                self.refused(lambda: project.save(update_fields=fields))
                # Never a tier type still holding the scope, or the new type without one.
                self.assertEqual(stored_state(project), before)

    def test_both_fields_in_one_save_convert_either_way(self):
        for name in ("project_type", "project_type_id"):
            with self.subTest(field=name):
                project, _ = self.converted_in_memory()
                project.save(update_fields=[name, "ca_scope", "scoping"])
                state = stored_state(project)
                self.assertEqual(state[0], self.ca.pk)
                self.assertEqual(state[1]["resolved"], scope_for("Hybrid", "express")["resolved"])
                project.project_type = self.platinum
                project.apply_ca_scope(None)
                project.save(update_fields=[name, "ca_scope"])
                self.assertEqual(stored_state(project), (self.platinum.pk, None))
        project, _ = self.converted_in_memory()
        project.save()
        self.assertEqual(stored_state(project)[0], self.ca.pk)

    def test_an_ordinary_change_of_scope_or_tier_is_one_field(self):
        project = ca_project("express")
        project.apply_ca_scope({"form": answers_for("On-Premises", "comprehensive")})
        project.save(update_fields=["ca_scope", "scoping"])
        self.assertEqual(stored_state(project)[1]["depth"], "comprehensive")
        legacy = ProjectFactory(project_type=self.gold)
        legacy.project_type = self.platinum
        legacy.save(update_fields=["project_type"])
        self.assertEqual(stored_state(legacy), (self.platinum.pk, None))

    def test_a_field_that_was_not_loaded_is_not_taken_as_written(self):
        project = ProjectFactory(project_type=self.gold)
        partial = Project.objects.defer("ca_scope").get(pk=project.pk)
        partial.project_type = self.ca
        # Django leaves the deferred scope out of this save: only the type would be written.
        self.refused(partial.save)
        self.assertEqual(stored_state(project), (self.gold.pk, None))

        scoped = ca_project("express")
        before = stored_state(scoped)
        partial = Project.objects.defer("project_type").get(pk=scoped.pk)
        partial.ca_scope = None
        self.refused(partial.save)
        self.assertEqual(stored_state(scoped), before)
        # With nothing protected changed, such an instance saves as ever.
        partial = Project.objects.only("codename").get(pk=scoped.pk)
        partial.codename = "DEFERRED"
        partial.save()
        self.assertEqual(stored_state(scoped), before)

    def test_historical_records_are_not_a_way_in(self):
        # The new type with no scope, from before one was required.
        bare = store_unchecked(ProjectFactory(project_type=self.gold), project_type_id=self.ca.pk)
        bare.codename = "EDITED"
        bare.save()
        bare.save(update_fields=["codename", "project_type"])
        self.assertEqual(stored_state(bare), (self.ca.pk, None))
        # A tier project left holding a scope cannot become the new type by its type alone...
        left = store_unchecked(ProjectFactory(project_type=self.gold), ca_scope=record_for())
        left.codename = "EDITED"
        left.save(update_fields=["codename"])
        left.project_type = self.ca
        self.refused(lambda: left.save(update_fields=["project_type"]))
        self.assertEqual(stored_state(left)[0], self.gold.pk)
        # ...only with its scope, checked, in the same save.
        left.save(update_fields=["project_type", "ca_scope"])
        self.assertEqual(stored_state(left)[1]["resolved"], scope_for()["resolved"])

    def test_a_scope_changed_in_place_after_it_was_checked_is_checked_again(self):
        project = ProjectFactory(project_type=self.gold)
        apply_scope(project, {"form": answers_for("On-Premises", "comprehensive")})
        project.ca_scope["resolved"]["item_ids"] = []
        project.ca_scope["resolved"]["scoping"] = {}
        project.ca_scope["adjustments"] = {
            "fw-rules": {"state": "removed", "reason": "Client asked", "by": "ciso@client", "at": "2020-01-01T00:00:00Z"}
        }
        project.save()
        stored = stored_state(project)[1]
        expected = scope_for("On-Premises", "comprehensive", adjustments={
            "fw-rules": {"state": "removed", "reason": "Client asked"}
        })["resolved"]
        self.assertEqual(stored["resolved"], expected)
        self.assertEqual(stored["adjustments"]["fw-rules"]["by"], "")

        invalid = ProjectFactory(project_type=self.gold)
        apply_scope(invalid, {"form": answers_for("On-Premises", "express")})
        invalid.ca_scope["depth"] = "invalid"
        invalid.ca_scope["users"] = 0
        with self.assertRaises(ValidationError):
            invalid.save()
        self.assertEqual(stored_state(invalid), (self.gold.pk, None))

    def test_a_form_scope_changed_in_place_before_saving_is_checked_again(self):
        form = ProjectForm(
            data={
                "start_date": date(2026, 12, 1), "end_date": date(2026, 12, 20), "project_type": self.ca.pk,
                "client": self.client_obj.pk, "codename": "FORM", "note": "", "timezone": "America/Chicago",
                "ca_scope": json.dumps({"form": answers_for("On-Premises", "express")}),
            },
            user=self.user,
        )
        self.assertTrue(form.is_valid(), form.errors)
        form.instance.ca_scope["resolved"]["item_ids"] = ["fw-rules"]
        project = form.save()
        self.assertEqual(stored_state(project)[1]["resolved"], scope_for("On-Premises", "express")["resolved"])

    def test_the_stored_values_are_read_under_a_lock_in_the_saves_transaction(self):
        project = ca_project("express")
        project.apply_ca_scope({"form": answers_for("On-Premises", "comprehensive")})
        with CaptureQueriesContext(connection) as queries:
            project.save(update_fields=["ca_scope"])
        statements = [query["sql"] for query in queries.captured_queries]
        locked = [index for index, sql in enumerate(statements) if "FOR UPDATE" in sql]
        written = [index for index, sql in enumerate(statements) if sql.startswith("UPDATE")]
        self.assertEqual(len(locked), 1)
        self.assertIn('"ca_scope"', statements[locked[0]])
        self.assertLess(locked[0], written[0])
        # Nothing is locked for a save that writes neither field.
        with CaptureQueriesContext(connection) as queries:
            project.save(update_fields=["codename"])
        self.assertFalse([q for q in queries.captured_queries if "FOR UPDATE" in q["sql"]])


class ConcurrentProtectedWriteTests(TransactionTestCase):
    """Two saves that would each pass against the stored row cannot both be written."""

    def test_a_partial_save_waits_for_a_conversion_and_is_checked_against_it(self):
        gold = tier("Gold")
        project = ProjectFactory(project_type=gold)
        converting = Project.objects.get(pk=project.pk)
        clearing = Project.objects.get(pk=project.pk)
        apply_scope(converting, {"form": answers_for("Hybrid", "express")})

        writing = threading.Event()
        release = threading.Event()
        outcome = {}
        real_write = Project._save_refreshing_risks  # pylint: disable=protected-access

        def slow_write(instance, *args, **kwargs):
            if instance is converting:
                # The conversion has passed its check and holds the row.
                writing.set()
                release.wait(10)
            return real_write(instance, *args, **kwargs)

        def convert():
            try:
                converting.save()
            finally:
                connection.close()

        def clear_scope():
            writing.wait(10)
            try:
                # Loaded as a tier project with no scope: writing "no scope"
                # matches the row as this copy read it, and nothing else.
                clearing.save(update_fields=["ca_scope"])
                outcome["saved"] = True
            except ValidationError as exc:
                outcome["refused"] = exc
            finally:
                outcome["released_first"] = release.is_set()
                connection.close()

        with mock.patch.object(Project, "_save_refreshing_risks", slow_write):
            first = threading.Thread(target=convert)
            second = threading.Thread(target=clear_scope)
            first.start()
            second.start()
            self.assertTrue(writing.wait(10))
            # Long enough for the second save to reach the locked row and wait there.
            second.join(1.0)
            self.assertTrue(second.is_alive(), "the partial save did not wait for the row")
            release.set()
            first.join(10)
            second.join(10)

        self.assertTrue(outcome["released_first"])
        self.assertNotIn("saved", outcome)
        self.assertIn("refused", outcome)
        state = stored_state(project)
        self.assertEqual(state[0], ca_type().pk)
        self.assertEqual(state[1]["resolved"], scope_for("Hybrid", "express")["resolved"])


# ---------------------------------------------------------------------------
# CW-03: current means read from this version of the upload, under these audits
# ---------------------------------------------------------------------------


class UploadVersionTests(TestCase):
    def setUp(self):
        self.project = ProjectFactory(project_type=tier("Gold"))
        self.data_file = attach_firewall(self.project)

    def test_a_version_is_the_same_changed_or_unknown(self):
        state = data_parsers.data_file_version_state
        version = data_parsers.data_file_version(self.data_file)
        self.assertTrue(version["modified"].endswith("+00:00"))
        self.assertEqual(version["size"], len(NIPPER_REPORT_ROOT))
        self.assertNotIn("sha256", version)
        self.assertEqual(state(self.data_file, version), "same")
        for nothing in (None, "x", {}, {"file_id": self.data_file.pk}, {"modified": None, "size": 5}):
            self.assertEqual(state(self.data_file, nothing), "unknown")
        # The same instant written in another zone is the same version.
        self.assertEqual(
            state(self.data_file, {"modified": version["modified"].replace("+00:00", "Z").replace("Z", "+00:00")}),
            "same",
        )
        replace_in_place(self.data_file, EMPTY_REPORT)
        self.assertEqual(state(self.data_file, version), "changed")
        # Other content at the time recorded: the size gives it away.
        later = data_parsers.data_file_version(self.data_file)
        self.assertEqual(state(self.data_file, dict(later, size=later["size"] + 1)), "changed")
        self.data_file.file.storage.delete(self.data_file.file.name)
        self.assertEqual(state(self.data_file, later), "unknown")
        self.assertFalse(data_parsers.data_file_matches_version(self.data_file, later))

    def test_storage_that_reports_no_times_is_compared_by_content(self):
        storage = self.data_file.file.storage
        with mock.patch.object(storage, "get_modified_time", side_effect=NotImplementedError):
            version = data_parsers.data_file_version(self.data_file)
            self.assertIsNone(version["modified"])
            self.assertEqual(len(version["sha256"]), 64)
            self.assertEqual(data_parsers.data_file_version_state(self.data_file, version), "same")
            # End to end: read, recorded by content, current, then replaced.
            self.project.rebuild_data_artifacts()
            self.project.refresh_from_db()
            self.assertEqual(self.project.data_artifacts[FIREWALL_SOURCE_KEY]["sha256"], version["sha256"])
            self.assertFalse(self.project.firewall_artifacts_stale)
            replace_in_place(self.data_file, EMPTY_REPORT)
            self.assertEqual(data_parsers.data_file_version_state(self.data_file, version), "changed")
            self.assertTrue(self.project.firewall_artifacts_stale)
            self.assertTrue(self.project.refresh_stale_firewall_artifacts())
            self.assertFalse(self.project.firewall_artifacts_stale)
            # A time recorded where none can be read now: only content could tell, and none was kept.
            self.assertEqual(
                data_parsers.data_file_version_state(self.data_file, {"modified": "2026-12-01T00:00:00+00:00"}),
                "unknown",
            )


class SourceFreshnessTests(TestCase):
    def rebuilt(self, project, xml=NIPPER_REPORT_ROOT):
        attach_firewall(project, xml)
        project.rebuild_data_artifacts()
        project.refresh_from_db()
        return project

    def cap_types(self, project):
        entries = ((project.cap or {}).get("firewall") or {}).get("firewall_cap_map") or []
        return sorted({entry.get("type") for entry in entries})

    def test_a_report_replaced_under_the_same_record_is_noticed(self):
        for project in (self.rebuilt(ca_project("comprehensive")), self.rebuilt(ProjectFactory(project_type=tier("Titanium")))):
            with self.subTest(scoped=project.is_ca_model):
                data_file = project.data_files.get()
                source = dict(project.data_artifacts[FIREWALL_SOURCE_KEY])
                self.assertEqual(source["file_id"], data_file.pk)
                self.assertEqual(source["size"], len(NIPPER_REPORT_ROOT))
                self.assertFalse(project.firewall_artifacts_stale)
                self.assertTrue(project.data_artifacts["firewall_findings"])

                replace_in_place(data_file, EMPTY_REPORT)
                # Same record, same audits: only the version says the findings are not this report's.
                self.assertEqual(project.firewall_data_file_ids(), {data_file.pk})
                self.assertEqual(project.data_artifacts[FIREWALL_AUDITS_KEY], project.effective_firewall_audits)
                self.assertTrue(project.firewall_artifacts_stale)
                self.assertTrue(Project.objects.get(pk=project.pk).firewall_artifacts_stale)

                self.assertTrue(project.refresh_stale_firewall_artifacts())
                fresh = Project.objects.get(pk=project.pk)
                self.assertEqual(fresh.data_artifacts["firewall_findings"], [])
                self.assertEqual(self.cap_types(fresh), [])
                self.assertNotEqual(fresh.data_artifacts[FIREWALL_SOURCE_KEY]["modified"], source["modified"])
                self.assertEqual(fresh.data_artifacts[FIREWALL_SOURCE_KEY]["size"], len(EMPTY_REPORT))
                self.assertFalse(fresh.firewall_artifacts_stale)

    def test_a_replacement_that_cannot_be_read_leaves_nothing_current(self):
        project = self.rebuilt(ca_project("express"))
        replace_in_place(project.data_files.get(), MALFORMED_REPORT)
        self.assertTrue(project.firewall_artifacts_stale)
        with self.assertRaises(FirewallArtifactsError):
            project.refresh_stale_firewall_artifacts()
        self.assertTrue(Project.objects.get(pk=project.pk).firewall_artifacts_stale)

    def test_results_that_do_not_name_their_upload_are_not_current(self):
        project = self.rebuilt(ca_project("express"))
        for source in (None, "x", {}, {"file_id": project.data_files.get().pk}, {"modified": "2026-12-01T00:00:00+00:00"}):
            with self.subTest(source=source):
                artifacts = dict(project.data_artifacts)
                artifacts.pop(FIREWALL_SOURCE_KEY)
                if source is not None:
                    artifacts[FIREWALL_SOURCE_KEY] = source
                unnamed = store_unchecked(Project.objects.get(pk=project.pk), data_artifacts=artifacts)
                self.assertEqual(unnamed.data_artifacts[FIREWALL_AUDITS_KEY], unnamed.effective_firewall_audits)
                self.assertTrue(unnamed.firewall_artifacts_stale)
        self.assertTrue(unnamed.refresh_stale_firewall_artifacts())
        self.assertFalse(Project.objects.get(pk=project.pk).firewall_artifacts_stale)

    def test_a_build_overtaken_by_a_new_upload_does_not_mark_itself_current(self):
        project = self.rebuilt(ca_project("express"))
        data_file = project.data_files.get()
        real_parse = data_parsers.parse_nipper_firewall_report

        def overtaken(file_obj, *args, **kwargs):
            findings = real_parse(file_obj, *args, **kwargs)
            # While this build was reading, the upload was replaced.
            replace_in_place(data_file, EMPTY_REPORT)
            return findings

        data_parsers._process_local_file_parse_cache.clear()  # pylint: disable=protected-access
        with mock.patch("ghostwriter.rolodex.data_parsers.parse_nipper_firewall_report", side_effect=overtaken):
            project.rebuild_data_artifacts(changed_file_ids={data_file.pk})
        stored = Project.objects.get(pk=project.pk)
        # What it wrote says which version it read, so it shows as out of date.
        self.assertTrue(stored.data_artifacts["firewall_findings"])
        self.assertEqual(stored.data_artifacts[FIREWALL_SOURCE_KEY]["size"], len(NIPPER_REPORT_ROOT))
        self.assertTrue(stored.firewall_artifacts_stale)
        self.assertTrue(stored.refresh_stale_firewall_artifacts())
        self.assertEqual(Project.objects.get(pk=project.pk).data_artifacts["firewall_findings"], [])

    def test_a_build_overtaken_by_a_change_of_scope_does_not_mark_itself_current(self):
        project = self.rebuilt(ca_project("comprehensive"))
        slow_copy = Project.objects.get(pk=project.pk)
        apply_scope(project, {"form": answers_for("On-Premises", "express")})
        project.save()
        # A build that started under the old scope finishes after the change.
        slow_copy.rebuild_data_artifacts(changed_file_ids=slow_copy.firewall_data_file_ids())
        stored = Project.objects.get(pk=project.pk)
        self.assertEqual(stored.ca_depth, "express")
        self.assertEqual(stored.data_artifacts[FIREWALL_AUDITS_KEY], ALL_AUDITS)
        self.assertTrue(stored.firewall_artifacts_stale)
        self.assertTrue(stored.refresh_stale_firewall_artifacts())
        self.assertEqual(complexity(Project.objects.get(pk=project.pk)), [])


class HistoricalTierResultsTests(TestCase):
    """Results from before the audits were recorded, on a project whose type then changes."""

    def historical(self, name="Gold"):
        project = ProjectFactory(project_type=tier(name))
        attach_firewall(project)
        project.rebuild_data_artifacts()
        project.refresh_from_db()
        artifacts = dict(project.data_artifacts)
        artifacts.pop(FIREWALL_AUDITS_KEY)
        artifacts.pop(FIREWALL_SOURCE_KEY)
        return store_unchecked(project, data_artifacts=artifacts)

    def artifacts(self, project):
        return Project.objects.filter(pk=project.pk).values_list("data_artifacts", flat=True).get()

    def test_unchanged_they_are_left_alone(self):
        project = self.historical()
        project.codename = "EDITED"
        project.save()
        project.save(update_fields=["codename", "project_type"])
        self.assertNotIn(FIREWALL_POLICY_CHANGED_KEY, self.artifacts(project))
        self.assertFalse(Project.objects.get(pk=project.pk).firewall_artifacts_stale)

    def test_a_type_that_reads_other_audits_makes_them_out_of_date(self):
        for fields in (None, ["project_type"]):
            with self.subTest(update_fields=fields):
                project = self.historical("Gold")
                self.assertEqual(complexity(project), [])
                project.project_type = tier("Platinum")
                project.save(update_fields=fields)
                stored = self.artifacts(project)
                self.assertEqual(
                    stored[FIREWALL_POLICY_CHANGED_KEY], {"previous_audits": TWO_AUDITS, "audits": ALL_AUDITS}
                )
                # Nothing is written in as if the old results had been checked.
                self.assertNotIn(FIREWALL_AUDITS_KEY, stored)
                self.assertNotIn(FIREWALL_SOURCE_KEY, stored)
                self.assertTrue(project.firewall_artifacts_stale)
                fresh = Project.objects.get(pk=project.pk)
                self.assertTrue(fresh.firewall_artifacts_stale)
                self.assertTrue(fresh.refresh_stale_firewall_artifacts())
                rebuilt = Project.objects.get(pk=project.pk)
                self.assertEqual(len(complexity(rebuilt)), 1)
                self.assertEqual(rebuilt.data_artifacts[FIREWALL_AUDITS_KEY], ALL_AUDITS)
                self.assertNotIn(FIREWALL_POLICY_CHANGED_KEY, rebuilt.data_artifacts)
                self.assertFalse(rebuilt.firewall_artifacts_stale)

    def test_a_type_that_reads_the_same_audits_changes_nothing(self):
        project = self.historical("Gold")
        project.project_type = tier("CloudFirst")
        project.save()
        self.assertNotIn(FIREWALL_POLICY_CHANGED_KEY, self.artifacts(project))
        self.assertFalse(Project.objects.get(pk=project.pk).firewall_artifacts_stale)

    def test_going_back_to_the_first_type_clears_the_note(self):
        project = self.historical("Gold")
        project.project_type = tier("Platinum")
        project.save()
        project.project_type = tier("Silver")
        project.save()
        self.assertEqual(self.artifacts(project)[FIREWALL_POLICY_CHANGED_KEY]["previous_audits"], TWO_AUDITS)
        project.project_type = tier("Gold")
        project.save()
        self.assertNotIn(FIREWALL_POLICY_CHANGED_KEY, self.artifacts(project))
        self.assertFalse(Project.objects.get(pk=project.pk).firewall_artifacts_stale)

    def test_without_the_evidence_they_are_blocked_not_trusted(self):
        project = self.historical("Gold")
        data_file = project.data_files.get()
        data_file.file.storage.delete(data_file.file.name)
        # Unchanged, the historical exception still holds.
        self.assertFalse(Project.objects.get(pk=project.pk).firewall_artifacts_stale)
        project.project_type = tier("Platinum")
        project.save()
        fresh = Project.objects.get(pk=project.pk)
        self.assertTrue(fresh.firewall_artifacts_stale)
        with self.assertRaises(FirewallArtifactsError):
            fresh.refresh_stale_firewall_artifacts()
        self.assertTrue(Project.objects.get(pk=project.pk).firewall_artifacts_stale)

    def test_recorded_results_need_no_note(self):
        project = ProjectFactory(project_type=tier("Gold"))
        attach_firewall(project)
        project.rebuild_data_artifacts()
        project.refresh_from_db()
        project.project_type = tier("Platinum")
        project.save()
        self.assertNotIn(FIREWALL_POLICY_CHANGED_KEY, self.artifacts(project))
        self.assertTrue(project.firewall_artifacts_stale)

    def test_a_project_with_no_firewall_results_gets_no_note(self):
        project = ProjectFactory(project_type=tier("Gold"))
        project.project_type = tier("Platinum")
        project.save()
        self.assertNotIn(FIREWALL_POLICY_CHANGED_KEY, self.artifacts(project) or {})

    def test_a_new_upload_waiting_to_be_read_makes_them_out_of_date(self):
        project = self.historical("Gold")
        self.assertFalse(project.firewall_artifacts_stale)
        artifacts = dict(project.data_artifacts)
        artifacts["processing_uploads"] = {"firewall_xml": {"started": "2026-12-17T00:00:00+00:00", "filename": "f.xml"}}
        project = store_unchecked(project, data_artifacts=artifacts)
        self.assertTrue(project.firewall_artifacts_stale)
        # Another upload waiting says nothing about the firewall results.
        artifacts["processing_uploads"] = {"internal_nexpose_xml": {"started": "x", "filename": "n.xml"}}
        self.assertFalse(store_unchecked(project, data_artifacts=artifacts).firewall_artifacts_stale)


class QueuedUploadTests(TestCase):
    """The firewall upload view, its background task, and a report asked for in between."""

    @classmethod
    def setUpTestData(cls):
        cls.org, cls.project, cls.report = GenerateMockProject()
        cls.manager = UserFactory(password=PASSWORD, role="manager")

    def setUp(self):
        self.client_mgr = Client()
        self.assertTrue(self.client_mgr.login(username=self.manager.username, password=PASSWORD))
        project = Project.objects.get(pk=self.project.pk)
        apply_scope(project, {"form": answers_for("On-Premises", "express")})
        project.save()
        # The first upload, through the view and its task, as a user makes it.
        result, _ = self.run_task(self.upload(NIPPER_REPORT_ROOT))
        self.assertEqual(result["status"], "success")
        self.assertEqual(project.data_files.count(), 1)
        self.assertFalse(Project.objects.get(pk=project.pk).firewall_artifacts_stale)

    def upload(self, content):
        with mock.patch("ghostwriter.rolodex.views.async_task", return_value="task-1") as queued:
            response = self.client_mgr.post(
                reverse("rolodex:project_workbook_data_update", kwargs={"pk": self.project.pk}),
                {"firewall_xml": SimpleUploadedFile("firewall_xml.xml", content, content_type="application/xml"),
                 "area_key": "firewall"},
            )
        self.assertEqual(response.status_code, 202, response.content[:300])
        return queued.call_args.kwargs

    def run_task(self, queued):
        with mock.patch.object(tasks, "_notify_user") as notify:
            result = tasks.process_project_data_upload(
                project_id=queued["project_id"], data_file_id=queued["data_file_id"],
                upload_field=queued["upload_field"], area_key=queued["area_key"], username=queued["username"],
            )
        return result, notify.call_args.kwargs

    def generate(self):
        return self.client_mgr.get(reverse("reporting:generate_json", kwargs={"pk": self.report.pk}), follow=True)

    def test_old_results_are_not_current_while_the_new_upload_waits(self):
        queued = self.upload(EMPTY_REPORT)
        waiting = Project.objects.get(pk=self.project.pk)
        self.assertIn("firewall_xml", waiting.data_artifacts["processing_uploads"])
        # The old findings are still stored, and are not the new upload's.
        self.assertTrue(waiting.data_artifacts["firewall_findings"])
        self.assertTrue(waiting.firewall_artifacts_stale)
        # The same with results that never named their upload.
        artifacts = dict(waiting.data_artifacts)
        artifacts.pop(FIREWALL_SOURCE_KEY)
        self.assertTrue(store_unchecked(waiting, data_artifacts=artifacts).firewall_artifacts_stale)
        # A report asked for now is built from the new upload, not the old findings.
        response = self.generate()
        self.assertEqual(response.redirect_chain, [])
        self.assertEqual(json.loads(response.content)["project"]["data_artifacts"]["firewall_findings"], [])
        # And the task, when it runs, finds nothing to undo.
        result, notified = self.run_task(queued)
        self.assertEqual(result, {"status": "success", "total_findings": 0})
        self.assertEqual((notified["level"], notified["status"]), ("success", "success"))
        self.assertIn("no findings", notified["message"])
        done = Project.objects.get(pk=self.project.pk)
        self.assertNotIn("processing_uploads", done.data_artifacts)
        self.assertFalse(done.firewall_artifacts_stale)

    def test_a_report_is_refused_while_a_waiting_upload_cannot_be_read(self):
        self.upload(MALFORMED_REPORT)
        response = self.generate()
        detail = reverse("reporting:report_detail", kwargs={"pk": self.report.pk})
        self.assertEqual(response.redirect_chain[0][0], detail)
        self.assertTrue([m for m in response.context["messages"] if "out of date" in str(m)])

    def test_the_task_reports_a_report_it_could_not_read_as_a_failure(self):
        queued = self.upload(MALFORMED_REPORT)
        result, notified = self.run_task(queued)
        self.assertEqual(result, {"status": "error", "reason": "parse_failed"})
        self.assertEqual((notified["level"], notified["status"]), ("error", "error"))
        self.assertIn("Failed", notified["title"])
        self.assertIn("could not be read", notified["message"])
        # Nothing about the parser's internals reaches the user.
        self.assertNotIn("XML", notified["message"].replace("Nipper XML", ""))
        after = Project.objects.get(pk=self.project.pk)
        self.assertNotIn("processing_uploads", after.data_artifacts)
        self.assertEqual(after.data_artifacts[FIREWALL_PARSE_ERROR_KEY]["file_id"], queued["data_file_id"])
        self.assertNotIn(FIREWALL_AUDITS_KEY, after.data_artifacts)
        self.assertNotIn("firewall_findings", after.data_artifacts)
        self.assertTrue(after.firewall_artifacts_stale)
        # The upload is kept, to look at or replace.
        kept = ProjectDataFile.objects.get(pk=queued["data_file_id"])
        self.assertTrue(kept.file.storage.exists(kept.file.name))
        # A good upload afterwards recovers.
        result, notified = self.run_task(self.upload(NIPPER_REPORT_ROOT))
        self.assertEqual(result["status"], "success")
        self.assertGreater(result["total_findings"], 0)
        self.assertEqual(notified["level"], "success")
        self.assertFalse(Project.objects.get(pk=self.project.pk).firewall_artifacts_stale)

    def test_a_report_with_nothing_to_find_is_a_success(self):
        result, notified = self.run_task(self.upload(EMPTY_REPORT))
        self.assertEqual(result, {"status": "success", "total_findings": 0})
        self.assertEqual((notified["level"], notified["status"]), ("success", "success"))
        self.assertIn("Processed", notified["title"])
        after = Project.objects.get(pk=self.project.pk)
        self.assertEqual(after.data_artifacts["firewall_findings"], [])
        self.assertNotIn(FIREWALL_PARSE_ERROR_KEY, after.data_artifacts)
        self.assertFalse(after.firewall_artifacts_stale)


# ---------------------------------------------------------------------------
# CW-07: the options saved are the same whether or not a preview came back
# ---------------------------------------------------------------------------


class SubmittedOverrideTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.client_obj = ClientFactory()
        cls.ca = ca_type()
        cls.user = UserFactory(password=PASSWORD, role="manager")

    def resolved(self, preset, depth):
        return json.loads(json.dumps(scope_for(preset, depth)["resolved"]["scoping"]))

    def form(self, answers, scoping, applied=None, instance=None):
        submitted = {"form": answers}
        if applied is not None:
            submitted["applied_scoping"] = applied
        data = {
            "start_date": date(2026, 12, 1), "end_date": date(2026, 12, 20), "project_type": self.ca.pk,
            "client": self.client_obj.pk, "codename": "CA-OVERRIDE", "note": "", "timezone": "America/Chicago",
            "ca_scope": json.dumps(submitted), "scoping": json.dumps(scoping),
        }
        return ProjectForm(data=data, instance=instance, user=self.user)

    def saved(self, form):
        self.assertTrue(form.is_valid(), form.errors)
        project = form.save()
        project.refresh_from_db()
        return project.scoping

    def test_before_and_after_the_preview_save_the_same_options(self):
        express = self.resolved("On-Premises", "express")
        full = self.resolved("On-Premises", "comprehensive")
        self.assertTrue(express["external"]["dns"] and full["external"]["dns"])
        # The analyst unticked DNS and ticked segmentation under the Express
        # scope, then changed the depth.
        boxes = json.loads(json.dumps(express))
        boxes["external"]["dns"] = False
        boxes["wireless"]["segmentation"] = True
        # Submitted before the preview for the new depth came back: the
        # boxes and their base are still the Express ones.
        before = self.saved(self.form(answers_for("On-Premises", "comprehensive"), boxes, applied=express))
        # Submitted after it: the panel has merged the new scope into the
        # boxes, keeping the two set by hand, and the base is the new scope.
        merged = json.loads(json.dumps(full))
        merged["external"]["dns"] = False
        merged["wireless"]["segmentation"] = True
        after = self.saved(self.form(answers_for("On-Premises", "comprehensive"), merged, applied=full))
        self.assertEqual(before, after)
        self.assertFalse(after["external"]["dns"])
        self.assertTrue(after["wireless"]["segmentation"])
        self.assertEqual(after["firewall"], full["firewall"])

    def test_boxes_as_the_panel_found_them_are_not_overrides(self):
        # A new project switched from a tier: the tier's ticks are the
        # starting point the panel sends, and one box was ticked since.
        derived = self.resolved("Cloud-Native", "express")
        tier_ticks = json.loads(json.dumps(derived))
        for category in tier_ticks.values():
            for option in category:
                category[option] = False
        tier_ticks["wireless"] = dict(tier_ticks["wireless"], selected=True, walkthru=True)
        boxes = json.loads(json.dumps(tier_ticks))
        boxes["external"]["selected"] = True
        boxes["external"]["osint"] = True
        stored = self.saved(self.form(answers_for("Cloud-Native", "express"), boxes, applied=tier_ticks))
        self.assertEqual(stored["wireless"], derived["wireless"])
        self.assertFalse(stored["wireless"]["walkthru"])
        self.assertTrue(stored["external"]["osint"])
        for category in ("cloud", "iam"):
            self.assertEqual(stored[category], derived[category])

    def test_the_panel_is_given_the_saved_scopes_options(self):
        project = ca_project("express")
        project.scoping["external"]["dns"] = False
        project.save()
        initial = ProjectForm(instance=project, user=self.user).ca_scope_initial
        self.assertEqual(initial["scoping"], self.resolved("On-Premises", "express"))
        self.assertTrue(initial["scoping"]["external"]["dns"])
        self.assertNotIn("applied_scoping", initial)
        # A new project has none.
        self.assertNotIn("scoping", ProjectForm(user=self.user).ca_scope_initial)

    def test_a_form_drawn_again_keeps_what_its_boxes_are_compared_with(self):
        express = self.resolved("On-Premises", "express")
        form = self.form(answers_for("On-Premises", "comprehensive", users=0), express, applied=express)
        self.assertFalse(form.is_valid())
        self.assertEqual(form.ca_scope_initial["applied_scoping"], express)
        for applied in ("x", [1], 7):
            again = self.form(answers_for("On-Premises", "comprehensive", users=0), express, applied=applied)
            self.assertNotIn("applied_scoping", again.ca_scope_initial)
