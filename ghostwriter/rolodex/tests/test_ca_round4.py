"""Regression tests for the fourth review: what was left of CW-02 and CW-03."""

# Standard Libraries
import json
import threading

# Django Imports
from django.core.exceptions import ValidationError
from django.db import IntegrityError, connection, transaction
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
from ghostwriter.reporting.archive import archive_report
from ghostwriter.rolodex.constants import (
    FIREWALL_AUDITS_KEY,
    FIREWALL_PARSE_ERROR_KEY,
    FIREWALL_POLICY_CHANGED_KEY,
    FIREWALL_SOURCE_KEY,
)
from ghostwriter.rolodex.models import (
    FirewallArtifactsError,
    Project,
)
from ghostwriter.rolodex.tests.ca_helpers import ca_type, store_unchecked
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
    answers_for,
    record_for,
    scope_for,
)
from ghostwriter.rolodex.tests.test_ca_round3 import stored_state


def unloaded_copy(project, **changes):
    """A new object carrying ``project``'s key and values, never loaded from the database.

    What a caller gets from ``Project(pk=...)``: Django takes it for a row to
    add, and saves it over the row that has that key.
    """

    values = {field.attname: getattr(project, field.attname) for field in Project._meta.concrete_fields}
    candidate = Project(**values)
    for name, value in changes.items():
        setattr(candidate, name, value)
    assert candidate._state.adding  # pylint: disable=protected-access
    return candidate


def valid_scope():
    return record_for("Hybrid", "express")


# ---------------------------------------------------------------------------
# CW-02: a key that is already stored makes a save an update, whatever built the object
# ---------------------------------------------------------------------------


class AssignedKeyWriteTests(TestCase):
    """``Project(pk=<existing>)``: the row it writes to is checked, not the object."""

    @classmethod
    def setUpTestData(cls):
        cls.ca = ca_type()
        cls.gold = tier("Gold")
        cls.platinum = tier("Platinum")

    def refused(self, action, text="saved together"):
        with self.assertRaises(ValidationError) as raised:
            action()
        self.assertIn(text, " ".join(raised.exception.messages))

    def legacy(self):
        project = ProjectFactory(project_type=self.gold)
        self.assertEqual(stored_state(project), (self.gold.pk, None))
        return project

    def test_type_only_save_of_a_valid_looking_object_is_refused(self):
        """The reviewed defect: the type was written and the scope left empty."""
        for name in ("project_type", "project_type_id"):
            with self.subTest(field=name):
                project = self.legacy()
                candidate = unloaded_copy(project, project_type=self.ca, ca_scope=valid_scope())
                self.refused(lambda: candidate.save(update_fields=[name]))
                self.refused(lambda: candidate.save(update_fields=[name, "codename"]))
                self.refused(lambda: candidate.save(force_update=True, update_fields=[name]))
                self.assertEqual(stored_state(project), (self.gold.pk, None))

    def test_update_fields_passed_by_position_are_the_fields_checked(self):
        project = self.legacy()
        candidate = unloaded_copy(project, project_type=self.ca, ca_scope=valid_scope())
        self.refused(lambda: candidate.save(False, False, None, ["project_type"]))
        self.assertEqual(stored_state(project), (self.gold.pk, None))
        # The same goes for an object that was loaded.
        loaded = Project.objects.get(pk=project.pk)
        loaded.project_type = self.ca
        loaded.apply_ca_scope({"form": answers_for("Hybrid", "express")})
        self.refused(lambda: loaded.save(False, False, None, ["project_type"]))
        self.assertEqual(stored_state(project), (self.gold.pk, None))

    def test_scope_only_save_onto_a_tier_project_is_refused(self):
        project = self.legacy()
        candidate = unloaded_copy(project, project_type=self.ca, ca_scope=valid_scope())
        self.refused(lambda: candidate.save(update_fields=["ca_scope"]))
        self.refused(lambda: candidate.save(update_fields=["ca_scope", "scoping"]))
        self.assertEqual(stored_state(project), (self.gold.pk, None))

    def test_the_other_direction_is_refused_too(self):
        for fields in (["project_type"], ["project_type_id"], ["ca_scope"]):
            with self.subTest(fields=fields):
                project = ca_project("express")
                before = stored_state(project)
                self.assertEqual(before[0], self.ca.pk)
                candidate = unloaded_copy(project, project_type=self.gold, ca_scope=None)
                self.refused(lambda: candidate.save(update_fields=fields))
                # Never a tier type still holding the scope, or the new type without one.
                self.assertEqual(stored_state(project), before)

    def test_writing_both_fields_converts_through_the_checked_path(self):
        for fields in (["project_type", "ca_scope", "scoping"], ["project_type_id", "ca_scope"], None):
            with self.subTest(update_fields=fields):
                project = self.legacy()
                # What is stored is resolved again from the answers, not taken as handed in.
                scope = json.loads(json.dumps(scope_for("Hybrid", "express")))
                scope["resolved"]["item_ids"] = []
                candidate = unloaded_copy(project, project_type=self.ca, ca_scope=scope)
                with CaptureQueriesContext(connection) as queries:
                    candidate.save(update_fields=fields)
                state = stored_state(project)
                self.assertEqual(state[0], self.ca.pk)
                self.assertEqual(state[1]["resolved"], scope_for("Hybrid", "express")["resolved"])
                self.assertEqual(Project.objects.filter(pk=project.pk).count(), 1)
                # The stored row was read under a lock before anything was written.
                statements = [query["sql"] for query in queries.captured_queries]
                locked = [index for index, sql in enumerate(statements) if "FOR UPDATE" in sql]
                written = [index for index, sql in enumerate(statements) if sql.startswith("UPDATE")]
                self.assertEqual(len(locked), 1)
                self.assertLess(locked[0], written[0])

    def test_a_full_save_of_an_invalid_pair_changes_nothing(self):
        project = self.legacy()
        self.refused(
            lambda: unloaded_copy(project, project_type=self.ca, ca_scope=None).save(), "Enter the scope"
        )
        self.refused(
            lambda: unloaded_copy(project, ca_scope=valid_scope()).save(),
            "Only a Cybersecurity Assessment project",
        )
        self.assertEqual(stored_state(project), (self.gold.pk, None))

        scoped = ca_project("express")
        before = stored_state(scoped)
        self.refused(
            lambda: unloaded_copy(scoped, project_type=self.gold).save(),
            "Only a Cybersecurity Assessment project",
        )
        self.refused(lambda: unloaded_copy(scoped, ca_scope=None).save(), "Enter the scope")
        self.assertEqual(stored_state(scoped), before)

    def test_single_field_changes_that_leave_a_valid_row_still_work(self):
        project = self.legacy()
        unloaded_copy(project, project_type=self.platinum).save(update_fields=["project_type"])
        self.assertEqual(stored_state(project), (self.platinum.pk, None))

        scoped = ca_project("express")
        deeper = record_for("On-Premises", "comprehensive")
        unloaded_copy(scoped, ca_scope=deeper).save(update_fields=["ca_scope"])
        self.assertEqual(stored_state(scoped)[1]["depth"], "comprehensive")

        unloaded_copy(scoped, codename="RENAMED").save(update_fields=["codename"])
        self.assertEqual(Project.objects.get(pk=scoped.pk).codename, "RENAMED")
        self.assertEqual(stored_state(scoped)[1]["depth"], "comprehensive")

    def test_a_historical_record_is_left_alone_but_is_not_a_way_in(self):
        # The new type with no scope, from before one was required.
        bare = store_unchecked(self.legacy(), project_type_id=self.ca.pk)
        unloaded_copy(bare, codename="EDITED").save(update_fields=["codename", "project_type"])
        unloaded_copy(bare, codename="AGAIN").save()
        self.assertEqual(stored_state(bare), (self.ca.pk, None))
        # A tier project left holding a scope cannot become the new type by its type alone.
        left = store_unchecked(self.legacy(), ca_scope=valid_scope())
        before = stored_state(left)
        self.refused(lambda: unloaded_copy(left, project_type=self.ca).save(update_fields=["project_type"]))
        # Nor can the exception be used to write a different pair that is just as wrong.
        self.refused(
            lambda: unloaded_copy(bare, project_type=self.gold, ca_scope=valid_scope()).save(),
            "Only a Cybersecurity Assessment project",
        )
        self.assertEqual(stored_state(left), before)
        self.assertEqual(stored_state(bare), (self.ca.pk, None))

    def test_a_forced_insert_over_an_existing_key_adds_nothing_and_changes_nothing(self):
        project = self.legacy()
        candidate = unloaded_copy(project, project_type=self.ca, ca_scope=valid_scope())
        with self.assertRaises(IntegrityError), transaction.atomic():
            candidate.save(force_insert=True)
        self.assertEqual(stored_state(project), (self.gold.pk, None))

    def test_new_projects_are_still_checked_as_new_rows(self):
        template = self.legacy()

        def new(**changes):
            candidate = unloaded_copy(template, **changes)
            candidate.pk = None
            return candidate

        plain = new()
        plain.save()
        forced = new(project_type=self.ca, ca_scope=valid_scope())
        forced.save(force_insert=True)
        self.assertEqual(stored_state(plain), (self.gold.pk, None))
        self.assertEqual(stored_state(forced)[0], self.ca.pk)
        count = Project.objects.count()
        self.refused(lambda: new(project_type=self.ca).save(), "Enter the scope")
        self.refused(
            lambda: new(ca_scope=valid_scope()).save(force_insert=True),
            "Only a Cybersecurity Assessment project",
        )
        self.assertEqual(Project.objects.count(), count)

    def test_a_conversion_by_key_notes_firewall_results_read_under_the_old_type(self):
        """The handling of a real change of type is the same for an object that was not loaded."""
        project = self.legacy()
        attach_firewall(project)
        project.rebuild_data_artifacts()
        project.refresh_from_db()
        artifacts = dict(project.data_artifacts)
        artifacts.pop(FIREWALL_AUDITS_KEY)
        artifacts.pop(FIREWALL_SOURCE_KEY)
        project = store_unchecked(project, data_artifacts=artifacts)

        unloaded_copy(project, project_type=self.platinum).save(update_fields=["project_type"])

        stored = Project.objects.get(pk=project.pk)
        self.assertEqual(
            stored.data_artifacts[FIREWALL_POLICY_CHANGED_KEY],
            {"previous_audits": TWO_AUDITS, "audits": ALL_AUDITS},
        )
        self.assertTrue(stored.firewall_artifacts_stale)

    def test_clean_reads_the_stored_row_for_an_object_that_was_not_loaded(self):
        scoped = ca_project("express")
        candidate = unloaded_copy(scoped)
        # Unchanged from what is stored: nothing to refuse, nothing resolved again.
        candidate.clean()
        candidate.project_type = self.gold
        with self.assertRaises(ValidationError):
            candidate.clean()


class RelatedManagerWriteTests(TestCase):
    """Writes that reach the project row through another model's manager."""

    @classmethod
    def setUpTestData(cls):
        cls.ca = ca_type()
        cls.gold = tier("Gold")

    def test_adding_a_project_to_a_type_is_refused(self):
        project = ProjectFactory(project_type=self.gold)
        with self.assertRaises(ValidationError):
            self.ca.project_set.add(project)
        self.assertEqual(stored_state(project), (self.gold.pk, None))
        # One at a time it is a save of each project, refused there. Django runs it
        # in the caller's transaction, which the error ends: hence the block.
        with self.assertRaises(ValidationError), transaction.atomic():
            self.ca.project_set.add(Project.objects.get(pk=project.pk), bulk=False)
        self.assertEqual(stored_state(project), (self.gold.pk, None))

        scoped = ca_project("express")
        before = stored_state(scoped)
        with self.assertRaises(ValidationError):
            self.gold.project_set.add(scoped)
        self.assertEqual(stored_state(scoped), before)

    def test_writes_through_the_clients_projects_are_checked(self):
        project = ProjectFactory(project_type=self.gold)
        with self.assertRaises(ValidationError):
            project.client.project_set.update(project_type=self.ca)
        with self.assertRaises(ValidationError):
            project.client.project_set.filter(pk=project.pk).update(ca_scope=valid_scope())
        self.assertEqual(stored_state(project), (self.gold.pk, None))
        # Moving a project between clients touches neither field and still works.
        other = ClientFactory()
        other.project_set.add(project)
        self.assertEqual(Project.objects.get(pk=project.pk).client_id, other.pk)


class ProtectedUpsertTests(TestCase):
    """``bulk_create(update_conflicts=True)`` on PostgreSQL: ``INSERT ... ON CONFLICT DO UPDATE``."""

    @classmethod
    def setUpTestData(cls):
        cls.ca = ca_type()
        cls.gold = tier("Gold")

    def refused(self, action):
        with self.assertRaises(ValidationError) as raised:
            action()
        self.assertIn("bulk_create(update_conflicts=True)", " ".join(raised.exception.messages))

    def test_an_upsert_of_either_field_or_both_is_refused(self):
        """The reviewed defect: a candidate valid as a new row updated one field of a stored one."""
        self.assertEqual(connection.vendor, "postgresql")
        for fields in (
            ["project_type"],
            ["project_type_id"],
            ["ca_scope"],
            ["project_type", "ca_scope"],
            ["codename", "project_type"],
        ):
            with self.subTest(update_fields=fields):
                project = ProjectFactory(project_type=self.gold)
                candidate = unloaded_copy(project, project_type=self.ca, ca_scope=valid_scope())
                self.refused(
                    lambda: Project.objects.bulk_create(
                        [candidate], update_conflicts=True, update_fields=fields, unique_fields=["id"]
                    )
                )
                self.assertEqual(stored_state(project), (self.gold.pk, None))

    def test_the_arguments_are_read_wherever_they_are_passed(self):
        project = ProjectFactory(project_type=self.gold)
        candidate = unloaded_copy(project, project_type=self.ca, ca_scope=valid_scope())
        self.refused(lambda: Project.objects.bulk_create([candidate], None, False, True, ["project_type"], ["id"]))
        self.refused(
            lambda: Project.objects.bulk_create([candidate], None, False, True, unique_fields=["id"], update_fields=["ca_scope"])
        )
        self.refused(
            lambda: project.client.project_set.bulk_create(
                [candidate], update_conflicts=True, update_fields=["project_type"], unique_fields=["id"]
            )
        )
        self.refused(
            lambda: Project.objects.filter(pk=project.pk).bulk_create(
                [candidate], update_conflicts=True, update_fields=["ca_scope"], unique_fields=["id"]
            )
        )
        self.assertEqual(stored_state(project), (self.gold.pk, None))

    def test_the_other_direction_is_refused_too(self):
        scoped = ca_project("express")
        before = stored_state(scoped)
        candidate = unloaded_copy(scoped, project_type=self.gold, ca_scope=None)
        for fields in (["project_type"], ["ca_scope"], ["project_type", "ca_scope"]):
            with self.subTest(update_fields=fields):
                self.refused(
                    lambda: Project.objects.bulk_create(
                        [candidate], update_conflicts=True, update_fields=fields, unique_fields=["id"]
                    )
                )
                self.assertEqual(stored_state(scoped), before)

    def test_an_upsert_of_other_fields_still_works_and_leaves_both_alone(self):
        project = ProjectFactory(project_type=self.gold)
        scoped = ca_project("express")
        before = stored_state(scoped)
        Project.objects.bulk_create(
            [unloaded_copy(project, codename="UPSERTED"), unloaded_copy(scoped, codename="UPSERTED-TOO")],
            update_conflicts=True,
            update_fields=["codename"],
            unique_fields=["id"],
        )
        self.assertEqual(Project.objects.get(pk=project.pk).codename, "UPSERTED")
        self.assertEqual(Project.objects.get(pk=scoped.pk).codename, "UPSERTED-TOO")
        self.assertEqual(stored_state(project), (self.gold.pk, None))
        self.assertEqual(stored_state(scoped), before)

    def test_ordinary_bulk_inserts_are_still_checked_row_by_row(self):
        template = ProjectFactory(project_type=self.gold)
        free = Project.objects.order_by("-pk").first().pk + 1000

        def new(pk, **changes):
            candidate = unloaded_copy(template, **changes)
            candidate.pk = pk
            return candidate

        Project.objects.bulk_create([new(free), new(free + 1, project_type=self.ca, ca_scope=valid_scope())])
        Project.objects.bulk_create([new(free), new(free + 2)], ignore_conflicts=True)
        self.assertEqual(Project.objects.filter(pk__in=[free, free + 1, free + 2]).count(), 3)
        with self.assertRaises(ValidationError):
            Project.objects.bulk_create([new(free + 3, project_type=self.ca)])
        with self.assertRaises(ValidationError):
            Project.objects.bulk_create(
                [new(free + 4, ca_scope=valid_scope())],
                update_conflicts=True,
                update_fields=["codename"],
                unique_fields=["id"],
            )
        self.assertFalse(Project.objects.filter(pk__in=[free + 3, free + 4]).exists())


class ConcurrentAssignedKeyWriteTests(TransactionTestCase):
    """An object that was not loaded waits for the row like any other save."""

    def test_a_partial_save_by_key_waits_for_a_conversion_and_is_checked_against_it(self):
        gold = tier("Gold")
        project = ProjectFactory(project_type=gold)
        converting = Project.objects.get(pk=project.pk)
        converting.project_type = ca_type()
        converting.apply_ca_scope({"form": answers_for("Hybrid", "express")})
        # Built for the row as it was before the conversion: a tier project with no scope.
        clearing = unloaded_copy(project)

        writing = threading.Event()
        release = threading.Event()
        outcome = {}
        real_write = Project._save_refreshing_risks  # pylint: disable=protected-access

        def slow_write(instance, **kwargs):
            if instance is converting:
                # The conversion has passed its check and holds the row.
                writing.set()
                release.wait(10)
            return real_write(instance, **kwargs)

        def convert():
            try:
                converting.save()
            finally:
                connection.close()

        def clear_scope():
            writing.wait(10)
            try:
                clearing.save(update_fields=["ca_scope"])
                outcome["saved"] = True
            except ValidationError as exc:
                outcome["refused"] = exc
            finally:
                outcome["released_first"] = release.is_set()
                connection.close()

        # Standard Libraries
        from unittest import mock

        with mock.patch.object(Project, "_save_refreshing_risks", slow_write):
            first = threading.Thread(target=convert)
            second = threading.Thread(target=clear_scope)
            first.start()
            second.start()
            self.assertTrue(writing.wait(10))
            # Long enough for the second save to reach the locked row and wait there.
            second.join(1.0)
            self.assertTrue(second.is_alive(), "the save by key did not wait for the row")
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
# CW-03: results marked out of date stay so when there is no upload to read again
# ---------------------------------------------------------------------------


def historical_results(project):
    """Firewall results as stored before the audits and the upload were recorded."""

    data_file = attach_firewall(project)
    project.rebuild_data_artifacts()
    project.refresh_from_db()
    artifacts = dict(project.data_artifacts)
    artifacts.pop(FIREWALL_AUDITS_KEY)
    artifacts.pop(FIREWALL_SOURCE_KEY)
    return store_unchecked(project, data_artifacts=artifacts), data_file


def derived(project):
    """Everything a report takes from the firewall results, as stored."""

    row = Project.objects.filter(pk=project.pk).values("data_artifacts", "data_responses", "cap", "workbook_data").get()
    return json.loads(json.dumps(row, sort_keys=True, default=str))


class HistoricalResultsWithoutAnUploadTests(TestCase):
    """Historical tier results whose upload record is gone, on a project whose type then changes."""

    def without_rows(self, name="Gold"):
        project, _data_file = historical_results(ProjectFactory(project_type=tier(name)))
        project.data_files.all().delete()
        project = Project.objects.get(pk=project.pk)
        self.assertEqual(project.firewall_data_files(), [])
        self.assertTrue(project.data_artifacts["firewall_findings"])
        self.assertIn("firewall_metrics", project.data_artifacts)
        return project

    def artifacts(self, project):
        return Project.objects.filter(pk=project.pk).values_list("data_artifacts", flat=True).get()

    def test_a_change_of_type_makes_them_out_of_date_and_they_stay_so(self):
        """The reviewed defect: with no upload record the note was never looked at."""
        for fields in (None, ["project_type"]):
            with self.subTest(update_fields=fields):
                project = self.without_rows("Gold")
                self.assertFalse(project.firewall_artifacts_stale)
                project.project_type = tier("Platinum")
                project.save(update_fields=fields)

                stored = self.artifacts(project)
                self.assertEqual(
                    stored[FIREWALL_POLICY_CHANGED_KEY], {"previous_audits": TWO_AUDITS, "audits": ALL_AUDITS}
                )
                self.assertNotIn(FIREWALL_AUDITS_KEY, stored)
                self.assertNotIn(FIREWALL_SOURCE_KEY, stored)
                self.assertNotIn(FIREWALL_PARSE_ERROR_KEY, stored)
                self.assertIs(project.firewall_artifacts_stale, True)
                fresh = Project.objects.get(pk=project.pk)
                self.assertIs(fresh.firewall_artifacts_stale, True)

                before = derived(project)
                with self.assertRaises(FirewallArtifactsError) as raised:
                    fresh.refresh_stale_firewall_artifacts()
                self.assertIn("no uploaded firewall report", str(raised.exception))
                # Not rebuilt from nothing, not emptied, no audits written in, and not current.
                self.assertEqual(derived(project), before)
                again = Project.objects.get(pk=project.pk)
                self.assertIs(again.firewall_artifacts_stale, True)
                self.assertEqual(complexity(again), [])
                self.assertTrue(again.data_artifacts["firewall_findings"])

    def test_records_removed_after_the_note_was_written_change_nothing(self):
        project, _data_file = historical_results(ProjectFactory(project_type=tier("Gold")))
        project.project_type = tier("Platinum")
        project.save()
        self.assertTrue(Project.objects.get(pk=project.pk).firewall_artifacts_stale)
        project.data_files.all().delete()

        fresh = Project.objects.get(pk=project.pk)
        self.assertIs(fresh.firewall_artifacts_stale, True)
        with self.assertRaises(FirewallArtifactsError):
            fresh.refresh_stale_firewall_artifacts()
        self.assertIs(Project.objects.get(pk=project.pk).firewall_artifacts_stale, True)

    def test_a_record_whose_file_is_gone_from_storage_is_a_different_failure(self):
        """The row is there, the file is not: the report cannot be read, rather than is not there."""
        project, data_file = historical_results(ProjectFactory(project_type=tier("Gold")))
        data_file.file.storage.delete(data_file.file.name)
        project.project_type = tier("Platinum")
        project.save()
        fresh = Project.objects.get(pk=project.pk)
        self.assertEqual(len(fresh.firewall_data_files()), 1)
        self.assertIs(fresh.firewall_artifacts_stale, True)
        with self.assertRaises(FirewallArtifactsError) as raised:
            fresh.refresh_stale_firewall_artifacts()
        self.assertNotIn("no uploaded firewall report", str(raised.exception))
        self.assertIs(Project.objects.get(pk=project.pk).firewall_artifacts_stale, True)

    def test_unchanged_they_are_left_alone(self):
        project = self.without_rows("Gold")
        project.codename = "EDITED"
        project.save()
        project.save(update_fields=["codename", "project_type"])
        self.assertNotIn(FIREWALL_POLICY_CHANGED_KEY, self.artifacts(project))
        fresh = Project.objects.get(pk=project.pk)
        self.assertIs(fresh.firewall_artifacts_stale, False)
        self.assertFalse(fresh.refresh_stale_firewall_artifacts())

    def test_a_type_that_reads_the_same_audits_changes_nothing(self):
        project = self.without_rows("Gold")
        project.project_type = tier("CloudFirst")
        project.save()
        self.assertNotIn(FIREWALL_POLICY_CHANGED_KEY, self.artifacts(project))
        self.assertIs(Project.objects.get(pk=project.pk).firewall_artifacts_stale, False)

    def test_going_back_to_the_first_type_clears_the_note(self):
        project = self.without_rows("Gold")
        before = derived(project)
        project.project_type = tier("Platinum")
        project.save()
        self.assertIs(Project.objects.get(pk=project.pk).firewall_artifacts_stale, True)
        project.project_type = tier("Gold")
        project.save()
        self.assertNotIn(FIREWALL_POLICY_CHANGED_KEY, self.artifacts(project))
        self.assertIs(Project.objects.get(pk=project.pk).firewall_artifacts_stale, False)
        self.assertEqual(derived(project), before)

    def test_uploading_the_report_again_is_what_makes_them_current(self):
        project = self.without_rows("Gold")
        project.project_type = tier("Platinum")
        project.save()
        attach_firewall(project)

        fresh = Project.objects.get(pk=project.pk)
        self.assertIs(fresh.firewall_artifacts_stale, True)
        self.assertTrue(fresh.refresh_stale_firewall_artifacts())

        rebuilt = Project.objects.get(pk=project.pk)
        self.assertEqual(rebuilt.data_artifacts[FIREWALL_AUDITS_KEY], ALL_AUDITS)
        self.assertEqual(rebuilt.data_artifacts[FIREWALL_SOURCE_KEY]["file_id"], project.data_files.get().pk)
        self.assertNotIn(FIREWALL_POLICY_CHANGED_KEY, rebuilt.data_artifacts)
        self.assertEqual(len(complexity(rebuilt)), 1)
        self.assertIs(rebuilt.firewall_artifacts_stale, False)

    def test_a_project_that_never_had_firewall_data_is_not_out_of_date(self):
        project = ProjectFactory(project_type=tier("Gold"))
        self.assertIs(project.firewall_artifacts_stale, False)
        project.project_type = tier("Platinum")
        project.save()
        self.assertNotIn(FIREWALL_POLICY_CHANGED_KEY, self.artifacts(project) or {})
        fresh = Project.objects.get(pk=project.pk)
        self.assertIs(fresh.firewall_artifacts_stale, False)
        self.assertFalse(fresh.refresh_stale_firewall_artifacts())
        self.assertIs(ca_project("comprehensive").firewall_artifacts_stale, False)

    def test_results_that_name_an_upload_no_record_matches_are_left_over(self):
        """A stored source with no audits beside it, and no upload: out of date, then cleared."""
        project = ProjectFactory(project_type=tier("Gold"))
        attach_firewall(project)
        project.rebuild_data_artifacts()
        project.refresh_from_db()
        artifacts = dict(project.data_artifacts)
        artifacts.pop(FIREWALL_AUDITS_KEY)
        self.assertIsInstance(artifacts[FIREWALL_SOURCE_KEY], dict)
        project = store_unchecked(project, data_artifacts=artifacts)
        project.data_files.all().delete()

        fresh = Project.objects.get(pk=project.pk)
        self.assertIs(fresh.firewall_artifacts_stale, True)
        # They say which upload they came from, and it has been removed: cleared
        # with what was derived from them, as when it is removed in the project.
        self.assertTrue(fresh.refresh_stale_firewall_artifacts())
        cleared = Project.objects.get(pk=project.pk)
        self.assertFalse(cleared.data_artifacts.get("firewall_findings"))
        self.assertNotIn(FIREWALL_SOURCE_KEY, cleared.data_artifacts)
        self.assertIs(cleared.firewall_artifacts_stale, False)

    def test_a_report_that_could_not_be_read_stays_unread_without_its_record(self):
        project = ProjectFactory(project_type=tier("Gold"))
        artifacts = {FIREWALL_PARSE_ERROR_KEY: {"file_id": 1, "message": "not a Nipper report"}}
        project = store_unchecked(project, data_artifacts=artifacts)
        self.assertIs(project.firewall_artifacts_stale, True)

    def test_a_note_with_no_results_left_blocks_nothing(self):
        project = ProjectFactory(project_type=tier("Platinum"))
        note = {FIREWALL_POLICY_CHANGED_KEY: {"previous_audits": TWO_AUDITS, "audits": ALL_AUDITS}}
        project = store_unchecked(project, data_artifacts=note)
        self.assertIs(project.firewall_artifacts_stale, True)
        self.assertTrue(project.refresh_stale_firewall_artifacts())
        cleared = Project.objects.get(pk=project.pk)
        self.assertNotIn(FIREWALL_POLICY_CHANGED_KEY, cleared.data_artifacts)
        self.assertIs(cleared.firewall_artifacts_stale, False)


class InvalidatedHistoricalResultsReleaseTests(TestCase):
    """No report, CAP or archive is produced from them."""

    @classmethod
    def setUpTestData(cls):
        cls.org, cls.project, cls.report = GenerateMockProject()
        cls.manager = UserFactory(password=PASSWORD, role="manager")

    def setUp(self):
        self.client_mgr = Client()
        self.assertTrue(self.client_mgr.login(username=self.manager.username, password=PASSWORD))
        project = Project.objects.get(pk=self.project.pk)
        project.project_type = tier("Gold")
        project.save()
        project, _data_file = historical_results(project)
        project.data_files.all().delete()
        self.project_now = Project.objects.get(pk=project.pk)

    def url(self, name):
        return reverse(f"reporting:{name}", kwargs={"pk": self.report.pk})

    def generate(self, name="generate_json"):
        return self.client_mgr.get(self.url(name), follow=True)

    def assert_refused(self, response):
        self.assertEqual(response.redirect_chain[0][0], self.url("report_detail"))
        self.assertTrue([m for m in response.context["messages"] if "out of date" in str(m)])

    def invalidate(self):
        self.project_now.project_type = tier("Platinum")
        self.project_now.save()
        self.assertIs(Project.objects.get(pk=self.project.pk).firewall_artifacts_stale, True)

    def test_untouched_they_are_reported_as_before(self):
        response = self.generate()
        self.assertEqual(response.redirect_chain, [])
        project = json.loads(response.content)["project"]
        self.assertEqual(
            project["data_artifacts"]["firewall_findings"], self.project_now.data_artifacts["firewall_findings"]
        )

    def test_after_a_change_of_type_nothing_is_generated_from_them(self):
        self.invalidate()
        before = derived(self.project)
        findings = self.project_now.data_artifacts["firewall_findings"]
        self.assertTrue(findings)

        for name in ("generate_json", "generate_xlsx", "generate_docx", "generate_all"):
            with self.subTest(path=name):
                response = self.generate(name)
                self.assert_refused(response)
                # The page it lands on is the report's own, not a document.
                self.assertIn("text/html", response["Content-Type"])
                self.assertNotIn(b"firewall_findings", response.content)
                self.assertNotIn(str(findings[0].get("Issue") or "\x00").encode(), response.content)

        # Asking did not rebuild, empty or bless anything.
        self.assertEqual(derived(self.project), before)
        self.assertIs(Project.objects.get(pk=self.project.pk).firewall_artifacts_stale, True)

    def test_nothing_is_archived_from_them(self):
        self.invalidate()
        report = type(self.report).objects.get(pk=self.report.pk)
        with self.assertRaises(FirewallArtifactsError):
            archive_report(report)
        response = self.client_mgr.post(self.url("archive"), follow=True)
        self.assertTrue([m for m in response.context["messages"] if "out of date" in str(m)])
        self.assertFalse(type(report).objects.get(pk=report.pk).archived)
        self.assertIs(Project.objects.get(pk=self.project.pk).firewall_artifacts_stale, True)

    def test_a_new_upload_lets_the_report_be_generated_from_what_it_gives(self):
        self.invalidate()
        attach_firewall(self.project_now)

        response = self.generate()

        self.assertEqual(response.redirect_chain, [])
        artifacts = json.loads(response.content)["project"]["data_artifacts"]
        self.assertEqual(artifacts[FIREWALL_AUDITS_KEY], ALL_AUDITS)
        self.assertNotIn(FIREWALL_POLICY_CHANGED_KEY, artifacts)
        self.assertTrue([f for f in artifacts["firewall_findings"] if f.get("Type") == "Complexity"])
