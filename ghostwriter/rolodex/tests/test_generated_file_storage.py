"""A refused or rolled-back request keeps the generated workbook a project's stored row names (review CW-AD-02-R1).

A database rollback restores rows, not storage. These tests commit and roll
back for real (``TransactionTestCase``), store files in a temporary folder,
and make the firewall workbook from a retained synthetic Nipper report through
the real rebuild. Only the attack-path projection is made stale, so the
workbook update view works it out again, which writes the firewall workbook
again, before it handles the request.
"""

# Standard Libraries
import hashlib
import os
import shutil
import tempfile
import time
from datetime import timedelta
from unittest import mock

# Django Imports
from django.core.files.storage import default_storage
from django.db import transaction
from django.test import Client, TransactionTestCase, override_settings
from django.urls import reverse

# Ghostwriter Libraries
from ghostwriter.factories import ProjectFactory, UserFactory
from ghostwriter.rolodex import ad_attack_paths_scoring as aap
from ghostwriter.rolodex import artifact_storage, benchmark_results, data_parsers
from ghostwriter.rolodex.models import OptionScoringMode, Project, ProjectArtifactFile
from ghostwriter.rolodex.tests.test_ad_deferred_checks import script_file_text
from ghostwriter.rolodex.tests.test_ca_followup import attach_firewall, ca_project
from ghostwriter.rolodex.tests.test_endpoint_workbook import ENDPOINT_CSV
from ghostwriter.rolodex.tests.test_scanner_workbook_caches import assert_literal

LOGIN = "Synthetic-Test-Login-6"
DOMAIN = "corp.example.test"
NOT_AN_ENDPOINT_EXPORT = "Not,An,Endpoint,Export\n1,2,3,4\n"


class Abandoned(Exception):
    """Raised by a test to roll a transaction back."""


class GeneratedWorkbookStorageTests(TransactionTestCase):
    def setUp(self):
        self.media = tempfile.mkdtemp(prefix="cw-artifacts-")
        self.addCleanup(shutil.rmtree, self.media, True)
        media = override_settings(MEDIA_ROOT=self.media)
        media.enable()
        self.addCleanup(media.disable)
        manager = UserFactory(password=LOGIN, role="manager")
        self.http = Client()
        self.assertTrue(self.http.login(username=manager.username, password=LOGIN))
        self.prepare(ProjectFactory())

    def prepare(self, project, before_stale=None):
        """Store the firewall workbook through the real rebuild, then make the attack-path projection stale."""

        self.project = project
        attach_firewall(project)
        # A stored attack-path file, so the project holds attack-path values to work out.
        rows = [{"Account": f"svc{index}", "SPN": "http/app", "Privileged": "No"} for index in range(2)]
        artifacts = dict(Project.objects.get(pk=project.pk).data_artifacts or {})
        artifacts["ad_attack_paths"] = {DOMAIN: {"kerberoastable": rows, "kerberoastable_file_name": "k.csv"}}
        Project.objects.filter(pk=project.pk).update(data_artifacts=artifacts)
        with transaction.atomic():
            self.rebuild()
        self.assertTrue(self.attack_paths_current())
        if before_stale:
            before_stale()
        self.original = self.stored_workbook()
        self.assertIsNotNone(self.original["sha256"])
        self.assertEqual(self.folder(), [os.path.basename(self.original["name"])])
        # Only the attack-path projection is stale: the update view works it out again first.
        artifacts = dict(Project.objects.get(pk=project.pk).data_artifacts)
        artifacts.pop(aap.AAP_PROJECTION_KEY)
        Project.objects.filter(pk=project.pk).update(data_artifacts=artifacts)
        self.assertFalse(self.attack_paths_current())

    # -- helpers -----------------------------------------------------------------

    def rebuild(self):
        project = Project.objects.get(pk=self.project.pk)
        project.lock_for_data_update()
        project.rebuild_data_artifacts(changed_file_ids=set())

    def attack_paths_current(self):
        return aap.attack_paths_projection_current(Project.objects.get(pk=self.project.pk))

    def path(self, name):
        return os.path.join(self.media, name)

    def stored_workbook(self):
        """The firewall workbook as the project stores it: its row, the name it gives, and the bytes there."""

        project = Project.objects.get(pk=self.project.pk)
        reference = project.data_artifacts["firewall_metrics"]["xlsx"]
        row = ProjectArtifactFile.objects.get(pk=reference["artifact_file_id"])
        try:
            with open(self.path(row.file.name), "rb") as handle:
                digest = hashlib.sha256(handle.read()).hexdigest()
        except FileNotFoundError:
            digest = None
        return {
            "row": row.pk,
            "name": row.file.name,
            "filename": row.filename,
            "byte_size": row.byte_size,
            "sha256": digest,
            "reference": reference,
        }

    def folder(self, project_id=None):
        folder = self.path(artifact_storage.project_artifact_folder(project_id or self.project.pk))
        return sorted(os.listdir(folder)) if os.path.isdir(folder) else []

    def place(self, name, *, hours_old=0, project_id=None):
        """A file in a project's folder that no row names, as another request still running would leave."""

        folder = self.path(artifact_storage.project_artifact_folder(project_id or self.project.pk))
        os.makedirs(folder, exist_ok=True)
        path = os.path.join(folder, name)
        with open(path, "wb") as handle:
            handle.write(b"PK\x03\x04 synthetic")
        if hours_old:
            self.age(path, hours_old)
        return path

    @staticmethod
    def age(path, hours):
        then = time.time() - hours * 3600
        os.utime(path, (then, then))

    def downloaded(self):
        response = self.http.get(reverse("rolodex:project_firewall_data_download", kwargs={"pk": self.project.pk}))
        self.assertEqual(response.status_code, 200)
        content = b"".join(response.streaming_content)
        return content, hashlib.sha256(content).hexdigest()

    def staging(self):
        """Record the name of every replacement written, as it is written."""

        staged = []
        real = artifact_storage.replace_generated_file

        def spy(artifact_file, *args, **kwargs):
            real(artifact_file, *args, **kwargs)
            staged.append(artifact_file.file.name)

        return mock.patch.object(artifact_storage, "replace_generated_file", side_effect=spy), staged

    def post(self, data):
        url = reverse("rolodex:project_workbook_data_update", kwargs={"pk": self.project.pk})
        return self.http.post(url, data)

    def post_json(self, payload):
        url = reverse("rolodex:project_workbook_data_update", kwargs={"pk": self.project.pk})
        return self.http.post(url, payload, content_type="application/json")

    def endpoint_upload(self, text=ENDPOINT_CSV, domain=DOMAIN):
        data = {"endpoint_csv": script_file_text("endpoint.csv", text)}
        if domain is not None:
            data["domain"] = domain
        return self.post(data)

    def assert_kept_as_it_was(self, staged=()):
        """The row, the name it gives and the bytes there are as before; nothing else is left in the folder."""

        self.assertEqual(self.stored_workbook(), self.original)
        self.assertEqual(self.folder(), [os.path.basename(self.original["name"])])
        for name in staged:
            self.assertNotEqual(name, self.original["name"])
            self.assertFalse(os.path.exists(self.path(name)), name)
        # Read straight from storage above; the download serves those same bytes and changes nothing.
        _content, digest = self.downloaded()
        self.assertEqual(digest, self.original["sha256"])
        self.assertEqual(self.stored_workbook(), self.original)

    # -- refused requests ----------------------------------------------------------

    def test_an_upload_refused_for_its_missing_domain_does_no_work(self):
        refresh = mock.patch.object(
            benchmark_results, "refresh_projections_held", wraps=benchmark_results.refresh_projections_held
        )
        with refresh as refreshed:
            response = self.endpoint_upload(domain=None)
        self.assertEqual(response.status_code, 400, response.content[:300])
        self.assertEqual(response.json()["error"], "A domain name is required for this upload.")
        refreshed.assert_not_called()
        self.assertFalse(self.attack_paths_current())
        self.assert_kept_as_it_was()

    def test_an_upload_refused_after_the_refresh_keeps_the_stored_workbook(self):
        patcher, staged = self.staging()
        with patcher:
            response = self.endpoint_upload(NOT_AN_ENDPOINT_EXPORT)
        self.assertEqual(response.status_code, 400, response.content[:300])
        # The refresh did write the workbook again before the upload was refused.
        self.assertEqual(len(staged), 1)
        self.assertFalse(self.attack_paths_current())
        self.assert_kept_as_it_was(staged)

    def test_a_refresh_that_fails_after_writing_a_replacement_keeps_the_stored_workbook(self):
        real = data_parsers._persist_generated_workbook
        staged = []

        def persist_then_fail(project, artifact_key, temp_path, filename):
            info = real(project, artifact_key, temp_path, filename)
            staged.append(ProjectArtifactFile.objects.get(pk=info["artifact_file_id"]).file.name)
            raise RuntimeError("synthetic cell text")

        failing = mock.patch.object(data_parsers, "_persist_generated_workbook", side_effect=persist_then_fail)
        with self.subTest("an upload the failed refresh does not stop"):
            with failing, mock.patch.object(benchmark_results, "logger") as logged:
                response = self.endpoint_upload()
            self.assertEqual(response.status_code, 200, response.content[:300])
            self.assertIs(response.json()["attack_paths_current"], False)
            self.assertNotIn("synthetic cell text", str(logged.mock_calls))
            self.assertIn(DOMAIN, Project.objects.get(pk=self.project.pk).data_artifacts["endpoint"]["metrics"])
            self.assertEqual(len(staged), 1)
            self.assertFalse(self.attack_paths_current())
            self.assert_kept_as_it_was(staged)
        with self.subTest("the workbook read after a background upload"):
            del staged[:]
            with failing:
                response = self.http.get(
                    reverse("rolodex:project_workbook_data_update", kwargs={"pk": self.project.pk})
                )
            self.assertEqual(response.status_code, 200)
            self.assertIs(response.json()["attack_paths_current"], False)
            self.assertEqual(len(staged), 1)
            self.assert_kept_as_it_was(staged)

    def test_a_save_refused_after_a_completed_refresh_keeps_the_stored_workbook(self):
        # The refresh is kept within the request, then the whole request is rolled back: an
        # override without its reason, on a CA project whose firewall rules score is pre-filled.
        def computed_rules_score():
            OptionScoringMode.objects.create(area="firewall", option="rules", mode="prefill")
            areas = {"areas": {"firewall": {"rules_total": 100, "rules_no_reason": 30, "rules_any_any": 0}}}
            self.assertEqual(self.post_json(areas).status_code, 200)

        self.prepare(ca_project(), before_stale=computed_rules_score)
        before = self.rules_grade()
        patcher, staged = self.staging()
        with patcher:
            response = self.post_json(
                {
                    "scores": {"firewall": {"rules": 2.0}},
                    "scores_shown": {"firewall": {"rules": 1.0}},
                    "score_overrides": {"firewall": ["rules"]},
                }
            )
        self.assertEqual(response.status_code, 400, response.content[:300])
        self.assertEqual(response.json()["field"], "score_override_notes.firewall.rules")
        self.assertEqual(len(staged), 1)
        self.assertFalse(self.attack_paths_current())
        self.assertEqual(self.rules_grade(), before)
        self.assert_kept_as_it_was(staged)

    def rules_grade(self):
        return Project.objects.get(pk=self.project.pk).workbook_data["external_internal_grades"]["firewall"]["rules"]

    # -- kept changes ------------------------------------------------------------

    def test_a_kept_refresh_leaves_only_the_new_workbook_and_spares_other_requests_files(self):
        running = self.place("firewall_metrics-otherrequest.xlsx")
        patcher, staged = self.staging()
        with patcher:
            response = self.endpoint_upload()
        self.assertEqual(response.status_code, 200, response.content[:300])
        self.assertIs(response.json()["attack_paths_current"], True)
        self.assertTrue(self.attack_paths_current())
        self.assertEqual(len(staged), 1)
        current = self.stored_workbook()
        self.assertEqual(current["row"], self.original["row"])
        self.assertEqual(current["name"], staged[0])
        self.assertNotEqual(current["name"], self.original["name"])
        self.assertIsNotNone(current["sha256"])
        self.assertFalse(os.path.exists(self.path(self.original["name"])))
        self.assertTrue(os.path.exists(running))
        self.assertEqual(self.folder(), sorted([os.path.basename(staged[0]), os.path.basename(running)]))
        metrics = Project.objects.get(pk=self.project.pk).data_artifacts["firewall_metrics"]
        self.assertEqual(metrics["xlsx_renderer"], data_parsers.SCANNER_WORKBOOK_RENDERER)
        content, digest = self.downloaded()
        self.assertEqual(digest, current["sha256"])
        assert_literal(self, content)

    def test_several_replacements_in_one_transaction_leave_only_the_one_kept(self):
        patcher, staged = self.staging()
        with self.subTest("two in one transaction"):
            with patcher, transaction.atomic():
                self.rebuild()
                self.rebuild()
            self.assertEqual(len(staged), 2)
            self.assertEqual(self.stored_workbook()["name"], staged[-1])
            self.assertEqual(self.folder(), [os.path.basename(staged[-1])])
        kept = staged[-1]
        with self.subTest("one kept, one rolled back to its savepoint"):
            del staged[:]
            with patcher, transaction.atomic():
                self.rebuild()
                try:
                    with transaction.atomic():
                        self.rebuild()
                        raise Abandoned
                except Abandoned:
                    pass
            self.assertEqual(len(staged), 2)
            self.assertEqual(self.stored_workbook()["name"], staged[0])
            self.assertEqual(self.folder(), [os.path.basename(staged[0])])
            self.assertFalse(os.path.exists(self.path(kept)))
        kept = staged[0]
        with self.subTest("a savepoint kept, then the transaction rolled back"):
            del staged[:]
            try:
                with patcher, transaction.atomic():
                    with transaction.atomic():
                        self.rebuild()
                    raise Abandoned
            except Abandoned:
                pass
            self.assertEqual(len(staged), 1)
            self.assertEqual(self.stored_workbook()["name"], kept)
            self.assertTrue(os.path.exists(self.path(kept)))
            # Outside a request a rollback leaves no commit to settle it: the end of the
            # request, the next commit or the background job's own settle does.
            artifact_storage.settle()
            self.assertEqual(self.folder(), [os.path.basename(kept)])
            self.assertEqual(self.stored_workbook()["name"], kept)

    # -- the sweep ---------------------------------------------------------------

    def test_the_sweep_deletes_only_old_files_no_stored_row_names(self):
        left_behind = self.place("firewall_metrics-leftbehind.xlsx", hours_old=25)
        running = self.place("firewall_metrics-running.xlsx", hours_old=1)
        self.age(self.path(self.original["name"]), 48)
        other = ProjectFactory()
        elsewhere = self.place("firewall_metrics-elsewhere.xlsx", hours_old=25, project_id=other.pk)
        artifact_storage.sweep_project_folder(self.project.pk, default_storage)
        self.assertFalse(os.path.exists(left_behind))
        self.assertTrue(os.path.exists(running))
        self.assertTrue(os.path.exists(elsewhere))
        self.assertEqual(self.stored_workbook(), self.original)
        # The grace is measured from now: a day later the running request's file is left behind too.
        later = artifact_storage.timezone.now() + timedelta(hours=24)
        artifact_storage.sweep_project_folder(self.project.pk, default_storage, now=later)
        self.assertFalse(os.path.exists(running))
        self.assertEqual(self.folder(), [os.path.basename(self.original["name"])])

    def test_a_name_a_stored_row_gives_is_never_deleted_when_settled(self):
        artifact_storage._remember(default_storage, self.original["name"], self.project.pk)
        artifact_storage.settle()
        self.assertEqual(self.stored_workbook(), self.original)
