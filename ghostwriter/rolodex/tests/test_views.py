# Standard Libraries
import base64
import json
import logging
import os
import shutil
import re
import tempfile
from io import BytesIO
from datetime import date, timedelta
from unittest import mock

# Django Imports
from django import forms
from django.contrib.messages import get_messages
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client, TestCase, override_settings
from django.urls import reverse
from django.utils.encoding import force_str
from openpyxl import Workbook, load_workbook

# Ghostwriter Libraries
from ghostwriter.factories import (
    AuxServerAddressFactory,
    ClientContactFactory,
    ClientFactory,
    ClientInviteFactory,
    ClientNoteFactory,
    DocTypeFactory,
    MgrFactory,
    ObjectiveStatusFactory,
    ProjectFactory,
    ProjectInviteFactory,
    ProjectTypeFactory,
    ProjectNoteFactory,
    ProjectAssignmentFactory,
    ProjectObjectiveFactory,
    ReportTemplateFactory,
    ProjectScopeFactory,
    StaticServerFactory,
    UserFactory,
)
from ghostwriter.rolodex.forms_project import (
    ProjectAssignmentFormSet,
    ProjectObjectiveFormSet,
    ProjectScopeFormSet,
    ProjectTargetFormSet,
    WhiteCardFormSet,
)
from ghostwriter.rolodex.data_parsers import (
    NEXPOSE_ARTIFACT_DEFINITIONS,
    SCANNER_WORKBOOK_RENDERER,
    DEFAULT_GENERAL_CAP_MAP,
    normalize_nexpose_artifact_payload,
    normalize_nexpose_artifacts_map,
)
from ghostwriter.rolodex.ip_artifacts import (
    IP_ARTIFACT_DEFINITIONS,
    IP_ARTIFACT_TYPE_EXTERNAL,
    IP_ARTIFACT_TYPE_INTERNAL,
)
from ghostwriter.rolodex.models import (
    ProjectArtifactFile,
    ProjectDataFile,
    VulnerabilityMatrixEntry,
    WebIssueMatrixEntry,
)
from ghostwriter.reporting.models import ReportTemplate
from ghostwriter.rolodex.workbook_defaults import (
    WORKBOOK_DEFAULTS,
    ensure_data_responses_defaults,
)
from ghostwriter.rolodex.templatetags import determine_primary
from ghostwriter.rolodex.views import (
    ProjectWorkbookDataUpdate,
    _build_ai_review_prompt,
    _build_ai_review_sections,
)

logging.disable(logging.CRITICAL)

PASSWORD = "SuperNaturalReporting!"


def assert_default_nexpose_artifacts(testcase, artifacts):
    """Assert that the provided ``artifacts`` contain empty Nexpose placeholders."""

    for definition in NEXPOSE_ARTIFACT_DEFINITIONS.values():
        artifact = artifacts.get(definition["artifact_key"])
        testcase.assertIsNotNone(
            artifact,
            msg=f"Missing Nexpose artifact for {definition['artifact_key']}",
        )
        normalized = normalize_nexpose_artifact_payload(artifact)
        testcase.assertEqual(normalized.get("label"), definition["label"])
        for severity_key in ("high", "med", "low"):
            group = normalized.get(severity_key)
            testcase.assertIsNotNone(group)
            testcase.assertEqual(group["total_unique"], 0)
            testcase.assertEqual(group["items"], [])


class IndexViewTests(TestCase):
    """Collection of tests for :view:`rolodex.index`."""

    @classmethod
    def setUpTestData(cls):
        cls.user = UserFactory(password=PASSWORD)
        cls.uri = reverse("rolodex:index")
        cls.redirect_uri = reverse("home:dashboard")

    def setUp(self):
        self.client = Client()
        self.client_auth = Client()
        self.assertTrue(self.client_auth.login(username=self.user.username, password=PASSWORD))

    def test_view_uri_exists_at_desired_location(self):
        response = self.client_auth.post(self.uri)
        self.assertRedirects(response, self.redirect_uri)

    def test_view_requires_login(self):
        response = self.client.get(self.uri)
        self.assertEqual(response.status_code, 302)


# Tests related to custom template tags and filters


class TemplateTagTests(TestCase):
    """Collection of tests for custom template tags."""

    @classmethod
    def setUpTestData(cls):
        cls.ProjectObjective = ProjectObjectiveFactory._meta.model
        cls.project = ProjectFactory()
        for x in range(3):
            ProjectObjectiveFactory(project=cls.project)

        cls.server = StaticServerFactory()
        cls.aux_address_1 = AuxServerAddressFactory(static_server=cls.server, ip_address="1.1.1.1", primary=True)
        cls.aux_address_2 = AuxServerAddressFactory(static_server=cls.server, ip_address="1.1.1.2", primary=False)

        cls.scope = ProjectScopeFactory(
            project=cls.project,
            scope="1.1.1.1\r\n1.1.1.2\r\n1.1.1.3\r\n1.1.1.4\r\n1.1.1.5",
        )

    def setUp(self):
        pass

    def test_tags(self):
        queryset = self.ProjectObjective.objects.all()

        obj_dict = determine_primary.group_by_priority(queryset)
        self.assertEqual(len(obj_dict), 3)

        for group in obj_dict:
            self.assertEqual(determine_primary.get_item(obj_dict, group), obj_dict.get(group))

        future_date = date.today() + timedelta(days=10)
        self.assertEqual(determine_primary.plus_days(date.today(), 10), future_date)
        self.assertEqual(determine_primary.days_left(future_date), 10)

        self.assertEqual(determine_primary.get_primary_address(self.server), "1.1.1.1")

        self.assertEqual(
            determine_primary.get_scope_preview(self.scope.scope, 5),
            "1.1.1.1\n1.1.1.2\n1.1.1.3\n1.1.1.4\n1.1.1.5",
        )
        self.assertEqual(determine_primary.get_scope_preview(self.scope.scope, 2), "1.1.1.1\n1.1.1.2")


# Tests related to misc views


class RollCodenameViewTests(TestCase):
    """Collection of tests for :view:`rolodex.roll_codename`."""

    @classmethod
    def setUpTestData(cls):
        cls.user = UserFactory(password=PASSWORD)
        cls.uri = reverse("rolodex:ajax_roll_codename")

    def setUp(self):
        self.client = Client()
        self.client_auth = Client()
        self.assertTrue(self.client_auth.login(username=self.user.username, password=PASSWORD))

    def test_view_uri_exists_at_desired_location(self):
        response = self.client_auth.get(self.uri)
        self.assertEqual(response.status_code, 200)

    def test_view_requires_login(self):
        response = self.client.get(self.uri)
        self.assertEqual(response.status_code, 302)


# Tests related to :model:`rolodex.ProjectObjective`


class ProjectObjectiveStatusUpdateViewTests(TestCase):
    """Collection of tests for :view:`rolodex.ProjectObjectiveStatusUpdate`."""

    @classmethod
    def setUpTestData(cls):
        cls.active = ObjectiveStatusFactory(objective_status="Active")
        cls.in_progress = ObjectiveStatusFactory(objective_status="In Progress")
        cls.missed = ObjectiveStatusFactory(objective_status="Missed")
        cls.objective = ProjectObjectiveFactory(status=cls.active)
        cls.user = UserFactory(password=PASSWORD)
        cls.user_mgr = UserFactory(password=PASSWORD, role="manager")
        cls.uri = reverse("rolodex:ajax_set_objective_status", kwargs={"pk": cls.objective.pk})

    def setUp(self):
        self.client = Client()
        self.client_auth = Client()
        self.client_mgr = Client()
        self.client_auth.login(username=self.user.username, password=PASSWORD)
        self.assertTrue(self.client_auth.login(username=self.user.username, password=PASSWORD))
        self.client_mgr.login(username=self.user_mgr.username, password=PASSWORD)
        self.assertTrue(self.client_mgr.login(username=self.user_mgr.username, password=PASSWORD))

    def test_view_uri_exists_at_desired_location(self):
        response = self.client_mgr.post(self.uri)
        self.assertEqual(response.status_code, 200)
        self.assertJSONEqual(
            force_str(response.content),
            {
                "result": "success",
                "status": f"{self.in_progress}",
            },
        )

        self.objective.refresh_from_db()
        self.assertEqual(self.objective.status, self.in_progress)

        response = self.client_mgr.post(self.uri)
        self.assertEqual(response.status_code, 200)
        self.assertJSONEqual(
            force_str(response.content),
            {
                "result": "success",
                "status": f"{self.missed}",
            },
        )

        self.objective.refresh_from_db()
        self.assertEqual(self.objective.status, self.missed)

        response = self.client_mgr.post(self.uri)
        self.assertEqual(response.status_code, 200)
        self.assertJSONEqual(
            force_str(response.content),
            {
                "result": "success",
                "status": f"{self.active}",
            },
        )

        self.objective.refresh_from_db()
        self.assertEqual(self.objective.status, self.active)

    def test_view_requires_login_and_permissions(self):
        response = self.client.get(self.uri)
        self.assertEqual(response.status_code, 302)

        response = self.client_auth.get(self.uri)
        self.assertEqual(response.status_code, 403)


class ProjectObjectiveToggleViewTests(TestCase):
    """Collection of tests for :view:`rolodex.ProjectStatusToggle`."""

    @classmethod
    def setUpTestData(cls):
        cls.objective = ProjectObjectiveFactory(complete=False)
        cls.user = UserFactory(password=PASSWORD)
        cls.user_mgr = UserFactory(password=PASSWORD, role="manager")
        cls.uri = reverse("rolodex:ajax_toggle_project_objective", kwargs={"pk": cls.objective.pk})

    def setUp(self):
        self.client = Client()
        self.client_auth = Client()
        self.client_mgr = Client()
        self.client_auth.login(username=self.user.username, password=PASSWORD)
        self.assertTrue(self.client_auth.login(username=self.user.username, password=PASSWORD))
        self.client_mgr.login(username=self.user_mgr.username, password=PASSWORD)
        self.assertTrue(self.client_mgr.login(username=self.user_mgr.username, password=PASSWORD))

    def test_view_uri_exists_at_desired_location(self):
        data = {
            "result": "success",
            "message": "Objective successfully marked as complete.",
            "toggle": 1,
        }
        self.objective.complete = False
        self.objective.save()

        response = self.client_mgr.post(self.uri)
        self.assertEqual(response.status_code, 200)
        self.assertJSONEqual(force_str(response.content), data)

        self.objective.refresh_from_db()
        self.assertEqual(self.objective.complete, True)

        data = {
            "result": "success",
            "message": "Objective successfully marked as incomplete.",
            "toggle": 0,
        }
        response = self.client_mgr.post(self.uri)
        self.assertJSONEqual(force_str(response.content), data)

        self.objective.refresh_from_db()
        self.assertEqual(self.objective.complete, False)

    def test_view_requires_login_and_permissions(self):
        response = self.client.get(self.uri)
        self.assertEqual(response.status_code, 302)

        response = self.client_auth.get(self.uri)
        self.assertEqual(response.status_code, 403)


# Tests related to :model:`rolodex.Project`


class ProjectStatusToggleViewTests(TestCase):
    """Collection of tests for :view:`rolodex.ProjectStatusToggle`."""

    @classmethod
    def setUpTestData(cls):
        cls.project = ProjectFactory(complete=False)
        cls.user = UserFactory(password=PASSWORD)
        cls.user_mgr = UserFactory(password=PASSWORD, role="manager")
        cls.uri = reverse("rolodex:ajax_toggle_project", kwargs={"pk": cls.project.pk})

    def setUp(self):
        self.client = Client()
        self.client_auth = Client()
        self.client_mgr = Client()
        self.client_auth.login(username=self.user.username, password=PASSWORD)
        self.assertTrue(self.client_auth.login(username=self.user.username, password=PASSWORD))
        self.client_mgr.login(username=self.user_mgr.username, password=PASSWORD)
        self.assertTrue(self.client_mgr.login(username=self.user_mgr.username, password=PASSWORD))

    def test_view_uri_exists_at_desired_location(self):
        data = {
            "result": "success",
            "message": "Project successfully marked as complete.",
            "status": "Complete",
            "toggle": 1,
        }
        self.project.complete = False
        self.project.save()

        response = self.client_mgr.post(self.uri)
        self.assertEqual(response.status_code, 200)
        self.assertJSONEqual(force_str(response.content), data)

        self.project.refresh_from_db()
        self.assertEqual(self.project.complete, True)

        data = {
            "result": "success",
            "message": "Project successfully marked as incomplete.",
            "status": "In Progress",
            "toggle": 0,
        }
        response = self.client_mgr.post(self.uri)
        self.assertJSONEqual(force_str(response.content), data)

        self.project.refresh_from_db()
        self.assertEqual(self.project.complete, False)

    def test_view_requires_login_and_permissions(self):
        response = self.client.get(self.uri)
        self.assertEqual(response.status_code, 302)

        response = self.client_auth.get(self.uri)
        self.assertEqual(response.status_code, 403)


# Tests related to :model:`rolodex.ProjectScope`


class ProjectScopeExportViewTests(TestCase):
    """Collection of tests for :view:`rolodex.ProjectScopeExport`."""

    @classmethod
    def setUpTestData(cls):
        cls.user = UserFactory(password=PASSWORD)
        cls.user_mgr = UserFactory(password=PASSWORD, role="manager")
        cls.scope = ProjectScopeFactory(name="TestScope")
        cls.uri = reverse("rolodex:ajax_export_project_scope", kwargs={"pk": cls.scope.pk})

    def setUp(self):
        self.client = Client()
        self.client_auth = Client()
        self.client_mgr = Client()
        self.client_auth.login(username=self.user.username, password=PASSWORD)
        self.assertTrue(self.client_auth.login(username=self.user.username, password=PASSWORD))
        self.client_mgr.login(username=self.user_mgr.username, password=PASSWORD)
        self.assertTrue(self.client_mgr.login(username=self.user_mgr.username, password=PASSWORD))

    def test_view_uri_exists_at_desired_location(self):
        response = self.client_mgr.get(self.uri)
        self.assertEqual(response.status_code, 200)

    def test_view_requires_login_and_permissions(self):
        response = self.client.get(self.uri)
        self.assertEqual(response.status_code, 302)

        response = self.client_auth.get(self.uri)
        self.assertEqual(response.status_code, 403)

    def test_download_success(self):
        response = self.client_mgr.get(self.uri)
        self.assertEqual(response.status_code, 200)

        self.assertEqual(response.get("Content-Disposition"), f'attachment; filename="{self.scope.name}_scope.txt"')


class ClientNoteUpdateTests(TestCase):
    """Collection of tests for :view:`rolodex.ClientNoteUpdate`."""

    @classmethod
    def setUpTestData(cls):
        cls.ClientNote = ClientNoteFactory._meta.model
        cls.user = UserFactory(password=PASSWORD)
        cls.note = ClientNoteFactory(operator=cls.user)
        cls.uri = reverse("rolodex:client_note_edit", kwargs={"pk": cls.note.pk})
        cls.other_user_note = ClientNoteFactory()
        cls.other_user_uri = reverse("rolodex:client_note_edit", kwargs={"pk": cls.other_user_note.pk})

    def setUp(self):
        self.client = Client()
        self.client_auth = Client()
        self.client_auth.login(username=self.user.username, password=PASSWORD)
        self.assertTrue(self.client_auth.login(username=self.user.username, password=PASSWORD))

    def test_view_uri_exists_at_desired_location(self):
        response = self.client_auth.get(self.uri)
        self.assertEqual(response.status_code, 200)

    def test_view_permissions(self):
        response = self.client_auth.get(self.other_user_uri)
        self.assertEqual(response.status_code, 302)

    def test_view_requires_login(self):
        response = self.client.get(self.uri)
        self.assertEqual(response.status_code, 302)


class ClientNoteDeleteTests(TestCase):
    """Collection of tests for :view:`rolodex.ClientNoteDelete`."""

    @classmethod
    def setUpTestData(cls):
        cls.ClientNote = ClientNoteFactory._meta.model
        cls.user = UserFactory(password=PASSWORD)

    def setUp(self):
        self.client = Client()
        self.client_auth = Client()
        self.client_auth.login(username=self.user.username, password=PASSWORD)
        self.assertTrue(self.client_auth.login(username=self.user.username, password=PASSWORD))

    def test_view_uri_exists_at_desired_location(self):
        self.ClientNote.objects.all().delete()
        note = ClientNoteFactory(operator=self.user)
        uri = reverse("rolodex:ajax_delete_client_note", kwargs={"pk": note.pk})

        self.assertEqual(len(self.ClientNote.objects.all()), 1)

        response = self.client_auth.post(uri)
        self.assertEqual(response.status_code, 200)

        data = {"result": "success", "message": "Note successfully deleted!"}
        self.assertJSONEqual(force_str(response.content), data)

        self.assertEqual(len(self.ClientNote.objects.all()), 0)

    def test_view_permissions(self):
        note = ClientNoteFactory()
        uri = reverse("rolodex:ajax_delete_client_note", kwargs={"pk": note.pk})

        response = self.client_auth.post(uri)
        self.assertEqual(response.status_code, 302)

    def test_view_requires_login(self):
        note = ClientNoteFactory()
        uri = reverse("rolodex:ajax_delete_client_note", kwargs={"pk": note.pk})

        response = self.client.post(uri)
        self.assertEqual(response.status_code, 302)


class ProjectNoteUpdateTests(TestCase):
    """Collection of tests for :view:`rolodex.ProjectNoteUpdate`."""

    @classmethod
    def setUpTestData(cls):
        cls.ProjectNote = ProjectNoteFactory._meta.model
        cls.user = UserFactory(password=PASSWORD)
        cls.note = ProjectNoteFactory(operator=cls.user)
        cls.uri = reverse("rolodex:project_note_edit", kwargs={"pk": cls.note.pk})
        cls.other_user_note = ProjectNoteFactory()
        cls.other_user_uri = reverse("rolodex:project_note_edit", kwargs={"pk": cls.other_user_note.pk})

    def setUp(self):
        self.client = Client()
        self.client_auth = Client()
        self.client_auth.login(username=self.user.username, password=PASSWORD)
        self.assertTrue(self.client_auth.login(username=self.user.username, password=PASSWORD))

    def test_view_uri_exists_at_desired_location(self):
        response = self.client_auth.get(self.uri)
        self.assertEqual(response.status_code, 200)

    def test_view_permissions(self):
        response = self.client_auth.get(self.other_user_uri)
        self.assertEqual(response.status_code, 302)

    def test_view_requires_login(self):
        response = self.client.get(self.uri)
        self.assertEqual(response.status_code, 302)


class ProjectNoteDeleteTests(TestCase):
    """Collection of tests for :view:`rolodex.ProjectNoteDelete`."""

    @classmethod
    def setUpTestData(cls):
        cls.ProjectNote = ProjectNoteFactory._meta.model
        cls.user = UserFactory(password=PASSWORD)

    def setUp(self):
        self.client = Client()
        self.client_auth = Client()
        self.client_auth.login(username=self.user.username, password=PASSWORD)
        self.assertTrue(self.client_auth.login(username=self.user.username, password=PASSWORD))

    def test_view_uri_exists_at_desired_location(self):
        self.ProjectNote.objects.all().delete()
        note = ProjectNoteFactory(operator=self.user)
        uri = reverse("rolodex:ajax_delete_project_note", kwargs={"pk": note.pk})

        self.assertEqual(len(self.ProjectNote.objects.all()), 1)

        response = self.client_auth.post(uri)
        self.assertEqual(response.status_code, 200)

        data = {"result": "success", "message": "Note successfully deleted!"}
        self.assertJSONEqual(force_str(response.content), data)

        self.assertEqual(len(self.ProjectNote.objects.all()), 0)

    def test_view_permissions(self):
        note = ProjectNoteFactory()
        uri = reverse("rolodex:ajax_delete_project_note", kwargs={"pk": note.pk})

        response = self.client_auth.post(uri)
        self.assertEqual(response.status_code, 302)

    def test_view_requires_login(self):
        note = ProjectNoteFactory()
        uri = reverse("rolodex:ajax_delete_project_note", kwargs={"pk": note.pk})

        response = self.client.post(uri)
        self.assertEqual(response.status_code, 302)


class ProjectCreateTests(TestCase):
    """Collection of tests for :view:`rolodex.ProjectCreate`."""

    @classmethod
    def setUpTestData(cls):
        cls.Project = ProjectFactory._meta.model
        cls.user = UserFactory(password=PASSWORD)
        cls.mgr_user = UserFactory(password=PASSWORD, role="manager")
        cls.project_client = ClientFactory()
        cls.uri = reverse("rolodex:project_create", kwargs={"pk": cls.project_client.pk})
        cls.no_client_uri = reverse("rolodex:project_create_no_client")
        cls.client_cancel_uri = reverse("rolodex:client_detail", kwargs={"pk": cls.project_client.pk})
        cls.no_client_cancel_uri = reverse("rolodex:projects")

    def setUp(self):
        self.client = Client()
        self.client_auth = Client()
        self.client_mgr = Client()
        self.assertTrue(self.client_auth.login(username=self.user.username, password=PASSWORD))
        self.assertTrue(self.client_mgr.login(username=self.mgr_user.username, password=PASSWORD))

    def test_view_uri_exists_at_desired_location(self):
        response = self.client_mgr.get(self.uri)
        self.assertEqual(response.status_code, 200)
        response = self.client_mgr.get(self.no_client_uri)
        self.assertEqual(response.status_code, 200)

    def test_view_requires_login_and_permissions(self):
        response = self.client.get(self.uri)
        self.assertEqual(response.status_code, 302)
        response = self.client.get(self.no_client_uri)
        self.assertEqual(response.status_code, 302)

        response = self.client_auth.get(self.uri)
        self.assertEqual(response.status_code, 302)
        response = self.client_auth.get(self.no_client_uri)
        self.assertEqual(response.status_code, 302)

    def test_view_uses_correct_template(self):
        response = self.client_mgr.get(self.uri)
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "rolodex/project_form.html")

    def test_custom_context_exists(self):
        response = self.client_mgr.get(self.uri)
        self.assertEqual(response.status_code, 200)

        self.assertIn("assignments", response.context)
        self.assertIn("cancel_link", response.context)

        self.assertTrue(isinstance(response.context["assignments"], ProjectAssignmentFormSet))
        self.assertTrue(isinstance(response.context["assignments"], ProjectAssignmentFormSet))
        self.assertEqual(response.context["cancel_link"], self.client_cancel_uri)

        response = self.client_mgr.get(self.no_client_uri)
        self.assertEqual(response.context["cancel_link"], self.no_client_cancel_uri)

    def test_initial_form_values(self):
        response = self.client_mgr.get(self.uri)
        self.assertEqual(response.status_code, 200)
        self.assertIn("client", response.context["form"].initial)
        self.assertIn("codename", response.context["form"].initial)
        self.assertEqual(response.context["client"], self.project_client)

        response = self.client_mgr.get(self.no_client_uri)
        self.assertIn("client", response.context["form"].initial)
        self.assertEqual(response.context["client"], "")


class ProjectComponentsUpdateTests(TestCase):
    """Collection of tests for :view:`rolodex.ProjectComponentsUpdate`."""

    @classmethod
    def setUpTestData(cls):
        cls.Project = ProjectFactory._meta.model
        cls.user = UserFactory(password=PASSWORD)
        cls.mgr_user = UserFactory(password=PASSWORD, role="manager")
        cls.project = ProjectFactory()
        cls.uri = reverse("rolodex:project_component_update", kwargs={"pk": cls.project.pk})
        cls.cancel_uri = reverse("rolodex:project_detail", kwargs={"pk": cls.project.pk})

    def setUp(self):
        self.client = Client()
        self.client_auth = Client()
        self.client_mgr = Client()
        self.assertTrue(self.client_auth.login(username=self.user.username, password=PASSWORD))
        self.assertTrue(self.client_mgr.login(username=self.mgr_user.username, password=PASSWORD))

    def test_view_uri_exists_at_desired_location(self):
        response = self.client_mgr.get(self.uri)
        self.assertEqual(response.status_code, 200)

    def test_view_requires_login_and_permissions(self):
        response = self.client.get(self.uri)
        self.assertEqual(response.status_code, 302)

        response = self.client_auth.get(self.uri)
        self.assertEqual(response.status_code, 302)

    def test_view_uses_correct_template(self):
        response = self.client_mgr.get(self.uri)
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "rolodex/project_form.html")

    def test_custom_context_exists(self):
        response = self.client_mgr.get(self.uri)
        self.assertEqual(response.status_code, 200)

        self.assertIn("objectives", response.context)
        self.assertIn("scopes", response.context)
        self.assertIn("targets", response.context)
        self.assertIn("whitecards", response.context)
        self.assertIn("cancel_link", response.context)

        self.assertTrue(isinstance(response.context["objectives"], ProjectObjectiveFormSet))
        self.assertTrue(isinstance(response.context["scopes"], ProjectScopeFormSet))
        self.assertTrue(isinstance(response.context["targets"], ProjectTargetFormSet))
        self.assertTrue(isinstance(response.context["whitecards"], WhiteCardFormSet))
        self.assertEqual(response.context["cancel_link"], self.cancel_uri)


class ClientListViewTests(TestCase):
    """Collection of tests for :view:`rolodex.ClientListView`."""

    @classmethod
    def setUpTestData(cls):
        client_1 = ClientFactory(name="SpecterOps", short_name="SO", codename="BloodHound")
        client_2 = ClientFactory(name="SpecterPops", short_name="SP", codename="Ghost")
        ClientFactory(name="Test", short_name="TST", codename="Popsicle")
        cls.user = UserFactory(password=PASSWORD)
        cls.assign_user = UserFactory(password=PASSWORD)
        cls.mgr_user = UserFactory(password=PASSWORD, role="manager")
        cls.uri = reverse("rolodex:clients")
        ClientInviteFactory(user=cls.user, client=client_1)
        p = ProjectFactory(client=client_2)
        ProjectAssignmentFactory(project=p, operator=cls.assign_user)

    def setUp(self):
        self.client = Client()
        self.client_auth = Client()
        self.client_mgr = Client()
        self.client_assign = Client()
        self.assertTrue(self.client_auth.login(username=self.user.username, password=PASSWORD))
        self.assertTrue(self.client_mgr.login(username=self.mgr_user.username, password=PASSWORD))
        self.assertTrue(self.client_assign.login(username=self.assign_user.username, password=PASSWORD))

    def test_view_uri_exists_at_desired_location(self):
        response = self.client_auth.get(self.uri)
        self.assertEqual(response.status_code, 200)

    def test_view_requires_login(self):
        response = self.client.get(self.uri)
        self.assertEqual(response.status_code, 302)

    def test_view_uses_correct_template(self):
        response = self.client_auth.get(self.uri)
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "rolodex/client_list.html")

    def test_client_filtering(self):
        response = self.client_mgr.get(self.uri)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.context["filter"].qs), 3)

        response = self.client_auth.get(self.uri)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.context["filter"].qs), 1)
        self.assertEqual(response.context["filter"].qs[0].name, "SpecterOps")

        response = self.client_assign.get(self.uri)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.context["filter"].qs), 1)
        self.assertEqual(response.context["filter"].qs[0].name, "SpecterPops")

        response = self.client_mgr.get(f"{self.uri}?name=SpecterOps")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.context["filter"].qs), 1)

        response = self.client_mgr.get(f"{self.uri}?name=pops")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.context["filter"].qs), 2)


class ClientDetailViewTest(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.client = ClientFactory(name="SpecterOps", short_name="SO", codename="BloodHound")
        cls.user = UserFactory(password=PASSWORD)
        cls.mgr_user = UserFactory(password=PASSWORD, role="manager")
        cls.invited_user = UserFactory(password=PASSWORD)
        cls.project_assigned = ProjectFactory(client=cls.client)
        cls.project_unassigned = ProjectFactory(client=cls.client)
        ProjectAssignmentFactory(project=cls.project_assigned, operator=cls.user)
        ClientInviteFactory(client=cls.client, user=cls.invited_user)
        cls.uri = reverse("rolodex:client_detail", kwargs={"pk": cls.client.pk})

    def setUp(self):
        self.client = Client()
        self.client_mgr = Client()
        self.client_invited = Client()
        self.assertTrue(self.client.login(username=self.user.username, password=PASSWORD))
        self.assertTrue(self.client_mgr.login(username=self.mgr_user.username, password=PASSWORD))
        self.assertTrue(self.client_invited.login(username=self.invited_user.username, password=PASSWORD))

    # This test is valid, but we are currently passing all projects to the template
    # Projects the user cannot access are filtered in the template
    # def test_projects_assigned_only(self):
    #     response = self.client.get(self.uri)
    #     self.assertEqual(response.status_code, 200)
    #     self.assertEqual(set(response.context["projects"]), {self.project_assigned})

    def test_projects_staff_all(self):
        response = self.client_mgr.get(self.uri)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(set(response.context["projects"]), {self.project_assigned, self.project_unassigned})

    def test_projects_invited_all(self):
        response = self.client_invited.get(self.uri)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(set(response.context["projects"]), {self.project_assigned, self.project_unassigned})


class ProjectListViewTests(TestCase):
    """Collection of tests for :view:`rolodex.ProjectListView`."""

    @classmethod
    def setUpTestData(cls):
        client_1 = ClientFactory(name="SpecterOps", short_name="SO", codename="BloodHound")
        client_2 = ClientFactory(name="SpecterPops", short_name="SP", codename="Ghost")
        client_3 = ClientFactory(name="Test", short_name="TST", codename="Popsicle")
        project_1 = ProjectFactory(codename="P1", client=client_1)
        project_2 = ProjectFactory(codename="P2", client=client_2)
        ProjectFactory(codename="P2", client=client_3)
        cls.user = UserFactory(password=PASSWORD)
        cls.assign_user = UserFactory(password=PASSWORD)
        cls.mgr_user = UserFactory(password=PASSWORD, role="manager")
        cls.uri = reverse("rolodex:projects")
        ClientInviteFactory(user=cls.user, client=client_1)
        ProjectInviteFactory(user=cls.user, project=project_2)
        ProjectAssignmentFactory(project=project_1, operator=cls.assign_user)

    def setUp(self):
        self.client = Client()
        self.client_auth = Client()
        self.client_mgr = Client()
        self.client_assign = Client()
        self.assertTrue(self.client_auth.login(username=self.user.username, password=PASSWORD))
        self.assertTrue(self.client_mgr.login(username=self.mgr_user.username, password=PASSWORD))
        self.assertTrue(self.client_assign.login(username=self.assign_user.username, password=PASSWORD))

    def test_view_uri_exists_at_desired_location(self):
        response = self.client_auth.get(self.uri)
        self.assertEqual(response.status_code, 200)

    def test_view_requires_login(self):
        response = self.client.get(self.uri)
        self.assertEqual(response.status_code, 302)

    def test_view_uses_correct_template(self):
        response = self.client_auth.get(self.uri)
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "rolodex/project_list.html")

    def test_client_filtering(self):
        response = self.client_mgr.get(self.uri)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.context["filter"].qs), 3)

        response = self.client_auth.get(self.uri)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.context["filter"].qs), 2)

        response = self.client_assign.get(self.uri)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.context["filter"].qs), 1)
        self.assertEqual(response.context["filter"].qs[0].codename, "P1")

        response = self.client_mgr.get(f"{self.uri}?client=SpecterOps")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.context["filter"].qs), 1)

        response = self.client_mgr.get(f"{self.uri}?client=pops")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.context["filter"].qs), 2)

    def test_codename_filtering(self):
        response = self.client_mgr.get(self.uri)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.context["filter"].qs), 3)

        response = self.client_mgr.get(f"{self.uri}?codename=p")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.context["filter"].qs), 3)

        response = self.client_mgr.get(f"{self.uri}?codename=p1")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.context["filter"].qs), 1)

    def test_date_sort_attribute_in_template(self):
        """Test that execution window cells have data-text attribute for locale-independent sorting."""
        response = self.client_mgr.get(self.uri)
        self.assertEqual(response.status_code, 200)

        # Check that the response contains data-text attribute with ISO date format
        content = response.content.decode('utf-8')
        self.assertIn('data-text="', content, "data-text attribute should be present in the template")

        # Verify each project in the queryset has its start_date in the data-text attribute
        for project in response.context["filter"].qs:
            expected_sort_value = project.start_date.strftime("%Y-%m-%d")
            self.assertIn(f'data-text="{expected_sort_value}"', content,
                         f"Project {project.codename} should have data-text attribute with ISO date {expected_sort_value}")


class AssignProjectContactViewTests(TestCase):
    """Collection of tests for :view:`rolodex.AssignProjectContact`."""

    @classmethod
    def setUpTestData(cls):
        cls.project = ProjectFactory()
        cls.contact = ClientContactFactory(client=cls.project.client)
        cls.other_contact = ClientContactFactory()
        cls.user = UserFactory(password=PASSWORD)
        cls.user_mgr = UserFactory(password=PASSWORD, role="manager")
        cls.uri = reverse("rolodex:ajax_assign_project_contact", kwargs={"pk": cls.project.pk})

    def setUp(self):
        self.client = Client()
        self.client_auth = Client()
        self.client_mgr = Client()
        self.client_auth.login(username=self.user.username, password=PASSWORD)
        self.assertTrue(self.client_auth.login(username=self.user.username, password=PASSWORD))
        self.client_mgr.login(username=self.user_mgr.username, password=PASSWORD)
        self.assertTrue(self.client_mgr.login(username=self.user_mgr.username, password=PASSWORD))

    def test_view_uri_exists_at_desired_location(self):
        data = {
            "result": "success",
            "message": f"{self.contact.name} successfully added to your project.",
        }
        response = self.client_mgr.post(self.uri, {"contact": self.contact.pk})
        self.assertEqual(response.status_code, 200)
        self.assertJSONEqual(force_str(response.content), data)

    def test_view_requires_login_and_permissions(self):
        response = self.client.post(self.uri, {"contact": self.contact.pk})
        self.assertEqual(response.status_code, 302)

        response = self.client_auth.post(self.uri, {"contact": self.contact.pk})
        self.assertEqual(response.status_code, 403)

        ProjectAssignmentFactory(project=self.project, operator=self.user)
        response = self.client_auth.post(self.uri, {"contact": self.other_contact.pk})
        self.assertEqual(response.status_code, 403)
        response = self.client_auth.post(self.uri, {"contact": self.contact.pk})
        self.assertEqual(response.status_code, 200)

    def test_invalid_contact_id(self):
        data = {
            "result": "error",
            "message": "Submitted contact ID was not an integer.",
        }
        response = self.client_mgr.post(self.uri, {"contact": "foo"})
        self.assertEqual(response.status_code, 200)
        self.assertJSONEqual(force_str(response.content), data)

        data = {
            "result": "error",
            "message": "You must choose a contact.",
        }
        response = self.client_mgr.post(self.uri, {"contact": -1})
        self.assertEqual(response.status_code, 200)
        self.assertJSONEqual(force_str(response.content), data)


class ProjectDetailViewTests(TestCase):
    """Collection of tests for :view:`rolodex.ProjectDetailView`."""

    @classmethod
    def setUpTestData(cls):
        cls.user = UserFactory(password=PASSWORD)
        cls.user_mgr = UserFactory(password=PASSWORD, role="manager")
        cls.project = ProjectFactory()
        cls.uri = reverse("rolodex:project_detail", kwargs={"pk": cls.project.pk})

    def setUp(self):
        self.client = Client()
        self.client_auth = Client()
        self.client_mgr = Client()
        self.assertTrue(self.client_auth.login(username=self.user.username, password=PASSWORD))
        self.assertTrue(self.client_mgr.login(username=self.user_mgr.username, password=PASSWORD))

    def test_view_uri_exists_at_desired_location(self):
        response = self.client_mgr.get(self.uri)
        self.assertEqual(response.status_code, 200)

    def test_view_requires_login_and_permissions(self):
        response = self.client.get(self.uri)
        self.assertEqual(response.status_code, 302)

        response = self.client_mgr.get(self.uri)
        self.assertEqual(response.status_code, 200)

        response = self.client_auth.get(self.uri)
        self.assertEqual(response.status_code, 302)
        ProjectAssignmentFactory(project=self.project, operator=self.user)
        response = self.client_auth.get(self.uri)
        self.assertEqual(response.status_code, 200)

    def test_workbook_sections_skipped_when_no_legacy_workbook_file(self):
        # build_workbook_sections() does a full recursive walk of the entire
        # workbook_data tree, and its result is only ever rendered when the
        # legacy `workbook_file` upload is set. No project uses that field
        # anymore, so the expensive computation should be skipped entirely
        # rather than paying its cost (which scales with workbook_data size)
        # on every page load for a result nothing displays.
        self.project.workbook_data = {"ad": {"domains": [{"domain": "corp.example.com"}]}}
        self.project.save(update_fields=["workbook_data"])

        with mock.patch(
            "ghostwriter.rolodex.views.build_workbook_sections"
        ) as mock_build_sections:
            response = self.client_mgr.get(self.uri)

        self.assertEqual(response.status_code, 200)
        mock_build_sections.assert_not_called()
        self.assertEqual(response.context["workbook_sections"], [])

    def test_workbook_sections_computed_when_legacy_workbook_file_present(self):
        self.project.workbook_file = SimpleUploadedFile(
            "workbook.json", b"{}", content_type="application/json"
        )
        self.project.save(update_fields=["workbook_file"])

        with mock.patch(
            "ghostwriter.rolodex.views.build_workbook_sections", return_value=["fake-section"]
        ) as mock_build_sections:
            response = self.client_mgr.get(self.uri)

        self.assertEqual(response.status_code, 200)
        mock_build_sections.assert_called_once()
        self.assertEqual(response.context["workbook_sections"], ["fake-section"])

    def test_detail_view_shows_nexpose_missing_warning_and_button(self):
        self.project.workbook_data = {"external_nexpose": {"total": 1}}
        self.project.data_artifacts = {
            "external_nexpose_findings": {"findings": [], "software": []},
            "nexpose_matrix_gaps": {
                "missing_by_artifact": {
                    "external_nexpose_findings": {
                        "entries": [
                            {
                                "Vulnerability": "Missing Vuln",
                                "CVE": "http://web.nvd.nist.gov/view/vuln/detail?vulnId=CVE-2020-0001",
                            }
                        ]
                    }
                }
            },
        }
        self.project.save(update_fields=["workbook_data", "data_artifacts"])

        response = self.client_mgr.get(self.uri)
        self.assertContains(
            response,
            "Missing Nexpose issues identified! Update the matrix and re-upload",
        )
        self.assertContains(response, "Download Missing")
        self.assertContains(response, "?artifact=external_nexpose_findings")

    def test_detail_view_shows_web_issue_missing_warning_and_button(self):
        self.project.workbook_data = {"web": {"combined_unique": 1}}
        self.project.data_artifacts = {
            "web_issue_matrix_gaps": {
                "entries": [
                    {"issue": "Unhandled Issue", "impact": "", "fix": ""},
                ]
            }
        }
        self.project.save(update_fields=["workbook_data", "data_artifacts"])

        response = self.client_mgr.get(self.uri)
        self.assertContains(
            response, "Missing Web issues identified! Update the matrix and re-upload"
        )
        self.assertContains(response, "Download Missing")
        self.assertContains(
            response,
            reverse(
                "rolodex:project_web_issue_missing_download", kwargs={"pk": self.project.pk}
            ),
        )

    def test_processed_data_tab_shows_metrics_card(self):
        workbook_b64 = base64.b64encode(b"PK\x03\x04").decode("ascii")
        self.project.data_artifacts = {
            "external_nexpose_metrics": {
                "summary": {
                    "total": 4,
                    "total_high": 2,
                    "total_med": 1,
                    "total_low": 1,
                    "unique": 3,
                    "unique_high_med": 3,
                    "total_ood": 1,
                    "total_isc": 1,
                    "total_iwc": 1,
                },
                "xlsx_base64": workbook_b64,
            }
        }
        self.project.save(update_fields=["data_artifacts"])

        response = self.client_mgr.get(self.uri)
        self.assertContains(response, "Processed Data")
        self.assertContains(response, "Total Count")
        self.assertContains(response, 'Processed Data <span class="badge badge-pill badge-light">1</span>')
        self.assertContains(response, "Download Nexpose Data file")
        self.assertContains(response, "?artifact=external_nexpose_metrics")

    def test_data_artifacts_json_strips_large_unused_artifacts_at_every_depth(self):
        # xlsx_base64 blobs and raw *_findings lists are only needed by the
        # dedicated download views / already-summarized *_metrics siblings,
        # never by the client-side JS that consumes this JSON -- embedding
        # them caused a 502 for a project with several large uploads (a big
        # *_findings list scales with finding count, unlike xlsx_base64, and
        # can hold the GIL long enough during rendering that uvicorn's
        # worker-healthcheck supervisor kills the "unresponsive" worker
        # mid-request). Confirm both are stripped at every shape actually
        # used in production, while sibling data survives untouched.
        workbook_b64 = base64.b64encode(b"PK\x03\x04").decode("ascii")
        self.project.data_artifacts = {
            # _build_nexpose_metrics_payload/_build_firewall_metrics_payload/
            # _build_web_metrics_payload (data_parsers.py) all embed the
            # *entire* finding set redundantly multiple times over despite
            # their "summary metrics" docstrings -- confirmed on a real
            # project via pg_column_size that internal_nexpose_metrics alone
            # was 96.5MB, larger than the *_findings key holding the same
            # data just once. Nothing (client-side or server-side) reads
            # anything from these beyond "summary" and "xlsx_base64".
            "internal_nexpose_metrics": {
                "summary": {"total": 4},
                "all_issues": [{"issue": "Some Vuln", "details": "d" * 200, "evidence": "e" * 200}],
                "high_issues": [{"issue": "Some Vuln", "details": "d" * 200}],
                "med_issues": [],
                "low_issues": [],
                "unique_issues": [{"issue": "Some Vuln"}],
                "host_counts": [{"host": "10.0.0.1", "high": 1}],
                "top_hosts": [{"host": "10.0.0.1", "score": 3}],
                "top_impacts": [{"impact": "Data Loss", "count": 1}],
                "xlsx_base64": workbook_b64,
            },
            "firewall_metrics": {
                "summary": {"unique": 3},
                "devices": [{"device": "fw1", "total_high": 1}],
                "all_issues": [{"Impact": "f" * 200}],
                "rule_issues": [{"Impact": "f" * 200}],
            },
            "web_metrics": {
                "summary": {"unique": 2},
                "all_issues": [{"Impact": "w" * 200}],
                "unique_issues": [{"Impact": "w" * 200}],
            },
            "internal_nexpose_findings": {
                "findings": [{"Vulnerability Title": "Some Missing Vuln", "Details": "x" * 200}],
                "software": [{"System": "10.0.0.1", "Software": "OpenSSH", "Version": "8.0"}],
            },
            "web_findings": [{"Vulnerability": "Reflected XSS", "Impact": "y" * 200}],
            "endpoint": {
                "metrics": {
                    "corp.example.com": {
                        "domain": "corp.example.com",
                        "summary": {"total_computers": 10},
                        "xlsx_base64": workbook_b64,
                    }
                }
            },
            # AD Attack Paths keeps raw uploaded CSV rows per domain/metric as
            # an audit trail; client JS only ever reads the sibling
            # f"{metric}_file_name" string, never these arrays (confirmed via
            # project_detail.html's getMetricFileName). For a data-heavy
            # project this dwarfed everything else stripped above (13.8MB
            # data_artifacts vs 4KB workbook_data, confirmed via
            # pg_column_size) and was the actual dominant cost behind the
            # multi-hundred-MB per-view render growth this investigation
            # tracked down.
            "ad_attack_paths": {
                "corp.example.com": {
                    "kerberoastable": [{"Account": "svc-sql", "SPN": "MSSQLSvc/sql01"}],
                    "kerberoastable_file_name": "kerberoastable.csv",
                    "laps_coverage": [{"Computer": "WKS-01", "LegacyLAPS": "No"}],
                    "laps_coverage_file_name": "laps.csv",
                }
            },
        }
        self.project.save(update_fields=["data_artifacts"])

        response = self.client_mgr.get(self.uri)
        self.assertEqual(response.status_code, 200)
        content = response.content.decode("utf-8")
        self.assertNotIn("xlsx_base64", content)
        self.assertNotIn(workbook_b64, content)
        self.assertNotIn("Some Missing Vuln", content)
        self.assertNotIn("Reflected XSS", content)
        self.assertNotIn('"findings"', content)
        self.assertNotIn("svc-sql", content)
        self.assertNotIn("MSSQLSvc", content)
        self.assertNotIn("WKS-01", content)
        # The redundant, multi-hundred-MB-in-production *_metrics bloat
        # fields must be gone entirely, for all three metrics builders.
        self.assertNotIn("d" * 200, content)
        self.assertNotIn("e" * 200, content)
        self.assertNotIn("f" * 200, content)
        self.assertNotIn("w" * 200, content)
        for bloat_field in (
            "all_issues", "high_issues", "unique_issues", "host_counts",
            "top_hosts", "top_impacts", "devices", "rule_issues",
        ):
            self.assertNotIn(f'"{bloat_field}"', content)
        # Sibling data at the same nesting depths must survive the strip.
        self.assertIn('"total": 4', content)
        self.assertIn('"unique": 3', content)  # firewall_metrics.summary
        self.assertIn('"unique": 2', content)  # web_metrics.summary
        self.assertIn('"total_computers": 10', content)
        self.assertIn("corp.example.com", content)
        self.assertIn("kerberoastable.csv", content)
        self.assertIn("laps.csv", content)

        # The database copy is untouched -- only the rendered JSON changes.
        self.project.refresh_from_db()
        self.assertEqual(
            self.project.data_artifacts["internal_nexpose_metrics"]["xlsx_base64"],
            workbook_b64,
        )
        self.assertEqual(
            self.project.data_artifacts["endpoint"]["metrics"]["corp.example.com"]["xlsx_base64"],
            workbook_b64,
        )
        self.assertEqual(
            self.project.data_artifacts["internal_nexpose_findings"]["findings"][0][
                "Vulnerability Title"
            ],
            "Some Missing Vuln",
        )
        self.assertEqual(
            self.project.data_artifacts["web_findings"][0]["Vulnerability"], "Reflected XSS"
        )
        self.assertEqual(
            self.project.data_artifacts["ad_attack_paths"]["corp.example.com"]["kerberoastable"][
                0
            ]["Account"],
            "svc-sql",
        )
        self.assertEqual(
            self.project.data_artifacts["firewall_metrics"]["devices"][0]["device"], "fw1"
        )
        self.assertEqual(
            len(self.project.data_artifacts["internal_nexpose_metrics"]["all_issues"]), 1
        )

    def test_processed_data_tab_handles_firewall_summary_without_legacy_totals(self):
        self.project.data_artifacts = {
            "firewall_metrics": {
                "summary": {"unique": 3, "unique_high": 1, "config_count": 2}
            }
        }
        self.project.save(update_fields=["data_artifacts"])

        response = self.client_mgr.get(self.uri)
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Firewall Findings")


class GenerateProjectReportDocxGateTests(TestCase):
    """Tests for blocking DOCX generation when updates are pending."""

    @classmethod
    def setUpTestData(cls):
        cls.user_mgr = UserFactory(password=PASSWORD, role="manager")
        cls.project = ProjectFactory()
        cls.doc_type = DocTypeFactory(doc_type="project_docx", extension="docx", name="project_docx")
        cls.template = ReportTemplateFactory(doc_type=cls.doc_type, client=cls.project.client)
        cls.uri = reverse(
            "rolodex:ajax_project_generate_report",
            kwargs={"pk": cls.project.pk, "type_or_template_id": cls.template.pk},
        )

    def setUp(self):
        self.client_mgr = Client()
        self.assertTrue(self.client_mgr.login(username=self.user_mgr.username, password=PASSWORD))
        self.project = self.__class__.project
        self.project.refresh_from_db()

    def _dummy_exporter(self):
        class DummyExporter:
            def render_filename(self, *args, **kwargs):
                return "test.docx"

            def run(self):
                return BytesIO(b"dummy")

            def mime_type(self):
                return "application/vnd.openxmlformats-officedocument.wordprocessingml.document"

        return DummyExporter()

    def test_docx_generation_blocked_when_updates_pending(self):
        self.project.scoping = {"external": {"selected": True, "osint": True}}
        self.project.workbook_data = {
            "area_updates": {"external": {"osint": {"needs_update": True, "updated": False}}}
        }
        self.project.save(update_fields=["scoping", "workbook_data"])

        response = self.client_mgr.get(self.uri, follow=True)

        self.assertTrue(any("#documents" in url for url, _ in response.redirect_chain))
        messages_list = list(get_messages(response.wsgi_request))
        self.assertTrue(any("Updates Needed" in message.message for message in messages_list))
        self.assertEqual(response.status_code, 200)

    def test_docx_generation_allowed_when_updates_marked(self):
        self.project.scoping = {"external": {"selected": True, "osint": True}}
        self.project.workbook_data = {
            "area_updates": {"external": {"osint": {"needs_update": True, "updated": True}}}
        }
        self.project.save(update_fields=["scoping", "workbook_data"])

        with mock.patch.object(ReportTemplate, "exporter", return_value=self._dummy_exporter()):
            response = self.client_mgr.get(self.uri)

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.content, b"dummy")


class UpdateProjectBadgesTests(TestCase):
    """Tests for :view:`rolodex.update_project_badges`."""

    @classmethod
    def setUpTestData(cls):
        cls.user_mgr = UserFactory(password=PASSWORD, role="manager")
        cls.project = ProjectFactory()
        cls.uri = reverse(
            "rolodex:ajax_update_project_badges", kwargs={"pk": cls.project.pk}
        )

    def setUp(self):
        self.client_mgr = Client()
        self.client_mgr.login(username=self.user_mgr.username, password=PASSWORD)

    def test_returns_updated_questionnaire_and_processed_badges(self):
        workbook_b64 = base64.b64encode(b"PK\x03\x04").decode("ascii")
        self.project.data_artifacts = {
            "external_nexpose_metrics": {
                "summary": {"total": 4},
                "xlsx_base64": workbook_b64,
            }
        }
        self.project.data_responses = ensure_data_responses_defaults(
            {
                "general": {
                    "assessment_scope": ["cloud"],
                    "assessment_scope_cloud_on_prem": "yes",
                    "general_first_ca": "no",
                    "general_scope_changed": "no",
                    "general_anonymous_ephi": "no",
                },
                "iot_iomt": {"iot_testing_confirm": "no"},
                "password": {"hashes_obtained": "no"},
                "overall_risk": {"major_issues": ["None"]},
            }
        )
        self.project.save(update_fields=["data_artifacts", "data_responses"])

        response = self.client_mgr.get(self.uri)

        self.assertContains(
            response,
            'Processed Data <span class="badge badge-pill badge-light">1</span>',
        )
        self.assertContains(
            response,
            'Questionnaire <span class="badge badge-pill badge-light">0</span>',
        )

    def test_questionnaire_badge_counts_pending_sections(self):
        self.project.data_responses = {}
        self.project.save(update_fields=["data_responses"])

        response = self.client_mgr.get(self.uri)

        badge_count = int(
            re.search(
                r"Questionnaire <span class=\"badge badge-pill badge-light\">(\d+)</span>",
                response.content.decode(),
            ).group(1)
        )
        self.assertGreater(badge_count, 0)
        self.assertContains(
            response,
            f'Questionnaire <span class="badge badge-pill badge-light">{badge_count}</span>',
        )

    def test_questionnaire_badge_shows_zero_when_all_answered(self):
        self.project.data_responses = ensure_data_responses_defaults(
            {
                "general": {
                    "assessment_scope": ["cloud"],
                    "assessment_scope_cloud_on_prem": "yes",
                    "general_first_ca": "no",
                    "general_scope_changed": "no",
                    "general_anonymous_ephi": "no",
                },
                "iot_iomt": {"iot_testing_confirm": "no"},
                "password": {"hashes_obtained": "no"},
                "overall_risk": {"major_issues": ["None"]},
            }
        )
        self.project.save(update_fields=["data_responses"])

        response = self.client_mgr.get(self.uri)

        self.assertContains(
            response,
            'Questionnaire <span class="badge badge-pill badge-light">0</span>',
        )

    def test_questionnaire_badge_ignores_hidden_followups(self):
        self.project.data_responses = ensure_data_responses_defaults(
            {
                "general": {
                    "assessment_scope": ["external"],
                    "general_first_ca": "yes",
                    "general_anonymous_ephi": "no",
                },
                "iot_iomt": {"iot_testing_confirm": "no"},
            }
        )
        self.project.save(update_fields=["data_responses"])

        response = self.client_mgr.get(self.uri)

        self.assertEqual(response.context["pending_question_sections_count"], 0)
        self.assertContains(
            response,
            'Questionnaire <span class="badge badge-pill badge-light">0</span>',
        )

    def test_questionnaire_badge_counts_visible_followups(self):
        self.project.data_responses = ensure_data_responses_defaults(
            {
                "general": {
                    "assessment_scope": ["cloud"],
                    "general_first_ca": "yes",
                    "general_anonymous_ephi": "no",
                },
                "iot_iomt": {"iot_testing_confirm": "no"},
            }
        )
        self.project.save(update_fields=["data_responses"])

        response = self.client_mgr.get(self.uri)

        self.assertEqual(response.context["pending_question_sections_count"], 1)
        self.assertContains(
            response,
            'Questionnaire <span class="badge badge-pill badge-light">1</span>',
        )

    def test_questionnaire_badge_ignores_out_of_scope_password_section(self):
        # Regression test: an out-of-scope "Password Policies" card used to
        # render (and count as pending) purely because the workbook had
        # password data, regardless of ``Project.scoping``. That permanently
        # stuck the badge at "1 section missing" for any project where
        # Password isn't in scope. ``Project.scoping`` defaults to every
        # flag unselected, so leaving ``self.project.scoping`` untouched
        # here means Password is out of scope.
        self.project.workbook_data = {
            "password": {"policies": [{"domain_name": "corp.example.com"}]}
        }
        self.project.data_responses = ensure_data_responses_defaults(
            {
                "general": {
                    "general_first_ca": "yes",
                    "general_anonymous_ephi": "no",
                },
                "overall_risk": {"major_issues": ["None"]},
            }
        )
        self.project.save(update_fields=["workbook_data", "data_responses"])

        response = self.client_mgr.get(self.uri)

        self.assertEqual(response.context["pending_question_sections_count"], 0)
        self.assertContains(
            response,
            'Questionnaire <span class="badge badge-pill badge-light">0</span>',
        )


class ProjectNexposeMissingMatrixDownloadTests(TestCase):
    """Tests for downloading missing Nexpose matrix entries."""

    @classmethod
    def setUpTestData(cls):
        cls.manager = UserFactory(password=PASSWORD, role="manager")
        cls.project = ProjectFactory()
        cls.url = reverse(
            "rolodex:project_nexpose_missing_download", kwargs={"pk": cls.project.pk}
        )

    def setUp(self):
        self.client_mgr = Client()
        self.assertTrue(self.client_mgr.login(username=self.manager.username, password=PASSWORD))

    def _set_missing_artifacts(self):
        self.project.data_artifacts = {
            "nexpose_matrix_gaps": {
                "missing_by_artifact": {
                    "external_nexpose_findings": {
                        "entries": [
                            {
                                "Vulnerability": "Missing Vuln",
                                "CVE": "http://web.nvd.nist.gov/view/vuln/detail?vulnId=CVE-2020-0001",
                            }
                        ]
                    }
                }
            }
        }
        self.project.save(update_fields=["data_artifacts"])

    def test_download_returns_csv(self):
        self._set_missing_artifacts()
        response = self.client_mgr.get(self.url + "?artifact=external_nexpose_findings")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response["Content-Type"], "text/csv")
        self.assertIn("nexpose-missing.csv", response["Content-Disposition"])
        content = response.content.decode("utf-8")
        self.assertIn("Missing Vuln", content)


class ProjectWebIssueMissingDownloadTests(TestCase):
    """Tests for downloading missing web issue matrix entries."""

    @classmethod
    def setUpTestData(cls):
        cls.manager = UserFactory(password=PASSWORD, role="manager")
        cls.project = ProjectFactory()
        cls.url = reverse(
            "rolodex:project_web_issue_missing_download", kwargs={"pk": cls.project.pk}
        )

    def setUp(self):
        self.client_mgr = Client()
        self.assertTrue(self.client_mgr.login(username=self.manager.username, password=PASSWORD))

    def _set_missing_artifacts(self):
        self.project.data_artifacts = {
            "web_issue_matrix_gaps": {"entries": [{"issue": "Missing Issue", "impact": "", "fix": ""}]}
        }
        self.project.save(update_fields=["data_artifacts"])

    def test_download_returns_csv(self):
        self._set_missing_artifacts()
        response = self.client_mgr.get(self.url)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response["Content-Type"], "text/csv")
        self.assertIn("burp-missing.csv", response["Content-Disposition"])
        content = response.content.decode("utf-8")
        self.assertIn("Missing Issue", content)

    def test_download_redirects_when_missing_absent(self):
        self.project.data_artifacts = {}
        self.project.save(update_fields=["data_artifacts"])
        response = self.client_mgr.get(self.url + "?artifact=external_nexpose_findings")
        self.assertEqual(response.status_code, 302)


class ProjectNexposeDataDownloadTests(TestCase):
    """Tests for downloading processed Nexpose XLSX data."""

    @classmethod
    def setUpTestData(cls):
        cls.manager = UserFactory(password=PASSWORD, role="manager")
        cls.project = ProjectFactory()
        cls.url = reverse(
            "rolodex:project_nexpose_data_download", kwargs={"pk": cls.project.pk}
        )

    def setUp(self):
        self.client_mgr = Client()
        self.assertTrue(self.client_mgr.login(username=self.manager.username, password=PASSWORD))

    def _set_metrics_artifacts(self):
        workbook_b64 = base64.b64encode(b"PK\x03\x04").decode("ascii")
        self.project.data_artifacts = {
            "external_nexpose_metrics": {
                "summary": {"total": 1},
                "xlsx_base64": workbook_b64,
                "xlsx_filename": "nexpose_data.xlsx",
                # Written by the current renderer (review finding CW-12).
                "xlsx_renderer": SCANNER_WORKBOOK_RENDERER,
            }
        }
        self.project.save(update_fields=["data_artifacts"])

    def test_download_returns_xlsx(self):
        self._set_metrics_artifacts()
        response = self.client_mgr.get(self.url + "?artifact=external_nexpose_metrics")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response["Content-Type"],
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        )
        self.assertTrue(response.content.startswith(b"PK"))

    def test_download_returns_xlsx_from_artifact_file(self):
        # Current uploads reference a real ProjectArtifactFile (see
        # NEXPOSE_AGGREGATE_SCHEMA_VERSION / _persist_generated_workbook)
        # instead of embedding the workbook as base64 in data_artifacts --
        # xlsx_base64 (test_download_returns_xlsx, above) is exercised only
        # as a fallback for data written before that change.
        artifact_file = ProjectArtifactFile.objects.create(
            project=self.project,
            artifact_key="external_nexpose_metrics",
            file=SimpleUploadedFile(
                "nexpose_data.xlsx",
                b"PK\x03\x04",
                content_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            ),
            filename="nexpose_data.xlsx",
            byte_size=4,
        )
        self.addCleanup(lambda: ProjectArtifactFile.objects.filter(pk=artifact_file.pk).delete())
        self.project.data_artifacts = {
            "external_nexpose_metrics": {
                "summary": {"total": 1},
                "xlsx_filename": "nexpose_data.xlsx",
                # Written by the current renderer (review finding CW-12).
                "xlsx_renderer": SCANNER_WORKBOOK_RENDERER,
                "xlsx": {
                    "artifact_file_id": artifact_file.pk,
                    "filename": "nexpose_data.xlsx",
                    "byte_size": 4,
                },
            }
        }
        self.project.save(update_fields=["data_artifacts"])

        response = self.client_mgr.get(self.url + "?artifact=external_nexpose_metrics")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response["Content-Type"],
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        )
        self.assertEqual(b"".join(response.streaming_content), b"PK\x03\x04")

    def test_download_redirects_when_missing(self):
        self.project.data_artifacts = {}
        self.project.save(update_fields=["data_artifacts"])
        response = self.client_mgr.get(self.url + "?artifact=external_nexpose_metrics")
        self.assertEqual(response.status_code, 302)


class ProjectFirewallDataDownloadTests(TestCase):
    """Tests for downloading processed firewall XLSX data."""

    @classmethod
    def setUpTestData(cls):
        cls.manager = UserFactory(password=PASSWORD, role="manager")
        cls.project = ProjectFactory()
        cls.url = reverse(
            "rolodex:project_firewall_data_download", kwargs={"pk": cls.project.pk}
        )

    def setUp(self):
        self.client_mgr = Client()
        self.assertTrue(self.client_mgr.login(username=self.manager.username, password=PASSWORD))

    def test_download_returns_xlsx(self):
        # Legacy fallback -- data written before the firewall storage
        # modernization (see _render_firewall_metrics_workbook_to_tempfile,
        # data_parsers.py) embedded the workbook as base64 directly.
        workbook_b64 = base64.b64encode(b"PK\x03\x04").decode("ascii")
        self.project.data_artifacts = {
            "firewall_metrics": {
                "summary": {"total": 1},
                "xlsx_base64": workbook_b64,
                "xlsx_filename": "firewall_data.xlsx",
                # Written by the current renderer (review finding CW-12).
                "xlsx_renderer": SCANNER_WORKBOOK_RENDERER,
            }
        }
        self.project.save(update_fields=["data_artifacts"])

        response = self.client_mgr.get(self.url)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response["Content-Type"],
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        )
        self.assertTrue(response.content.startswith(b"PK"))

    def test_download_returns_xlsx_from_artifact_file(self):
        # Current uploads reference a real ProjectArtifactFile (see
        # _persist_generated_workbook) instead of embedding the workbook as
        # base64 in data_artifacts -- xlsx_base64 (test_download_returns_xlsx,
        # above) is exercised only as a fallback for data written before
        # that change.
        artifact_file = ProjectArtifactFile.objects.create(
            project=self.project,
            artifact_key="firewall_metrics",
            file=SimpleUploadedFile(
                "firewall_data.xlsx",
                b"PK\x03\x04",
                content_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            ),
            filename="firewall_data.xlsx",
            byte_size=4,
        )
        self.addCleanup(lambda: ProjectArtifactFile.objects.filter(pk=artifact_file.pk).delete())
        self.project.data_artifacts = {
            "firewall_metrics": {
                "summary": {"total": 1},
                "xlsx_filename": "firewall_data.xlsx",
                # Written by the current renderer (review finding CW-12).
                "xlsx_renderer": SCANNER_WORKBOOK_RENDERER,
                "xlsx": {
                    "artifact_file_id": artifact_file.pk,
                    "filename": "firewall_data.xlsx",
                    "byte_size": 4,
                },
            }
        }
        self.project.save(update_fields=["data_artifacts"])

        response = self.client_mgr.get(self.url)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response["Content-Type"],
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        )
        self.assertEqual(b"".join(response.streaming_content), b"PK\x03\x04")

    def test_download_redirects_when_missing(self):
        self.project.data_artifacts = {}
        self.project.save(update_fields=["data_artifacts"])
        response = self.client_mgr.get(self.url)
        self.assertEqual(response.status_code, 302)


class ProjectPasswordDataDownloadTests(TestCase):
    """Tests for downloading processed password XLSX data."""

    @classmethod
    def setUpTestData(cls):
        cls.manager = UserFactory(password=PASSWORD, role="manager")
        cls.project = ProjectFactory()
        cls.url = reverse(
            "rolodex:project_password_data_download", kwargs={"pk": cls.project.pk}
        )

    def setUp(self):
        self.client_mgr = Client()
        self.assertTrue(self.client_mgr.login(username=self.manager.username, password=PASSWORD))

    def _set_password_artifacts(self):
        workbook_b64 = base64.b64encode(b"PK\x03\x04").decode("ascii")
        self.project.data_artifacts = {
            "password": {
                "xlsx_base64": workbook_b64,
                "xlsx_filename": "client_Password_Report.xlsx",
            }
        }
        self.project.save(update_fields=["data_artifacts"])

    def test_download_returns_xlsx(self):
        self._set_password_artifacts()
        response = self.client_mgr.get(self.url)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response["Content-Type"],
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        )
        self.assertTrue(response.content.startswith(b"PK"))
        # Only the workbook stored at upload is kept (no rows to build it from): served as that, and named so.
        self.assertIn("client_Password_Report (as stored at upload).xlsx", response["Content-Disposition"])

    def test_download_redirects_when_missing(self):
        self.project.data_artifacts = {}
        self.project.save(update_fields=["data_artifacts"])
        response = self.client_mgr.get(self.url)
        self.assertEqual(response.status_code, 302)

class ProjectInviteDeleteTests(TestCase):
    """Collection of tests for :view:`rolodex.ProjectInviteDelete`."""

    @classmethod
    def setUpTestData(cls):
        cls.ProjectInvite = ProjectInviteFactory._meta.model
        cls.user = UserFactory(password=PASSWORD)
        cls.mgr_user = UserFactory(password=PASSWORD, role="manager")

        cls.invite = ProjectInviteFactory()
        cls.uri = reverse("rolodex:ajax_delete_project_invite", kwargs={"pk": cls.invite.pk})

    def setUp(self):
        self.client = Client()
        self.client_auth = Client()
        self.client_mgr = Client()
        self.assertTrue(self.client_auth.login(username=self.user.username, password=PASSWORD))
        self.assertTrue(self.client_mgr.login(username=self.mgr_user.username, password=PASSWORD))

    def test_view_permissions(self):
        self.assertEqual(len(self.ProjectInvite.objects.all()), 1)

        response = self.client_auth.post(self.uri)
        self.assertEqual(response.status_code, 403)

        response = self.client_mgr.post(self.uri)
        self.assertEqual(response.status_code, 200)

        data = {"result": "success", "message": "Invite successfully deleted!"}
        self.assertJSONEqual(force_str(response.content), data)

        self.assertEqual(len(self.ProjectInvite.objects.all()), 0)


class ClientInviteDeleteTests(TestCase):
    """Collection of tests for :view:`rolodex.ClientInviteDelete`."""

    @classmethod
    def setUpTestData(cls):
        cls.ClientInvite = ClientInviteFactory._meta.model
        cls.user = UserFactory(password=PASSWORD)
        cls.mgr_user = UserFactory(password=PASSWORD, role="manager")

        cls.invite = ClientInviteFactory()
        cls.uri = reverse("rolodex:ajax_delete_client_invite", kwargs={"pk": cls.invite.pk})

    def setUp(self):
        self.client = Client()
        self.client_auth = Client()
        self.client_mgr = Client()
        self.assertTrue(self.client_auth.login(username=self.user.username, password=PASSWORD))
        self.assertTrue(self.client_mgr.login(username=self.mgr_user.username, password=PASSWORD))

    def test_view_permissions(self):
        self.assertEqual(len(self.ClientInvite.objects.all()), 1)

        response = self.client_auth.post(self.uri)
        self.assertEqual(response.status_code, 403)

        response = self.client_mgr.post(self.uri)
        self.assertEqual(response.status_code, 200)

        data = {"result": "success", "message": "Invite successfully deleted!"}
        self.assertJSONEqual(force_str(response.content), data)

        self.assertEqual(len(self.ClientInvite.objects.all()), 0)


class ProjectWorkbookUploadViewTests(TestCase):
    """Tests for uploading CyberWriter workbook JSON files."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls._media_root = tempfile.mkdtemp()
        cls._override = override_settings(MEDIA_ROOT=cls._media_root)
        cls._override.enable()

    @classmethod
    def tearDownClass(cls):
        cls._override.disable()
        shutil.rmtree(cls._media_root, ignore_errors=True)
        super().tearDownClass()

    @classmethod
    def setUpTestData(cls):
        cls.user = MgrFactory(password=PASSWORD)

    def setUp(self):
        self.client_auth = Client()
        self.assertTrue(self.client_auth.login(username=self.user.username, password=PASSWORD))
        self.project = ProjectFactory()
        self.upload_url = reverse("rolodex:project_workbook", kwargs={"pk": self.project.pk})
        self.detail_url = reverse("rolodex:project_detail", kwargs={"pk": self.project.pk})

    def test_upload_saves_file_and_parsed_data(self):
        workbook_payload = {
            "client": {"name": "Example Client"},
            "osint": {"total_squat": 1},
        }
        upload = SimpleUploadedFile(
            "workbook.json",
            json.dumps(workbook_payload).encode("utf-8"),
            content_type="application/json",
        )

        response = self.client_auth.post(self.upload_url, {"workbook_file": upload})

        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.url, f"{self.detail_url}#workbook")

        self.project.refresh_from_db()
        self.addCleanup(lambda: self.project.workbook_file.delete(save=False))
        self.assertIn("client", self.project.workbook_data)
        self.assertEqual(self.project.workbook_data["client"]["name"], "Example Client")
        self.assertTrue(self.project.workbook_file.name.endswith("workbook.json"))
        self.assertIn("password", self.project.data_responses)
        password_responses = self.project.data_responses.get("password", {})
        self.assertEqual(password_responses.get("entries"), [])


class ProjectWorkbookDataUpdateViewTests(TestCase):
    """Tests for updating workbook data via the area cards."""

    @classmethod
    def setUpTestData(cls):
        cls.user = MgrFactory(password=PASSWORD)

    def setUp(self):
        self.client_auth = Client()
        self.assertTrue(self.client_auth.login(username=self.user.username, password=PASSWORD))
        self.project = ProjectFactory()
        self.update_url = reverse(
            "rolodex:project_workbook_data_update", kwargs={"pk": self.project.pk}
        )

    def test_internal_nexpose_xml_upload_is_processed_asynchronously(self):
        # Nexpose XML uploads hand off to a background task (see
        # process_project_data_upload, rolodex/tasks.py) instead of parsing
        # inline -- Q_CLUSTER["sync"] = True (config/settings/test.py) makes
        # async_task() run that task synchronously here, so its effects are
        # already visible by the time this request returns.
        xml_payload = """<?xml version='1.0' encoding='UTF-8'?>
<NexposeReport version='1.0'>
  <nodes>
    <node address='10.0.0.5' status='alive'>
      <names><name>async-host.example.com</name></names>
      <tests>
        <test id='async-issue' status='vulnerable-exploited'>
          <Paragraph><Paragraph>Async proof</Paragraph></Paragraph>
        </test>
      </tests>
    </node>
  </nodes>
  <vulnerabilityDefinitions>
    <vulnerability id='async-issue' title='Async Issue' severity='8'>
      <description>Async description</description>
      <solution>Fix async issue</solution>
    </vulnerability>
  </vulnerabilityDefinitions>
</NexposeReport>
"""
        upload = SimpleUploadedFile(
            "internal_nexpose_xml.xml",
            xml_payload.encode("utf-8"),
            content_type="text/xml",
        )

        response = self.client_auth.post(
            self.update_url,
            {"internal_nexpose_xml": upload, "area_key": "internal_nexpose"},
        )

        self.assertEqual(response.status_code, 202)
        payload = response.json()
        self.assertTrue(payload.get("queued"))
        self.assertEqual(payload.get("upload_field"), "internal_nexpose_xml")
        self.assertNotIn("workbook_data", payload)
        self.assertNotIn("data_artifacts", payload)

        self.project.refresh_from_db()
        self.addCleanup(
            lambda: [
                (data_file.file.delete(save=False), data_file.delete())
                for data_file in list(self.project.data_files.all())
            ]
        )

        artifact = self.project.data_artifacts.get("internal_nexpose_findings")
        self.assertIsInstance(artifact, dict)
        self.assertEqual(artifact.get("schema_version"), 2)
        self.assertNotIn("findings", artifact)

        metrics = self.project.data_artifacts.get("internal_nexpose_metrics")
        self.assertIsInstance(metrics, dict)
        self.assertEqual((metrics.get("summary") or {}).get("total"), 1)
        unique_issues = metrics.get("unique_issues") or []
        self.assertTrue(unique_issues)
        self.assertEqual(unique_issues[0].get("count"), 1)
        self.assertTrue(metrics.get("cap_systems"))

        xlsx_ref = metrics.get("xlsx")
        self.assertIsInstance(xlsx_ref, dict)
        self.addCleanup(
            lambda: ProjectArtifactFile.objects.filter(pk=xlsx_ref["artifact_file_id"]).delete()
        )

        # The "processing" marker set before the task ran must be cleared
        # once it completes.
        self.assertNotIn("processing_uploads", self.project.data_artifacts)

        # get() is the frontend's poll-for-fresh-state endpoint (there's no
        # synchronous upload response carrying this).
        get_response = self.client_auth.get(self.update_url)
        self.assertEqual(get_response.status_code, 200)
        get_payload = get_response.json()
        self.assertIn("internal_nexpose_metrics", get_payload.get("data_artifacts", {}))

    def test_firewall_xml_upload_is_processed_asynchronously(self):
        # Firewall (Nipper) XML uploads now go through the same background
        # task as Nexpose (see process_project_data_upload, rolodex/tasks.py)
        # -- mirrors test_internal_nexpose_xml_upload_is_processed_asynchronously
        # above; Q_CLUSTER["sync"] = True (config/settings/test.py) makes
        # async_task() run synchronously here too.
        xml_content = b"""
<root>
  <document>
    <information>
      <devices><device><name>FW-1</name></device></devices>
    </information>
  </document>
  <section ref=\"SECURITYAUDIT\">
    <section ref=\"FILTER.TEST\" title=\"Blocked traffic review\">
      <issuedetails>
        <devices><device><name>FW-1</name></device></devices>
        <ratings><rating>High</rating><cvssv2-temporal score=\"8.5\" /></ratings>
      </issuedetails>
      <section ref=\"IMPACT\"><text>Service disruption</text></section>
      <section ref=\"RECOMMENDATION\"><text>Adjust rule set</text></section>
      <section ref=\"FINDING\"><text>Traffic dropped</text></section>
    </section>
  </section>
</root>
"""
        upload = SimpleUploadedFile(
            "firewall_xml.xml",
            xml_content,
            content_type="application/xml",
        )

        response = self.client_auth.post(
            self.update_url,
            {"firewall_xml": upload, "area_key": "firewall"},
        )

        self.assertEqual(response.status_code, 202)
        payload = response.json()
        self.assertTrue(payload.get("queued"))
        self.assertEqual(payload.get("upload_field"), "firewall_xml")
        self.assertNotIn("workbook_data", payload)
        self.assertNotIn("data_artifacts", payload)

        self.project.refresh_from_db()
        self.addCleanup(
            lambda: [
                (data_file.file.delete(save=False), data_file.delete())
                for data_file in list(self.project.data_files.all())
            ]
        )

        metrics = self.project.data_artifacts.get("firewall_metrics")
        self.assertIsInstance(metrics, dict)
        self.assertEqual((metrics.get("summary") or {}).get("total_high"), 1)

        # The workbook is now a real file (ProjectArtifactFile), not a
        # base64 blob embedded in data_artifacts -- see
        # _render_firewall_metrics_workbook_to_tempfile / _persist_generated_workbook.
        xlsx_ref = metrics.get("xlsx")
        self.assertIsInstance(xlsx_ref, dict)
        self.assertNotIn("xlsx_base64", metrics)
        self.addCleanup(
            lambda: ProjectArtifactFile.objects.filter(pk=xlsx_ref["artifact_file_id"]).delete()
        )

        # The "processing" marker set before the task ran must be cleared
        # once it completes.
        self.assertNotIn("processing_uploads", self.project.data_artifacts)

        get_response = self.client_auth.get(self.update_url)
        self.assertEqual(get_response.status_code, 200)
        get_payload = get_response.json()
        self.assertIn("firewall_metrics", get_payload.get("data_artifacts", {}))

    def test_password_responses_and_cap_rebuilt_on_area_save(self):
        self.project.workbook_data = {
            "password": {
                "policies": [
                    {"domain_name": "corp.example.com", "password_min_length": 10},
                    {"domain_name": "old.example.com", "password_min_length": 8},
                ]
            }
        }
        self.project.data_responses = {
            "password": {
                "entries": [
                    {"domain": "corp.example.com"},
                    {"domain": "old.example.com"},
                ]
            }
        }
        self.project.cap = {
            "password": {
                "entries": [
                    {"domain": "corp.example.com", "policy_cap_values": {"min_length": 10}},
                    {"domain": "old.example.com", "policy_cap_values": {"min_length": 8}},
                ]
            }
        }
        self.project.save(update_fields=["workbook_data", "data_responses", "cap"])

        response = self.client_auth.post(
            self.update_url,
            data=json.dumps(
                {
                    "areas": {
                        "password": {
                            "policies": [
                                {
                                    "domain_name": "corp.example.com",
                                    "password_min_length": 14,
                                }
                            ]
                        }
                    }
                }
            ),
            content_type="application/json",
        )

        self.assertEqual(response.status_code, 200)
        self.project.refresh_from_db()

        password_response = self.project.data_responses.get("password")
        self.assertIsInstance(password_response, dict)
        password_entries = password_response.get("entries")
        self.assertIsInstance(password_entries, list)
        self.assertListEqual(
            [entry.get("domain") for entry in password_entries], ["corp.example.com"]
        )

        password_cap = self.project.cap.get("password")
        self.assertIsInstance(password_cap, dict)
        cap_entries = password_cap.get("entries")
        self.assertIsInstance(cap_entries, list)
        self.assertListEqual(
            [entry.get("domain") for entry in cap_entries], ["corp.example.com"]
        )

    def test_iam_save_does_not_persist_placeholder_password_policy(self):
        self.project.workbook_data = {}
        self.project.save(update_fields=["workbook_data"])

        response = self.client_auth.post(
            self.update_url,
            data=json.dumps(
                {
                    "areas": {
                        "ad": {"domains": [{"domain": "corp.example"}]},
                        "password": {},
                    }
                }
            ),
            content_type="application/json",
        )

        self.assertEqual(response.status_code, 200)
        self.project.refresh_from_db()

        password_state = self.project.workbook_data.get("password")
        self.assertTrue(
            password_state is None
            or (
                isinstance(password_state, dict)
                and not password_state.get("policies")
                and not password_state.get("removed_ad_domains")
            )
        )

    def test_upload_ad_csv_generates_cap_entry(self):
        csv_file = SimpleUploadedFile(
            "ent_admins.csv",
            b"Account,Password Last Set\n"
            b"admin1,2023-01-01\n"
            b"admin2,2023-06-01\n",
            content_type="text/csv",
        )

        response = self.client_auth.post(
            self.update_url,
            {
                "ad_csv": csv_file,
                "domain": "corp.example.com",
                "ad_metric": "ent_admins",
            },
        )

        self.assertEqual(response.status_code, 200)

        self.project.refresh_from_db()
        ad_cap = self.project.cap.get("ad", {})
        cap_map = ad_cap.get("ad_cap_map", {})
        corp_issues = cap_map.get("corp.example.com", {})
        issue = "Number of Enterprise Admins"
        self.assertIn(issue, corp_issues)
        expected_recommendation, expected_score = DEFAULT_GENERAL_CAP_MAP[issue]
        self.assertEqual(
            corp_issues[issue],
            {"recommendation": expected_recommendation, "score": expected_score},
        )

    def test_remove_ad_metric_clears_cap_entry(self):
        issue = "Number of Enterprise Admins"
        recommendation, score = DEFAULT_GENERAL_CAP_MAP[issue]
        self.project.workbook_data = {
            "ad": {"domains": [{"domain": "corp.example.com", "ent_admins": 2}]},
        }
        self.project.data_artifacts = {
            "ad": {
                "corp.example.com": {
                    "ent_admins": [{"Account": "admin1"}, {"Account": "admin2"}],
                    "ent_admins_file_name": "ent_admins.csv",
                }
            }
        }
        self.project.cap = {
            "ad": {
                "ad_cap_map": {
                    "corp.example.com": {
                        issue: {"recommendation": recommendation, "score": score}
                    }
                }
            }
        }
        self.project.save(update_fields=["workbook_data", "data_artifacts", "cap"])

        response = self.client_auth.post(
            self.update_url,
            data=json.dumps(
                {"remove_ad_metric": {"domain": "corp.example.com", "metric": "ent_admins"}}
            ),
            content_type="application/json",
        )

        self.assertEqual(response.status_code, 200)
        self.project.refresh_from_db()
        ad_cap = self.project.cap.get("ad", {})
        cap_map = ad_cap.get("ad_cap_map", {})
        self.assertNotIn("corp.example.com", cap_map)

    def test_password_entries_removed_when_ad_domain_deleted(self):
        self.project.workbook_data = {
            "ad": {"domains": [{"domain": "corp.example.com"}, {"domain": "old.example.com"}]},
            "password": {
                "policies": [
                    {"domain_name": "corp.example.com", "password_min_length": 14},
                    {"domain_name": "old.example.com", "password_min_length": 8},
                ]
            },
        }
        self.project.data_responses = {
            "password": {
                "entries": [
                    {"domain": "corp.example.com", "policy_cap_values": {"min_length": 14}},
                    {"domain": "old.example.com", "policy_cap_values": {"min_length": 8}},
                ]
            }
        }
        self.project.cap = {
            "password": {
                "entries": [
                    {"domain": "corp.example.com", "policy_cap_values": {"min_length": 14}},
                    {"domain": "old.example.com", "policy_cap_values": {"min_length": 8}},
                ]
            }
        }
        self.project.save(update_fields=["workbook_data", "data_responses", "cap"])

        response = self.client_auth.post(
            self.update_url,
            data=json.dumps({"remove_ad_domain": "old.example.com"}),
            content_type="application/json",
        )

        self.assertEqual(response.status_code, 200)
        self.project.refresh_from_db()

        workbook_password = (
            self.project.workbook_data.get("password")
            if isinstance(self.project.workbook_data, dict)
            else {}
        )
        policies = workbook_password.get("policies") if isinstance(workbook_password, dict) else None
        self.assertIsInstance(policies, list)
        self.assertListEqual(
            [policy.get("domain_name") for policy in policies if isinstance(policy, dict)],
            ["corp.example.com"],
        )

        password_response = self.project.data_responses.get("password")
        self.assertIsInstance(password_response, dict)
        password_entries = password_response.get("entries")
        self.assertIsInstance(password_entries, list)
        self.assertListEqual(
            [entry.get("domain") for entry in password_entries], ["corp.example.com"]
        )

        password_cap = self.project.cap.get("password")
        self.assertIsInstance(password_cap, dict)
        cap_entries = password_cap.get("entries")
        self.assertIsInstance(cap_entries, list)
        self.assertListEqual(
            [entry.get("domain") for entry in cap_entries], ["corp.example.com"]
        )

    def test_upload_attack_paths_csv_updates_metrics_and_artifacts(self):
        csv_file = SimpleUploadedFile(
            "kerberoastable.csv",
            b"Account,SPN,PasswordLastSet,LastLogonDate,DaysSincePwdSet,Privileged\n"
            b"svc-sql,MSSQLSvc/sql01,2023-01-01,2024-01-01,400,Yes\n"
            b"svc-web,HTTP/web01,2023-06-01,2024-01-01,200,No\n",
            content_type="text/csv",
        )

        response = self.client_auth.post(
            self.update_url,
            {
                "attack_paths_csv": csv_file,
                "domain": "corp.example.com",
                "attack_paths_metric": "kerberoastable",
            },
        )

        self.assertEqual(response.status_code, 200)
        payload = response.json()
        domains = payload.get("workbook_data", {}).get("ad_attack_paths", {}).get("domains", [])
        self.assertEqual(len(domains), 1)
        self.assertEqual(domains[0].get("domain"), "corp.example.com")
        self.assertEqual(domains[0].get("kerberoastable"), 2)

        self.project.refresh_from_db()
        artifacts = self.project.data_artifacts or {}
        domain_entry = artifacts.get("ad_attack_paths", {}).get("corp.example.com", {})
        self.assertEqual(len(domain_entry.get("kerberoastable", [])), 2)
        self.assertEqual(domain_entry.get("kerberoastable_file_name"), "kerberoastable.csv")
        workbook_domains = self.project.workbook_data.get("ad_attack_paths", {}).get("domains", [])
        self.assertEqual(workbook_domains[0].get("kerberoastable"), 2)

    def test_upload_privileged_not_protected_csv_accepts_tool_header(self):
        # The real tool exports this metric's second column as
        # "Role (DA/EA/Both)", not plain "Role" -- confirms the header map
        # matches what's actually produced, not a guessed/simplified name.
        csv_file = SimpleUploadedFile(
            "privileged_not_protected.csv",
            b"Account,Role (DA/EA/Both)\n"
            b"jdoe,DA\n"
            b"asmith,EA\n",
            content_type="text/csv",
        )

        response = self.client_auth.post(
            self.update_url,
            {
                "attack_paths_csv": csv_file,
                "domain": "corp.example.com",
                "attack_paths_metric": "privileged_not_protected",
            },
        )

        self.assertEqual(response.status_code, 200)
        payload = response.json()
        domains = payload.get("workbook_data", {}).get("ad_attack_paths", {}).get("domains", [])
        self.assertEqual(len(domains), 1)
        self.assertEqual(domains[0].get("domain"), "corp.example.com")
        self.assertEqual(domains[0].get("privileged_not_protected"), 2)

        self.project.refresh_from_db()
        artifacts = self.project.data_artifacts or {}
        domain_entry = artifacts.get("ad_attack_paths", {}).get("corp.example.com", {})
        rows = domain_entry.get("privileged_not_protected", [])
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0].get("Role"), "DA")

    def test_upload_adcs_ca_config_csv_accepts_tool_headers(self):
        # The real tool exports this metric with a "CA Name"/"CA Host" pair
        # of columns, not a single plain "CA" column -- confirms the header
        # map matches what's actually produced, and that "CA Host" (newly
        # tracked, display-only) gets captured too.
        csv_file = SimpleUploadedFile(
            "adcs_ca_config.csv",
            b"CA Name,CA Host,Findings,Detail\n"
            b"corp-CA01,corp-ca01.corp.example.com,ESC6,"
            b"EDITF_ATTRIBUTESUBJECTALTNAME2 flag is enabled\n",
            content_type="text/csv",
        )

        response = self.client_auth.post(
            self.update_url,
            {
                "attack_paths_csv": csv_file,
                "domain": "corp.example.com",
                "attack_paths_metric": "adcs_ca_config",
            },
        )

        self.assertEqual(response.status_code, 200)
        payload = response.json()
        domains = payload.get("workbook_data", {}).get("ad_attack_paths", {}).get("domains", [])
        self.assertEqual(len(domains), 1)
        self.assertEqual(domains[0].get("domain"), "corp.example.com")
        self.assertEqual(domains[0].get("adcs_ca_config"), 1)

        self.project.refresh_from_db()
        artifacts = self.project.data_artifacts or {}
        domain_entry = artifacts.get("ad_attack_paths", {}).get("corp.example.com", {})
        rows = domain_entry.get("adcs_ca_config", [])
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].get("CA"), "corp-CA01")
        self.assertEqual(rows[0].get("CA Host"), "corp-ca01.corp.example.com")
        self.assertEqual(rows[0].get("Findings"), "ESC6")

    def test_upload_laps_coverage_csv_counts_not_covered_systems_only(self):
        # The CSV lists the full computer inventory (2 covered, 3 not), so
        # the displayed count should be 3 -- not len(rows) == 5.
        csv_file = SimpleUploadedFile(
            "laps_coverage.csv",
            b"Computer,LegacyLAPS,WindowsLAPS,Expiration\n"
            b"WKS-01,Yes,No,2025-01-01\n"
            b"WKS-02,No,Yes,2025-01-01\n"
            b"WKS-03,No,No,\n"
            b"WKS-04,No,No,\n"
            b"WKS-05,No,No,\n",
            content_type="text/csv",
        )

        response = self.client_auth.post(
            self.update_url,
            {
                "attack_paths_csv": csv_file,
                "domain": "corp.example.com",
                "attack_paths_metric": "laps_coverage",
            },
        )

        self.assertEqual(response.status_code, 200)
        payload = response.json()
        domains = payload.get("workbook_data", {}).get("ad_attack_paths", {}).get("domains", [])
        self.assertEqual(len(domains), 1)
        self.assertEqual(domains[0].get("laps_coverage"), 3)

        self.project.refresh_from_db()
        artifacts = self.project.data_artifacts or {}
        domain_entry = artifacts.get("ad_attack_paths", {}).get("corp.example.com", {})
        # The raw artifact rows stay unfiltered (full inventory) for the
        # supplemental export/audit trail -- only the summary count changes.
        self.assertEqual(len(domain_entry.get("laps_coverage", [])), 5)

    def test_upload_fully_covered_laps_coverage_csv_does_not_trigger_cap(self):
        csv_file = SimpleUploadedFile(
            "laps_coverage.csv",
            b"Computer,LegacyLAPS,WindowsLAPS,Expiration\n"
            b"WKS-01,Yes,No,2025-01-01\n"
            b"WKS-02,No,Yes,2025-01-01\n",
            content_type="text/csv",
        )

        response = self.client_auth.post(
            self.update_url,
            {
                "attack_paths_csv": csv_file,
                "domain": "corp.example.com",
                "attack_paths_metric": "laps_coverage",
            },
        )

        self.assertEqual(response.status_code, 200)
        payload = response.json()
        domains = payload.get("workbook_data", {}).get("ad_attack_paths", {}).get("domains", [])
        self.assertEqual(domains[0].get("laps_coverage"), 0)

        self.project.refresh_from_db()
        attack_paths_cap = self.project.cap.get("ad_attack_paths", {})
        cap_map = attack_paths_cap.get("ad_attack_paths_cap_map", {})
        corp_issues = cap_map.get("corp.example.com", {})
        self.assertNotIn(
            "Local Administrator Password Rotation (LAPS) Not Fully Deployed", corp_issues
        )

    def test_upload_attack_paths_csv_generates_cap_entry(self):
        csv_file = SimpleUploadedFile(
            "kerberoastable.csv",
            b"Account,SPN,PasswordLastSet,LastLogonDate,DaysSincePwdSet,Privileged\n"
            b"svc-sql,MSSQLSvc/sql01,2023-01-01,2024-01-01,400,Yes\n",
            content_type="text/csv",
        )

        response = self.client_auth.post(
            self.update_url,
            {
                "attack_paths_csv": csv_file,
                "domain": "corp.example.com",
                "attack_paths_metric": "kerberoastable",
            },
        )

        self.assertEqual(response.status_code, 200)

        self.project.refresh_from_db()
        attack_paths_cap = self.project.cap.get("ad_attack_paths", {})
        cap_map = attack_paths_cap.get("ad_attack_paths_cap_map", {})
        corp_issues = cap_map.get("corp.example.com", {})
        issue = "Enabled User Accounts Allow Kerberoasting"
        self.assertIn(issue, corp_issues)
        expected_recommendation, expected_score = DEFAULT_GENERAL_CAP_MAP[issue]
        self.assertEqual(
            corp_issues[issue],
            {"recommendation": expected_recommendation, "score": expected_score},
        )

    def test_upload_attack_paths_csv_refreshes_rubric_score(self):
        csv_file = SimpleUploadedFile(
            "kerberoastable.csv",
            b"Account,SPN,PasswordLastSet,LastLogonDate,DaysSincePwdSet,Privileged\n"
            b"svc-sql,MSSQLSvc/sql01,2023-01-01,2024-01-01,400,Yes\n",
            content_type="text/csv",
        )

        response = self.client_auth.post(
            self.update_url,
            {
                "attack_paths_csv": csv_file,
                "domain": "corp.example.com",
                "attack_paths_metric": "kerberoastable",
            },
        )

        self.assertEqual(response.status_code, 200)

        self.project.refresh_from_db()
        iam_grades = self.project.workbook_data.get("external_internal_grades", {}).get("iam", {})
        attack_paths_grades = iam_grades.get("ad_attack_paths", {})
        # A privileged account with a password >365 days old scores 6 per the
        # rubric; it's the only populated check, so the aggregate is 6.0.
        self.assertEqual(attack_paths_grades.get("score"), 6.0)
        self.assertEqual(attack_paths_grades.get("risk"), "High")
        self.assertEqual(attack_paths_grades.get("metric_scores", {}).get("kerberoastable"), 6)

    def test_attack_paths_score_override_wins_over_computed_score(self):
        self.project.workbook_data = {
            "ad_attack_paths": {
                "domains": [{"domain": "corp.example.com", "kerberoastable": 1}]
            }
        }
        self.project.data_artifacts = {
            "ad_attack_paths": {
                "corp.example.com": {
                    "kerberoastable": [
                        {"Account": "svc-sql", "Privileged": "Yes", "Days Since Pwd Set": "400"}
                    ],
                }
            }
        }
        self.project.save(update_fields=["workbook_data", "data_artifacts"])

        response = self.client_auth.post(
            self.update_url,
            data=json.dumps(
                {
                    "areas": {
                        "ad_attack_paths": {
                            "domains": [
                                {
                                    "domain": "corp.example.com",
                                    "kerberoastable": 1,
                                    "kerberoastable_score_override": 2,
                                }
                            ]
                        }
                    }
                }
            ),
            content_type="application/json",
        )

        self.assertEqual(response.status_code, 200)
        self.project.refresh_from_db()

        workbook_domains = self.project.workbook_data.get("ad_attack_paths", {}).get("domains", [])
        self.assertEqual(workbook_domains[0].get("kerberoastable_score_override"), 2)

        iam_grades = self.project.workbook_data.get("external_internal_grades", {}).get("iam", {})
        attack_paths_grades = iam_grades.get("ad_attack_paths", {})
        # Without the override, this row would score 6 (Privileged + stale
        # password); the override of 2 should win instead.
        self.assertEqual(attack_paths_grades.get("metric_scores", {}).get("kerberoastable"), 2)
        self.assertEqual(attack_paths_grades.get("score"), 2.0)

    def test_upload_attack_paths_csv_validates_headers(self):
        bad_csv = SimpleUploadedFile(
            "bad_kerberoastable.csv",
            b"User,SPN\nsvc-sql,MSSQLSvc/sql01\n",
            content_type="text/csv",
        )

        response = self.client_auth.post(
            self.update_url,
            {
                "attack_paths_csv": bad_csv,
                "domain": "corp.example.com",
                "attack_paths_metric": "kerberoastable",
            },
        )

        self.assertEqual(response.status_code, 400)
        payload = response.json()
        self.assertIn("Missing required headers", payload.get("error", ""))

        self.project.refresh_from_db()
        self.assertNotIn("ad_attack_paths", self.project.data_artifacts or {})

    def test_remove_attack_paths_metric_clears_artifact_and_count(self):
        self.project.workbook_data = {
            "ad_attack_paths": {"domains": [{"domain": "corp.example.com", "kerberoastable": 2}]},
        }
        self.project.data_artifacts = {
            "ad_attack_paths": {
                "corp.example.com": {
                    "kerberoastable": [{"Account": "svc-sql"}, {"Account": "svc-web"}],
                    "kerberoastable_file_name": "kerberoastable.csv",
                }
            }
        }
        self.project.save(update_fields=["workbook_data", "data_artifacts"])

        response = self.client_auth.post(
            self.update_url,
            data=json.dumps(
                {
                    "remove_attack_paths_metric": {
                        "domain": "corp.example.com",
                        "metric": "kerberoastable",
                    }
                }
            ),
            content_type="application/json",
        )

        self.assertEqual(response.status_code, 200)
        self.project.refresh_from_db()
        self.assertNotIn("ad_attack_paths", self.project.data_artifacts or {})
        domains = self.project.workbook_data.get("ad_attack_paths", {}).get("domains", [])
        self.assertIsNone(domains[0].get("kerberoastable"))

    def test_remove_attack_paths_metric_clears_cap_entry(self):
        issue = "Enabled User Accounts Allow Kerberoasting"
        recommendation, score = DEFAULT_GENERAL_CAP_MAP[issue]
        self.project.workbook_data = {
            "ad_attack_paths": {"domains": [{"domain": "corp.example.com", "kerberoastable": 2}]},
        }
        self.project.data_artifacts = {
            "ad_attack_paths": {
                "corp.example.com": {
                    "kerberoastable": [{"Account": "svc-sql"}, {"Account": "svc-web"}],
                    "kerberoastable_file_name": "kerberoastable.csv",
                }
            }
        }
        self.project.cap = {
            "ad_attack_paths": {
                "ad_attack_paths_cap_map": {
                    "corp.example.com": {
                        issue: {"recommendation": recommendation, "score": score}
                    }
                }
            }
        }
        self.project.save(update_fields=["workbook_data", "data_artifacts", "cap"])

        response = self.client_auth.post(
            self.update_url,
            data=json.dumps(
                {
                    "remove_attack_paths_metric": {
                        "domain": "corp.example.com",
                        "metric": "kerberoastable",
                    }
                }
            ),
            content_type="application/json",
        )

        self.assertEqual(response.status_code, 200)
        self.project.refresh_from_db()
        attack_paths_cap = self.project.cap.get("ad_attack_paths", {})
        cap_map = attack_paths_cap.get("ad_attack_paths_cap_map", {})
        self.assertNotIn("corp.example.com", cap_map)

    def test_attack_paths_entries_removed_when_ad_domain_deleted(self):
        self.project.workbook_data = {
            "ad": {"domains": [{"domain": "corp.example.com"}, {"domain": "old.example.com"}]},
            "ad_attack_paths": {
                "domains": [
                    {"domain": "corp.example.com", "kerberoastable": 2},
                    {"domain": "old.example.com", "kerberoastable": 1},
                ]
            },
        }
        self.project.data_artifacts = {
            "ad_attack_paths": {
                "corp.example.com": {"kerberoastable": [{"Account": "a"}, {"Account": "b"}]},
                "old.example.com": {"kerberoastable": [{"Account": "c"}]},
            }
        }
        self.project.save(update_fields=["workbook_data", "data_artifacts"])

        response = self.client_auth.post(
            self.update_url,
            data=json.dumps({"remove_ad_domain": "old.example.com"}),
            content_type="application/json",
        )

        self.assertEqual(response.status_code, 200)
        self.project.refresh_from_db()

        attack_paths_state = self.project.workbook_data.get("ad_attack_paths", {})
        attack_paths_domains = attack_paths_state.get("domains", [])
        self.assertListEqual(
            [entry.get("domain") for entry in attack_paths_domains if isinstance(entry, dict)],
            ["corp.example.com"],
        )
        self.assertNotIn(
            "old.example.com", self.project.data_artifacts.get("ad_attack_paths", {})
        )

    def test_password_entries_removed_when_password_domain_deleted(self):
        self.project.workbook_data = {
            "ad": {"domains": [{"domain": "corp.example.com"}, {"domain": "old.example.com"}]},
            "password": {
                "policies": [
                    {"domain_name": "corp.example.com", "password_min_length": 14},
                    {"domain_name": "old.example.com", "password_min_length": 8},
                ]
            },
        }
        self.project.data_responses = {
            "password": {
                "entries": [
                    {"domain": "corp.example.com", "policy_cap_values": {"min_length": 14}},
                    {"domain": "old.example.com", "policy_cap_values": {"min_length": 8}},
                ]
            }
        }
        self.project.cap = {
            "password": {
                "entries": [
                    {"domain": "corp.example.com", "policy_cap_values": {"min_length": 14}},
                    {"domain": "old.example.com", "policy_cap_values": {"min_length": 8}},
                ]
            }
        }
        self.project.save(update_fields=["workbook_data", "data_responses", "cap"])

        response = self.client_auth.post(
            self.update_url,
            data=json.dumps(
                {
                    "areas": {
                        "password": {
                            "policies": [
                                {
                                    "domain_name": "corp.example.com",
                                    "password_min_length": 14,
                                }
                            ]
                        }
                    }
                }
            ),
            content_type="application/json",
        )

        self.assertEqual(response.status_code, 200)
        self.project.refresh_from_db()

        workbook_password = (
            self.project.workbook_data.get("password")
            if isinstance(self.project.workbook_data, dict)
            else {}
        )
        policies = workbook_password.get("policies") if isinstance(workbook_password, dict) else None
        self.assertIsInstance(policies, list)
        self.assertListEqual(
            [policy.get("domain_name") for policy in policies if isinstance(policy, dict)],
            ["corp.example.com"],
        )

        password_response = self.project.data_responses.get("password")
        self.assertIsInstance(password_response, dict)
        password_entries = password_response.get("entries")
        self.assertIsInstance(password_entries, list)
        self.assertListEqual(
            [entry.get("domain") for entry in password_entries], ["corp.example.com"]
        )

        password_cap = self.project.cap.get("password")
        self.assertIsInstance(password_cap, dict)
        cap_entries = password_cap.get("entries")
        self.assertIsInstance(cap_entries, list)
        self.assertListEqual(
            [entry.get("domain") for entry in cap_entries], ["corp.example.com"]
        )

    def test_password_entries_removed_when_domain_removed_without_payload_policies(self):
        self.project.workbook_data = {
            "ad": {"domains": [{"domain": "corp.example.com"}, {"domain": "old.example.com"}]},
            "password": {
                "policies": [
                    {"domain_name": "corp.example.com", "password_min_length": 14},
                    {"domain_name": "old.example.com", "password_min_length": 8},
                ]
            },
        }
        self.project.data_responses = {
            "password": {
                "entries": [
                    {"domain": "corp.example.com", "policy_cap_values": {"min_length": 14}},
                    {"domain": "old.example.com", "policy_cap_values": {"min_length": 8}},
                ]
            }
        }
        self.project.cap = {
            "password": {
                "entries": [
                    {"domain": "corp.example.com", "policy_cap_values": {"min_length": 14}},
                    {"domain": "old.example.com", "policy_cap_values": {"min_length": 8}},
                ]
            }
        }
        self.project.save(update_fields=["workbook_data", "data_responses", "cap"])

        response = self.client_auth.post(
            self.update_url,
            data=json.dumps(
                {"areas": {"password": {"removed_ad_domains": ["old.example.com"]}}}
            ),
            content_type="application/json",
        )

        self.assertEqual(response.status_code, 200)
        self.project.refresh_from_db()

        workbook_password = (
            self.project.workbook_data.get("password")
            if isinstance(self.project.workbook_data, dict)
            else {}
        )
        policies = workbook_password.get("policies") if isinstance(workbook_password, dict) else None
        self.assertIsInstance(policies, list)
        self.assertListEqual(
            [policy.get("domain_name") for policy in policies if isinstance(policy, dict)],
            ["corp.example.com"],
        )
        self.assertListEqual(
            workbook_password.get("removed_ad_domains"), ["old.example.com"]
        )

        password_response = self.project.data_responses.get("password")
        self.assertIsInstance(password_response, dict)
        password_entries = password_response.get("entries")
        self.assertIsInstance(password_entries, list)
        self.assertListEqual(
            [entry.get("domain") for entry in password_entries], ["corp.example.com"]
        )

        password_cap = self.project.cap.get("password")
        self.assertIsInstance(password_cap, dict)
        cap_entries = password_cap.get("entries")
        self.assertIsInstance(cap_entries, list)
        self.assertListEqual(
            [entry.get("domain") for entry in cap_entries], ["corp.example.com"]
        )

    def test_password_policy_not_created_until_metrics_saved(self):
        self.project.workbook_data = {
            "ad": {"domains": [{"domain": "corp.example.com", "total_accounts": 10}]}
        }
        self.project.save(update_fields=["workbook_data"])

        response = self.client_auth.post(
            self.update_url,
            data=json.dumps(
                {
                    "areas": {
                        "password": {
                            "policies": [
                                {
                                    "domain_name": "corp.example.com",
                                    "strong_passwords": 10,
                                }
                            ]
                        }
                    }
                }
            ),
            content_type="application/json",
        )

        self.assertEqual(response.status_code, 200)
        self.project.refresh_from_db()

        workbook_password = (
            self.project.workbook_data.get("password")
            if isinstance(self.project.workbook_data, dict)
            else {}
        )
        policies = (
            workbook_password.get("policies") if isinstance(workbook_password, dict) else None
        )
        self.assertIsInstance(policies, list)
        self.assertListEqual(policies, [])

        self.assertNotIn("password", self.project.cap or {})
        self.assertNotIn("password", self.project.data_responses or {})

    def test_password_policy_saved_after_metrics_added(self):
        self.project.workbook_data = {
            "ad": {"domains": [{"domain": "corp.example.com", "total_accounts": 25}]}
        }
        self.project.save(update_fields=["workbook_data"])

        response = self.client_auth.post(
            self.update_url,
            data=json.dumps(
                {
                    "areas": {
                        "password": {
                            "policies": [
                                {
                                    "domain_name": "corp.example.com",
                                    "passwords_cracked": 5,
                                }
                            ]
                        }
                    }
                }
            ),
            content_type="application/json",
        )

        self.assertEqual(response.status_code, 200)
        self.project.refresh_from_db()

        workbook_password = (
            self.project.workbook_data.get("password")
            if isinstance(self.project.workbook_data, dict)
            else {}
        )
        policies = (
            workbook_password.get("policies") if isinstance(workbook_password, dict) else None
        )
        self.assertIsInstance(policies, list)
        self.assertListEqual(
            [policy.get("domain_name") for policy in policies if isinstance(policy, dict)],
            ["corp.example.com"],
        )

        password_response = (self.project.data_responses or {}).get("password")
        self.assertIsInstance(password_response, dict)
        entries = password_response.get("entries")
        self.assertIsInstance(entries, list)
        self.assertListEqual(
            [entry.get("domain") for entry in entries if isinstance(entry, dict)],
            ["corp.example.com"],
        )

    def test_password_entries_removed_when_all_domains_deleted(self):
        self.project.workbook_data = {
            "ad": {"domains": [{"domain": "corp.example.com"}]},
            "password": {
                "policies": [
                    {"domain_name": "corp.example.com", "password_min_length": 14}
                ]
            },
        }
        self.project.data_responses = {
            "password": {
                "entries": [
                    {"domain": "corp.example.com", "policy_cap_values": {"min_length": 14}}
                ]
            }
        }
        self.project.cap = {
            "password": {
                "entries": [
                    {"domain": "corp.example.com", "policy_cap_values": {"min_length": 14}}
                ]
            }
        }
        self.project.save(update_fields=["workbook_data", "data_responses", "cap"])

        response = self.client_auth.post(
            self.update_url,
            data=json.dumps({"areas": {"password": {"policies": []}}}),
            content_type="application/json",
        )

        self.assertEqual(response.status_code, 200)
        self.project.refresh_from_db()

        workbook_password = (
            self.project.workbook_data.get("password")
            if isinstance(self.project.workbook_data, dict)
            else {}
        )
        policies = workbook_password.get("policies") if isinstance(workbook_password, dict) else None
        self.assertIsInstance(policies, list)
        self.assertListEqual(policies, [])

        self.assertNotIn("password", self.project.data_responses)
        self.assertNotIn("password", self.project.cap)

    def test_upload_populates_project_risks(self):
        workbook_payload = {
            "external_internal_grades": {
                "external": {
                    "osint": {"risk": "high"},
                    "dns": {"risk": "medium"},
                    "nexpose": {"risk": "low"},
                    "web": {"risk": "medium"},
                },
                "internal": {
                    "cloud": {"risk": "medium"},
                    "configuration": {"risk": "low"},
                    "nexpose": {"risk": "high"},
                    "endpoint": {"risk": "medium"},
                    "snmp": {"risk": "low"},
                    "sql": {"risk": "medium"},
                    "iam": {"risk": "high"},
                    "iot_iomt": {"risk": "medium"},
                },
                "iam": {"ad": {"risk": "high"}, "password": {"risk": "low"}},
                "wireless": {"grade": "A-"},
                "firewall": {"grade": "C-"},
                "cloud": {
                    "iam_management": {"risk": "high"},
                    "cloud_management": {"risk": "medium"},
                    "system_configuration": {"risk": "low"},
                },
            },
            "report_card": {
                "overall": "B",
                "external": "C+",
                "internal": "D",
                "wireless": None,
                "firewall": None,
            },
        }

        upload = SimpleUploadedFile(
            "workbook.json",
            json.dumps(workbook_payload).encode("utf-8"),
            content_type="application/json",
        )

        response = self.client_auth.post(self.upload_url, {"workbook_file": upload})

        self.assertEqual(response.status_code, 302)

        self.project.refresh_from_db()
        expected_risks = {
            "osint": "High",
            "dns": "Medium",
            "external_nexpose": "Low",
            "web": "Medium",
            "cloud_config": "Medium",
            "system_config": "Low",
            "internal_nexpose": "High",
            "endpoint": "Medium",
            "snmp": "Low",
            "sql": "Medium",
            "iam": "High",
            "ad": "High",
            "password": "Low",
            "cloud": "Medium",
            "configuration": "Low",
            "overall_risk": "Medium",
            "external": "Medium",
            "internal": "High",
            "wireless": "Low",
            "firewall": "High",
            "iot_iomt_nexpose": "Medium",
            "iam_management": "High",
            "cloud_management": "Medium",
            "system_configuration": "Low",
        }

        self.assertEqual(self.project.risks, expected_risks)

    def test_upload_populates_project_risks_from_report_card_risk_labels(self):
        workbook_payload = {
            "external_internal_grades": {
                "external": {"osint": {"risk": "high"}},
                "internal": {"iam": {"risk": "medium"}},
            },
            "report_card": {
                "overall": "Medium",
                "external": "Low",
                "internal": "Medium-->High",
            },
        }

        upload = SimpleUploadedFile(
            "workbook.json",
            json.dumps(workbook_payload).encode("utf-8"),
            content_type="application/json",
        )

        response = self.client_auth.post(self.upload_url, {"workbook_file": upload})

        self.assertEqual(response.status_code, 302)

        self.project.refresh_from_db()
        self.assertEqual(self.project.risks.get("overall_risk"), "Medium")
        self.assertEqual(self.project.risks.get("external"), "Low")
        self.assertEqual(self.project.risks.get("internal"), "Medium-->High")

        detail_response = self.client_auth.get(self.detail_url)
        self.assertContains(detail_response, "Overall Risk of Medium")
        self.assertNotContains(detail_response, "Overall Risk of Unknown")

    def test_invalid_json_is_rejected(self):
        upload = SimpleUploadedFile(
            "workbook.json",
            b"{not: 'json' }",
            content_type="application/json",
        )

        response = self.client_auth.post(self.upload_url, {"workbook_file": upload})

        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.url, f"{self.detail_url}#workbook")

        self.project.refresh_from_db()
        self.assertEqual(self.project.workbook_data, {})
        self.assertFalse(self.project.workbook_file)

    def test_clearing_workbook_removes_uploaded_artifacts(self):
        workbook_payload = {"dns": {"records": [{"domain": "example.com"}]}}
        workbook_file = SimpleUploadedFile("workbook.json", json.dumps(workbook_payload).encode("utf-8"))
        self.project.workbook_file = workbook_file
        self.project.workbook_data = workbook_payload
        self.project.data_responses = {"sample": "value"}
        self.project.save(update_fields=["workbook_file", "workbook_data", "data_responses"])

        dns_upload = ProjectDataFile.objects.create(
            project=self.project,
            file=SimpleUploadedFile(
                "dns_report.csv",
                b"Status,Info\nFAIL,One or more SOA fields are outside recommended ranges\n",
                content_type="text/csv",
            ),
            requirement_slug="required_dns-report-csv_example-com",
            requirement_label="dns_report.csv",
            requirement_context="example.com",
        )

        self.project.rebuild_data_artifacts()
        self.project.refresh_from_db()
        self.assertTrue(self.project.data_files.exists())
        self.assertIn("dns_issues", self.project.data_artifacts)

        response = self.client_auth.post(self.upload_url, {"clear_workbook": "1"})

        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.url, f"{self.detail_url}#workbook")

        self.project.refresh_from_db()
        self.assertFalse(self.project.workbook_file)
        self.assertEqual(self.project.workbook_data, {})
        self.assertEqual(self.project.data_responses, {})
        self.assertEqual(self.project.risks, {})
        assert_default_nexpose_artifacts(self, self.project.data_artifacts)
        expected_keys = {
            definition["artifact_key"] for definition in NEXPOSE_ARTIFACT_DEFINITIONS.values()
        }
        self.assertEqual(set(self.project.data_artifacts.keys()), expected_keys)


class ProjectDataResponsesUpdateTests(TestCase):
    """Collection of tests for :view:`rolodex.ProjectDataResponsesUpdate`."""

    @classmethod
    def setUpTestData(cls):
        cls.manager = UserFactory(password=PASSWORD, role="manager")
        cls.project_type = ProjectTypeFactory(project_type="CloudFirst")
        cls.project = ProjectFactory(project_type=cls.project_type)
        cls.url = reverse("rolodex:project_data_responses", kwargs={"pk": cls.project.pk})

    def setUp(self):
        self.client_mgr = Client()
        self.assertTrue(self.client_mgr.login(username=self.manager.username, password=PASSWORD))

    def test_scope_string_and_count_saved(self):
        self.project.scoping = {
            "external": {"selected": True},
            "cloud": {"selected": True},
        }
        self.project.save(update_fields=["scoping"])

        response = self.client_mgr.post(self.url, {})

        self.assertEqual(response.status_code, 302)
        self.project.refresh_from_db()
        data = self.project.data_responses
        general = data.get("general", {})
        self.assertEqual(general.get("scope_count"), 2)
        self.assertEqual(
            general.get("scope_string"),
            "External network and systems and Cloud Management & configuration",
        )

    def test_scope_string_uses_selected_scoping(self):
        self.project.scoping = {"external": {"selected": True}}
        self.project.save(update_fields=["scoping"])

        response = self.client_mgr.post(self.url, {})

        self.assertEqual(response.status_code, 302)
        self.project.refresh_from_db()
        data = self.project.data_responses
        general = data.get("general", {})
        self.assertEqual(general.get("scope_count"), 1)
        self.assertEqual(general.get("scope_string"), "External network and systems")

    def test_password_domain_responses_preserved_after_rebuild(self):
        workbook_password_response = {"hashes_obtained": "yes"}
        workbook_domain_values = {
            "corp.example.com": {"policy_cap_values": {"Password Maturity": "medium"}}
        }

        questions = [
            {
                "key": "password_corp-example-com_risk",
                "section_key": "password",
                "field_class": forms.ChoiceField,
                "field_kwargs": {
                    "choices": [("high", "High"), ("medium", "Medium"), ("low", "Low")],
                    "required": False,
                },
                "subheading": "corp.example.com",
                "entry_slug": "password_corp-example-com",
                "entry_field_key": "risk",
            }
        ]

        payload = {"password_corp-example-com_risk": "high"}

        general_cap_map = {
            issue: {"recommendation": recommendation, "score": score}
            for issue, (recommendation, score) in DEFAULT_GENERAL_CAP_MAP.items()
        }

        with mock.patch(
            "ghostwriter.rolodex.views.build_data_configuration",
            return_value=(questions, {}),
        ):
            with mock.patch("ghostwriter.rolodex.models.build_project_artifacts", return_value={}):
                with mock.patch(
                    "ghostwriter.rolodex.models.build_workbook_ad_response", return_value={}
                ):
                    with mock.patch(
                        "ghostwriter.rolodex.models.build_workbook_dns_response", return_value={}
                    ):
                        with mock.patch(
                            "ghostwriter.rolodex.models.build_workbook_firewall_response",
                            return_value={},
                        ):
                            with mock.patch(
                                "ghostwriter.rolodex.models.build_workbook_password_response",
                                return_value=(
                                    workbook_password_response,
                                    workbook_domain_values,
                                    ["corp.example.com"],
                                ),
                            ):
                                with mock.patch(
                                    "ghostwriter.rolodex.models.load_general_cap_map",
                                    return_value=general_cap_map,
                                ):
                                    response = self.client_mgr.post(self.url, payload)

        self.assertEqual(response.status_code, 302)

        self.project.refresh_from_db()
        password_responses = self.project.data_responses.get("password", {})
        entries = password_responses.get("entries") if isinstance(password_responses, dict) else None
        self.assertIsInstance(entries, list)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0].get("domain"), "corp.example.com")
        self.assertEqual(entries[0].get("risk"), "high")

    def test_password_cap_updates_when_questionnaire_changes(self):
        workbook_password_response = {}
        workbook_domain_values = {
            "corp.example.com": {
                "passwords_cracked": 1,
                "lanman": False,
                "no_fgpp": False,
            }
        }

        general_cap_map = {
            "Weak passwords in use": {"recommendation": "", "score": 1},
            "LANMAN password hashing enabled": {"recommendation": "", "score": 1},
            "Fine-grained Password Policies not defined": {"recommendation": "", "score": 1},
            "Additional password controls not implemented": {"recommendation": "", "score": 1},
            "MFA not enforced for all accounts": {"recommendation": "", "score": 1},
        }

        self.project.data_responses = {
            "password": {
                "password_enforce_mfa_all_accounts": "no",
                "password_additional_controls": "no",
            }
        }
        self.project.save(update_fields=["data_responses"])

        with mock.patch("ghostwriter.rolodex.models.build_project_artifacts", return_value={}):
            with mock.patch("ghostwriter.rolodex.models.build_workbook_ad_response", return_value={}):
                with mock.patch(
                    "ghostwriter.rolodex.models.build_workbook_dns_response",
                    return_value={},
                ):
                    with mock.patch(
                        "ghostwriter.rolodex.models.build_workbook_firewall_response",
                        return_value={},
                    ):
                        with mock.patch(
                            "ghostwriter.rolodex.models.build_workbook_password_response",
                            return_value=(
                                workbook_password_response,
                                workbook_domain_values,
                                ["corp.example.com"],
                            ),
                        ):
                            with mock.patch(
                                "ghostwriter.rolodex.models.load_general_cap_map",
                                return_value=general_cap_map,
                            ):
                                self.project.rebuild_data_artifacts()

        self.project.refresh_from_db()
        password_cap = self.project.cap.get("password", {})
        badpass_map = password_cap.get("badpass_cap_map", {})
        self.assertIn("global", badpass_map)

        questions = [
            {
                "key": "password_enforce_mfa_all_accounts",
                "section_key": "password",
                "field_class": forms.ChoiceField,
                "field_kwargs": {
                    "choices": [("yes", "Yes"), ("no", "No")],
                    "required": False,
                },
            },
            {
                "key": "password_additional_controls",
                "section_key": "password",
                "field_class": forms.ChoiceField,
                "field_kwargs": {
                    "choices": [("yes", "Yes"), ("no", "No")],
                    "required": False,
                },
            },
        ]

        payload = {
            "password_enforce_mfa_all_accounts": "yes",
            "password_additional_controls": "yes",
        }

        with mock.patch(
            "ghostwriter.rolodex.views.build_data_configuration",
            return_value=(questions, {}),
        ):
            with mock.patch("ghostwriter.rolodex.models.build_project_artifacts", return_value={}):
                with mock.patch(
                    "ghostwriter.rolodex.models.build_workbook_ad_response", return_value={}
                ):
                    with mock.patch(
                        "ghostwriter.rolodex.models.build_workbook_dns_response",
                        return_value={},
                    ):
                        with mock.patch(
                            "ghostwriter.rolodex.models.build_workbook_firewall_response",
                            return_value={},
                        ):
                            with mock.patch(
                                "ghostwriter.rolodex.models.build_workbook_password_response",
                                return_value=(
                                    workbook_password_response,
                                    workbook_domain_values,
                                    ["corp.example.com"],
                                ),
                            ):
                                with mock.patch(
                                    "ghostwriter.rolodex.models.load_general_cap_map",
                                    return_value=general_cap_map,
                                ):
                                    response = self.client_mgr.post(self.url, payload)

        self.assertEqual(response.status_code, 302)
        self.project.refresh_from_db()

        password_cap = self.project.cap.get("password", {})
        badpass_map = password_cap.get("badpass_cap_map", {})
        self.assertNotIn("global", badpass_map)

    def test_detail_view_displays_uploaded_workbook_sections(self):
        workbook_payload = {
            "client": {"name": "Example Client"},
            "osint": {"total_squat": 1},
        }
        upload = SimpleUploadedFile(
            "workbook.json",
            json.dumps(workbook_payload).encode("utf-8"),
            content_type="application/json",
        )

        self.client_auth.post(self.upload_url, {"workbook_file": upload})

        self.project.refresh_from_db()
        self.addCleanup(lambda: self.project.workbook_file.delete(save=False))

        response = self.client_auth.get(self.detail_url)

        sections = response.context["workbook_sections"]
        self.assertTrue(any(section["key"] == "client" for section in sections))
        client_section = next(section for section in sections if section["key"] == "client")
        self.assertIn("tree", client_section)
        self.assertEqual(client_section["tree"]["type"], "dict")

    def test_required_file_entries_include_existing_uploads(self):
        workbook_payload = {"dns": {"records": [{"domain": "example.com"}]}}
        self.project.workbook_data = workbook_payload
        self.project.save(update_fields=["workbook_data"])

        uploaded = ProjectDataFile.objects.create(
            project=self.project,
            file=SimpleUploadedFile("dns_report.csv", b"domain,value\nexample.com,1\n", content_type="text/csv"),
            requirement_slug="required_dns-report-csv_example-com",
            requirement_label="dns_report.csv",
            requirement_context="example.com",
        )
        self.addCleanup(lambda: uploaded.delete())

        response = self.client_auth.get(self.detail_url)

        requirements = response.context["required_data_files"]
        matching = next(item for item in requirements if item["slug"] == uploaded.requirement_slug)
        self.assertEqual(matching.get("existing"), uploaded)

    def test_burp_requirement_follows_dns_entries(self):
        workbook_payload = {
            "dns": {"records": [{"domain": "example.com"}, {"domain": "test.example.com"}]},
            "web": {"combined_unique": 5},
            "external_nexpose": {"total": 10},
            "internal_nexpose": {"total": 1},
            "iot_iomt_nexpose": {"total": 1},
        }
        self.project.workbook_data = workbook_payload
        self.project.save(update_fields=["workbook_data"])

        response = self.client_auth.get(self.detail_url)

        requirements = response.context["required_data_files"]
        labels = [requirement.get("label") for requirement in requirements]

        self.assertIn("burp_xml.xml", labels)
        for absent in ("burp_cap.csv", "burp-cap.csv", "burp_csv.csv"):
            self.assertNotIn(absent, labels)
        dns_indexes = [index for index, label in enumerate(labels) if label == "dns_report.csv"]
        self.assertTrue(dns_indexes)
        burp_index = labels.index("burp_xml.xml")
        self.assertEqual(burp_index, max(dns_indexes) + 1)
        self.assertEqual(
            labels[burp_index + 1 : burp_index + 4],
            [
                "external_nexpose_xml.xml",
                "internal_nexpose_xml.xml",
                "iot_nexpose_xml.xml",
            ],
        )

    def test_ip_cards_are_first_in_supplementals(self):
        workbook_payload = {
            "web": {"combined_unique": 2},
            "external_nexpose": {"total": 4},
            "internal_nexpose": {"total": 2},
            "iot_iomt_nexpose": {"total": 1},
        }
        self.project.workbook_data = workbook_payload
        self.project.save(update_fields=["workbook_data"])

        response = self.client_auth.get(self.detail_url)

        supplemental_cards = response.context["supplemental_cards"]
        labels = [card["data"]["label"] for card in supplemental_cards]

        ip_labels = [
            IP_ARTIFACT_DEFINITIONS[IP_ARTIFACT_TYPE_EXTERNAL].label,
            IP_ARTIFACT_DEFINITIONS[IP_ARTIFACT_TYPE_INTERNAL].label,
        ]
        self.assertEqual(labels[:2], ip_labels)

        self.assertIn("burp_xml.xml", labels)
        for absent in ("burp_cap.csv", "burp-cap.csv", "burp_csv.csv"):
            self.assertNotIn(absent, labels)

    def test_dns_required_entry_includes_fail_count(self):
        workbook_payload = {"dns": {"records": [{"domain": "example.com"}]}}
        self.project.workbook_data = workbook_payload
        self.project.save(update_fields=["workbook_data"])

        upload = ProjectDataFile.objects.create(
            project=self.project,
            file=SimpleUploadedFile(
                "dns_report.csv",
                b"Status,Info\nFAIL,One or more SOA fields are outside recommended ranges\nFAIL,The domain does not have an SPF record\n",
                content_type="text/csv",
            ),
            requirement_slug="required_dns-report-csv_example-com",
            requirement_label="dns_report.csv",
            requirement_context="example.com",
        )
        self.addCleanup(lambda: upload.delete())

        self.project.rebuild_data_artifacts()

        response = self.client_auth.get(self.detail_url)

        requirements = response.context["required_data_files"]
        matching = next(item for item in requirements if item["slug"] == upload.requirement_slug)
        self.assertEqual(matching.get("parsed_fail_count"), 2)
        self.assertEqual(getattr(matching.get("existing"), "parsed_fail_count", None), 2)

    def test_dns_report_upload_updates_project_artifacts(self):
        self.project.workbook_data = {"dns": {"records": [{"domain": "example.com"}]}}
        self.project.save(update_fields=["workbook_data"])

        upload_url = reverse("rolodex:project_data_file_upload", kwargs={"pk": self.project.pk})
        csv_content = "Status,Info\nFAIL,One or more SOA fields are outside recommended ranges\nFAIL,The domain does not have an SPF record\n"
        upload = SimpleUploadedFile(
            "dns_report.csv",
            csv_content.encode("utf-8"),
            content_type="text/csv",
        )

        response = self.client_auth.post(
            upload_url,
            {
                "file": upload,
                "requirement_slug": "required_dns-report-csv_example-com",
                "requirement_label": "dns_report.csv",
                "requirement_context": "example.com",
                "description": "",
            },
        )

        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.url, f"{self.detail_url}#supplementals")

        self.project.refresh_from_db()
        self.addCleanup(
            lambda: [
                (data_file.file.delete(save=False), data_file.delete())
                for data_file in list(self.project.data_files.all())
            ]
        )
        artifacts = self.project.data_artifacts
        self.assertIn("dns_issues", artifacts)
        issues = artifacts["dns_issues"]
        self.assertEqual(len(issues), 1)
        entry = issues[0]
        self.assertEqual(entry["domain"], "example.com")
        self.assertEqual(len(entry["issues"]), 2)
        first_issue = entry["issues"][0]
        self.assertEqual(
            first_issue,
            {
                "issue": "One or more SOA fields are outside recommended ranges",
                "finding": "configuring DNS records according to best practice",
                "recommendation": "update SOA fields to follow best practice",
                "cap": "Get-SOA $domname",
                "impact": "Incorrect SOA settings can disrupt DNS propagation, caching, and zone transfers, leading to stale or inconsistent domain data.",
            },
        )

    def test_burp_upload_updates_project_artifacts(self):
        self.project.workbook_data = {"web": {"combined_unique": 1}}
        self.project.save(update_fields=["workbook_data"])

        upload_url = reverse("rolodex:project_data_file_upload", kwargs={"pk": self.project.pk})
        csv_content = "\n".join(
            [
                "Host,Risk,Issue,Impact",
                "portal.example.com,High,SQL Injection,This may lead to full database compromise.",
                "portal.example.com,Medium,Cross-Site Scripting,This can result in credential theft.",
                "portal.example.com,Medium,Cross-Site Scripting,This can result in credential theft.",
                "portal.example.com,Medium,Session Fixation,This can lead to account takeover.",
                "portal.example.com,Medium,Session Fixation,This can lead to account takeover.",
                "portal.example.com,Medium,Session Fixation,This can lead to account takeover.",
                "intranet.example.com,Medium,Authentication Bypass,This may expose sensitive data.",
                "intranet.example.com,Medium,Authentication Bypass,This may expose sensitive data.",
                "intranet.example.com,Low,Directory Listing,This may expose directory structure.",
                "intranet.example.com,Low,Directory Listing,This may expose directory structure.",
                "portal.example.com,Low,Missing X-Frame-Options header,This may allow clickjacking.",
                "portal.example.com,Low,Missing X-Frame-Options header,This may allow clickjacking.",
                "portal.example.com,Low,Missing X-Frame-Options header,This may allow clickjacking.",
                "extranet.example.com,Informational,Banner Disclosure,This can reveal version information.",
                "extranet.example.com,Informational,Banner Disclosure,This can reveal version information.",
            ]
        )
        upload = SimpleUploadedFile(
            "burp_csv.csv",
            csv_content.encode("utf-8"),
            content_type="text/csv",
        )

        response = self.client_auth.post(
            upload_url,
            {
                "file": upload,
                "requirement_slug": "required_burp-csv-csv",
                "requirement_label": "burp_csv.csv",
                "requirement_context": "",
                "description": "",
            },
        )

        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.url, f"{self.detail_url}#supplementals")

        self.project.refresh_from_db()
        self.addCleanup(
            lambda: [
                (data_file.file.delete(save=False), data_file.delete())
                for data_file in list(self.project.data_files.all())
            ]
        )

        artifacts = normalize_nexpose_artifacts_map(self.project.data_artifacts)
        self.assertIn("web_issues", artifacts)
        web_artifacts = artifacts["web_issues"]
        self.assertIsInstance(web_artifacts, dict)
        self.assertIn("ai_response", web_artifacts)
        self.assertIsNone(web_artifacts["ai_response"])
        self.assertEqual(
            web_artifacts["low_sample_string"],
            "'Missing X-Frame-Options header', 'Banner Disclosure' and 'Directory Listing'",
        )
        self.assertEqual(
            web_artifacts["med_sample_string"],
            "'lead to account takeover.', 'expose sensitive data.' and 'result in credential theft.'",
        )
        high_summary = web_artifacts["high"]
        self.assertEqual(high_summary["total_unique"], 1)
        self.assertEqual(
            high_summary["items"],
            [
                {
                    "issue": "SQL Injection",
                    "impact": "This may lead to full database compromise.",
                    "fix": "",
                    "count": 1,
                }
            ],
        )

        med_summary = web_artifacts["med"]
        self.assertEqual(med_summary["total_unique"], 3)
        self.assertEqual(len(med_summary["items"]), 3)
        self.assertEqual(med_summary["items"][0]["issue"], "Session Fixation")
        self.assertEqual(med_summary["items"][0]["count"], 3)

        low_summary = web_artifacts["low"]
        self.assertEqual(low_summary["total_unique"], 3)
        self.assertEqual(len(low_summary["items"]), 3)
        self.assertEqual(low_summary["items"][0]["issue"], "Missing X-Frame-Options header")

    def test_firewall_upload_updates_project_artifacts(self):
        self.project.workbook_data = {"firewall": {"unique": 1}}
        self.project.save(update_fields=["workbook_data"])

        upload_url = reverse("rolodex:project_data_file_upload", kwargs={"pk": self.project.pk})
        xml_content = b"""
<root>
  <document>
    <information>
      <devices><device><name>FW-1</name></device></devices>
    </information>
  </document>
  <section ref=\"SECURITYAUDIT\">
    <section ref=\"FILTER.TEST\" title=\"Blocked traffic review\">
      <issuedetails>
        <devices><device><name>FW-1</name></device></devices>
        <ratings><rating>High</rating><cvssv2-temporal score=\"8.5\" /></ratings>
      </issuedetails>
      <section ref=\"IMPACT\"><text>Service disruption</text></section>
      <section ref=\"RECOMMENDATION\"><text>Adjust rule set</text></section>
      <section ref=\"FINDING\"><text>Traffic dropped</text></section>
    </section>
  </section>
</root>
"""
        upload = SimpleUploadedFile(
            "firewall_xml.xml",
            xml_content,
            content_type="application/xml",
        )

        response = self.client_auth.post(
            upload_url,
            {
                "file": upload,
                "requirement_slug": "required_firewall-xml-xml",
                "requirement_label": "firewall_xml.xml",
                "requirement_context": "",
                "description": "",
            },
        )

        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.url, f"{self.detail_url}#supplementals")

        self.project.refresh_from_db()
        self.addCleanup(
            lambda: [
                (data_file.file.delete(save=False), data_file.delete())
                for data_file in list(self.project.data_files.all())
            ]
        )

        artifacts = self.project.data_artifacts
        self.assertIn("firewall_findings", artifacts)
        self.assertIn("firewall_metrics", artifacts)
        metrics = artifacts["firewall_metrics"]
        self.assertEqual(metrics.get("summary", {}).get("unique_high"), 1)

        firewall_cap = self.project.cap.get("firewall")
        self.assertIsInstance(firewall_cap, dict)
        cap_entries = firewall_cap.get("firewall_cap_map")
        self.assertEqual(len(cap_entries), 1)
        cap_entry = cap_entries[0]
        expected_recommendation, expected_score = DEFAULT_GENERAL_CAP_MAP[
            "Business justification for firewall rules"
        ]
        self.assertEqual(
            cap_entry,
            {
                "recommendation": expected_recommendation,
                "score": expected_score,
                "issue": "Blocked traffic review",
                "devices": "FW-1;FW-2",
                "solution": "Adjust rule set",
                "impact": "Service disruption",
                "details": "Traffic dropped",
                "reference": "http://example.com",
                "accepted": "No",
                "type": "External",
                "risk": "High",
                "finding_score": 8.5,
            },
        )
        self.assertEqual(vulnerabilities["med"], {"total_unique": 0, "items": []})
        self.assertEqual(vulnerabilities["low"], {"total_unique": 0, "items": []})

    def test_upload_snmp_csv_updates_metrics_and_artifacts(self):
        snmp_csv = SimpleUploadedFile(
            "snmp.csv",
            b"""Host,String,Access,Desc
host1,public,read-only,desc1
host2,private,read-write,desc2
host1,foo,read-only,desc3
""",
            content_type="text/csv",
        )

        response = self.client_auth.post(self.update_url, {"snmp_csv": snmp_csv})

        self.assertEqual(response.status_code, 200)
        payload = response.json()
        snmp_data = payload.get("workbook_data", {}).get("snmp", {})
        self.assertEqual(snmp_data.get("total_strings"), 3)
        self.assertEqual(snmp_data.get("total_systems"), 2)
        self.assertEqual(snmp_data.get("read_write_access"), "Yes")

        self.project.refresh_from_db()
        self.assertEqual(self.project.workbook_data.get("snmp", {}).get("total_strings"), 3)
        self.assertEqual(
            self.project.workbook_data.get("snmp", {}).get("read_write_access"), "Yes"
        )
        artifacts = self.project.data_artifacts or {}
        self.assertIn("snmp", artifacts)
        self.assertEqual(len(artifacts.get("snmp", [])), 3)
        self.assertEqual(artifacts.get("snmp_file_name"), "snmp.csv")
        self.assertEqual(artifacts.get("snmp_hosts"), ["host1", "host2"])
        self.assertTrue(all(isinstance(record, dict) for record in artifacts.get("snmp", [])))

    def test_upload_snmp_csv_validates_headers(self):
        bad_csv = SimpleUploadedFile(
            "bad_snmp.csv",
            b"Host,String,Desc\nhost1,public,desc1\n",
            content_type="text/csv",
        )

        response = self.client_auth.post(self.update_url, {"snmp_csv": bad_csv})

        self.assertEqual(response.status_code, 400)
        payload = response.json()
        self.assertIn("Missing required SNMP headers", payload.get("error", ""))

        self.project.refresh_from_db()
        self.assertNotIn("snmp", self.project.data_artifacts or {})

    def test_upload_cloud_management_xlsx_populates_metrics(self):
        workbook = Workbook()
        summary = workbook.active
        summary.title = "ExecSummary"
        summary["A4"] = 18
        summary["B4"] = 7

        stream = BytesIO()
        workbook.save(stream)
        upload = SimpleUploadedFile(
            "cloud_management.xlsx",
            stream.getvalue(),
            content_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        )

        response = self.client_auth.post(self.update_url, {"cloud_management_xlsx": upload})

        self.assertEqual(response.status_code, 200)
        payload = response.json()
        cloud_config = payload.get("workbook_data", {}).get("cloud_config", {})
        self.assertEqual(cloud_config.get("pass"), 18)
        self.assertEqual(cloud_config.get("fail"), 7)
        self.assertEqual(
            payload.get("data_artifacts", {}).get("cloud_management_benchmark_file_name"),
            "cloud_management.xlsx",
        )

        self.project.refresh_from_db()
        self.assertEqual(self.project.workbook_data.get("cloud_config", {}).get("pass"), 18)
        self.assertEqual(self.project.workbook_data.get("cloud_config", {}).get("fail"), 7)
        self.assertTrue(
            self.project.data_files.filter(requirement_label="cloud_management_benchmark.xlsx").exists()
        )

    def test_upload_iam_management_xlsx_populates_metrics(self):
        workbook = Workbook()
        summary = workbook.active
        summary.title = "ExecSummary"
        summary["A4"] = 22
        summary["B4"] = 4

        stream = BytesIO()
        workbook.save(stream)
        upload = SimpleUploadedFile(
            "iam_management.xlsx",
            stream.getvalue(),
            content_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        )

        response = self.client_auth.post(self.update_url, {"iam_management_xlsx": upload})

        self.assertEqual(response.status_code, 200)
        payload = response.json()
        iam_config = payload.get("workbook_data", {}).get("iam_cloud_config", {})
        self.assertEqual(iam_config.get("pass"), 22)
        self.assertEqual(iam_config.get("fail"), 4)
        self.assertEqual(
            payload.get("data_artifacts", {}).get("iam_management_benchmark_file_name"),
            "iam_management.xlsx",
        )

        self.project.refresh_from_db()
        self.assertEqual(self.project.workbook_data.get("iam_cloud_config", {}).get("pass"), 22)
        self.assertEqual(self.project.workbook_data.get("iam_cloud_config", {}).get("fail"), 4)
        self.assertTrue(
            self.project.data_files.filter(requirement_label="iam_management_benchmark.xlsx").exists()
        )

    def test_upload_system_configuration_xlsx_populates_metrics(self):
        workbook = Workbook()
        summary = workbook.active
        summary.title = "ExecSummary"
        summary["I16"] = 20.6
        summary["J16"] = 9.2

        sheet_one = workbook.create_sheet("Platform")
        sheet_one.append(["Status", "Title"])
        sheet_one.append(["Pass", "Alpha"])
        sheet_one.append(["Fail", "Beta"])
        sheet_one.append(["Pass", "Gamma"])
        sheet_one.append(["Fail", "Shared"])

        sheet_two = workbook.create_sheet("Identity")
        sheet_two.append(["Status", "Title"])
        sheet_two.append(["Pass", "Alpha"])
        sheet_two.append(["Fail", "Shared"])
        sheet_two.append(["Pass", "Shared"])
        sheet_two.append(["Fail", "Delta"])

        stream = BytesIO()
        workbook.save(stream)
        upload = SimpleUploadedFile(
            "system_configuration.xlsx",
            stream.getvalue(),
            content_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        )

        response = self.client_auth.post(self.update_url, {"system_configuration_xlsx": upload})

        self.assertEqual(response.status_code, 200)
        payload = response.json()
        system_config = payload.get("workbook_data", {}).get("system_config", {})
        self.assertEqual(system_config.get("average_pass"), 21)
        self.assertEqual(system_config.get("average_fail"), 9)
        self.assertEqual(system_config.get("unique_pass"), 3)
        self.assertEqual(system_config.get("unique_fail"), 3)
        self.assertEqual(
            payload.get("data_artifacts", {}).get("system_configuration_benchmark_file_name"),
            "system_configuration.xlsx",
        )

        self.project.refresh_from_db()
        saved_config = self.project.workbook_data.get("system_config", {})
        self.assertEqual(saved_config.get("average_pass"), 21)
        self.assertEqual(saved_config.get("average_fail"), 9)
        self.assertEqual(saved_config.get("unique_pass"), 3)
        self.assertEqual(saved_config.get("unique_fail"), 3)
        self.assertTrue(
            self.project.data_files.filter(
                requirement_label="system_configuration_benchmark.xlsx"
            ).exists()
        )

    def test_upload_cloud_management_xlsx_rejects_missing_exec_summary_without_side_effects(self):
        self.project.workbook_data = {"cloud_config": {"pass": 3, "fail": 1}}
        self.project.save(update_fields=["workbook_data"])

        workbook = Workbook()
        worksheet = workbook.active
        worksheet.title = "NotExecSummary"
        worksheet["A1"] = "Header"
        stream = BytesIO()
        workbook.save(stream)
        upload = SimpleUploadedFile(
            "cloud_invalid.xlsx",
            stream.getvalue(),
            content_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        )

        response = self.client_auth.post(self.update_url, {"cloud_management_xlsx": upload})

        self.assertEqual(response.status_code, 400)
        self.assertIn("ExecSummary", response.json().get("error", ""))

        self.project.refresh_from_db()
        self.assertEqual(self.project.workbook_data.get("cloud_config", {}).get("pass"), 3)
        self.assertEqual(self.project.workbook_data.get("cloud_config", {}).get("fail"), 1)
        self.assertFalse(
            self.project.data_files.filter(requirement_label="cloud_management_benchmark.xlsx").exists()
        )

    def test_remove_snmp_data_clears_artifacts_workbook_and_cap(self):
        self.project.workbook_data = {
            "snmp": {"total_strings": 3, "total_systems": 2, "read_write_access": "Yes"}
        }
        self.project.data_artifacts = {
            "snmp": [{"Host": "host1", "String": "public", "Access": "read-only", "Desc": "desc"}],
            "snmp_file_name": "snmp.csv",
            "snmp_hosts": ["host1"],
        }
        self.project.save(update_fields=["workbook_data", "data_artifacts"])
        self.project.rebuild_data_artifacts()
        self.project.refresh_from_db()

        self.assertIn("snmp", self.project.cap)

        response = self.client_auth.post(
            self.update_url,
            data=json.dumps({"remove_snmp": True}),
            content_type="application/json",
        )

        self.assertEqual(response.status_code, 200)
        self.project.refresh_from_db()

        artifacts = self.project.data_artifacts or {}
        self.assertNotIn("snmp", artifacts)
        self.assertNotIn("snmp_file_name", artifacts)
        self.assertNotIn("snmp_hosts", artifacts)
        self.assertEqual(self.project.workbook_data.get("snmp"), WORKBOOK_DEFAULTS.get("snmp"))
        self.assertNotIn("snmp", self.project.cap or {})

    def test_snmp_file_name_persists_after_rebuild(self):
        snmp_artifacts = {
            "snmp": [
                {"Host": "host1", "String": "public", "Access": "read-only", "Desc": "desc"}
            ],
            "snmp_file_name": "snmp.csv",
            "snmp_hosts": ["host1"],
        }
        self.project.workbook_data = {"snmp": {"total_strings": 1, "total_systems": 1}}
        self.project.data_artifacts = snmp_artifacts
        self.project.save(update_fields=["workbook_data", "data_artifacts"])

        self.project.rebuild_data_artifacts()
        self.project.refresh_from_db()

        artifacts = self.project.data_artifacts or {}
        self.assertEqual(artifacts.get("snmp_file_name"), "snmp.csv")
        self.assertEqual(artifacts.get("snmp"), snmp_artifacts.get("snmp"))
        self.assertEqual(artifacts.get("snmp_hosts"), ["host1"])

    def test_upload_password_csv_populates_metrics(self):
        password_csv = SimpleUploadedFile(
            "passwords.csv",
            b"Domain,Username,NTLM Hash,NTLM Password,NTLM State,User Info,Last Changed Time,Lockout,Disabled,Expired,No Expire,LM Hash\n"
            b"corp.example.com,user1,hash1,pw1,Cracked,info,2024-01-01,N,N,N,Y,\n"
            b"corp.example.com,Admin1,hash2,pw2,Cracked,info,2024-01-02,N,N,N,N,LM1\n"
            b"corp.example.com,user3,hash3,,Not Cracked,info,2024-01-03,N,Y,N,N,\n"
            b"branch.example.com,user4,hash4,pw4,Cracked,info,2024-01-04,N,N,N,N,\n",
            content_type="text/csv",
        )

        self.project.data_artifacts = {"ad": {"corp.example.com": {"admin_users": ["admin1"]}}}
        self.project.save(update_fields=["data_artifacts"])

        response = self.client_auth.post(self.update_url, {"password_csv": password_csv})

        self.assertEqual(response.status_code, 200)
        payload = response.json()
        policies = payload.get("workbook_data", {}).get("password", {}).get("policies", [])
        policy_map = {entry.get("domain_name"): entry for entry in policies}

        corp_policy = policy_map.get("corp.example.com")
        self.assertIsNotNone(corp_policy)
        self.assertEqual(corp_policy.get("passwords_cracked"), 2)
        self.assertEqual(corp_policy.get("lanman_stored"), "Yes")
        self.assertEqual(corp_policy.get("enabled_accounts"), 2)
        self.assertEqual(corp_policy.get("admin_cracked", {}).get("confirm"), "Yes")
        self.assertEqual(corp_policy.get("admin_cracked", {}).get("count"), 1)

        branch_policy = policy_map.get("branch.example.com")
        self.assertIsNotNone(branch_policy)
        self.assertEqual(branch_policy.get("passwords_cracked"), 1)
        self.assertEqual(branch_policy.get("lanman_stored"), "No")

        artifacts = payload.get("data_artifacts", {})
        self.assertIn("password", artifacts)
        self.assertEqual(artifacts.get("password", {}).get("file_name"), "passwords.csv")
        password_artifacts = artifacts.get("password", {})
        self.assertIn("xlsx_base64", password_artifacts)
        expected_filename = (
            re.sub(r"\s+", "_", self.project.client.short_name or self.project.client.name)
            + "_Password_Report.xlsx"
        )
        self.assertEqual(password_artifacts.get("xlsx_filename"), expected_filename)
        domain_artifacts = artifacts.get("password", {}).get("domains", {})
        self.assertIn("corp.example.com", domain_artifacts)
        self.assertEqual(len(domain_artifacts.get("corp.example.com", {}).get("cracked", [])), 2)

    def test_upload_password_csv_validates_headers(self):
        password_csv = SimpleUploadedFile(
            "passwords.csv",
            b"Domain,Username\ncorp.example.com,user1\n",
            content_type="text/csv",
        )

        response = self.client_auth.post(self.update_url, {"password_csv": password_csv})

        self.assertEqual(response.status_code, 400)
        payload = response.json()
        self.assertIn("Missing required password headers", payload.get("error", ""))

    def test_remove_firewall_data_clears_artifacts_and_workbook(self):
        self.project.workbook_data = {"firewall": {"unique": 1}}
        self.project.save(update_fields=["workbook_data"])

        upload_url = reverse("rolodex:project_data_file_upload", kwargs={"pk": self.project.pk})
        xml_content = b"""
<root>
  <document>
    <information>
      <devices><device><name>FW-1</name></device></devices>
    </information>
  </document>
  <section ref=\"SECURITYAUDIT\">
    <section ref=\"FILTER.TEST\" title=\"Blocked traffic review\">
      <issuedetails>
        <devices><device><name>FW-1</name></device></devices>
        <ratings><rating>High</rating><cvssv2-temporal score=\"8.5\" /></ratings>
      </issuedetails>
      <section ref=\"IMPACT\"><text>Service disruption</text></section>
      <section ref=\"RECOMMENDATION\"><text>Adjust rule set</text></section>
      <section ref=\"FINDING\"><text>Traffic dropped</text></section>
    </section>
  </section>
</root>
"""
        upload = SimpleUploadedFile(
            "firewall_xml.xml",
            xml_content,
            content_type="application/xml",
        )

        response = self.client_auth.post(
            upload_url,
            {
                "file": upload,
                "requirement_slug": "required_firewall-xml-xml",
                "requirement_label": "firewall_xml.xml",
                "requirement_context": "",
                "description": "",
            },
        )

        self.assertEqual(response.status_code, 302)
        self.project.refresh_from_db()
        self.addCleanup(
            lambda: [
                (data_file.file.delete(save=False), data_file.delete())
                for data_file in list(self.project.data_files.all())
            ]
        )

        self.assertIn("firewall_metrics", self.project.data_artifacts)

        update_url = reverse(
            "rolodex:project_workbook_data_update", kwargs={"pk": self.project.pk}
        )
        response = self.client_auth.post(
            update_url,
            data=json.dumps({"remove_firewall": True}),
            content_type="application/json",
        )

        self.assertEqual(response.status_code, 200)
        self.project.refresh_from_db()

        self.assertFalse(
            self.project.data_files.filter(requirement_label="firewall_xml.xml").exists()
        )

        artifacts = self.project.data_artifacts or {}
        self.assertNotIn("firewall_findings", artifacts)
        self.assertNotIn("firewall_metrics", artifacts)
        self.assertNotIn("firewall_vulnerabilities", artifacts)

        self.assertEqual(
            self.project.workbook_data.get("firewall"),
            WORKBOOK_DEFAULTS.get("firewall"),
        )

    def test_nexpose_distilled_toggle_updates_cap(self):
        toggle_url = reverse(
            "rolodex:project_nexpose_distilled_update", kwargs={"pk": self.project.pk}
        )

        response = self.client_auth.post(toggle_url, {"nexpose_distilled": "1"})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.url, f"{self.detail_url}#processed-data")

        self.project.refresh_from_db()
        nexpose_section = self.project.cap.get("nexpose")
        self.assertIsInstance(nexpose_section, dict)
        self.assertTrue(nexpose_section.get("distilled"))

        response = self.client_auth.post(toggle_url, {})
        self.assertEqual(response.status_code, 302)
        self.project.refresh_from_db()
        nexpose_section = self.project.cap.get("nexpose")
        self.assertFalse(nexpose_section.get("distilled"))

    def test_external_ip_submission_creates_artifact(self):
        upload_url = reverse("rolodex:project_ip_artifact_upload", kwargs={"pk": self.project.pk})
        response = self.client_auth.post(
            upload_url,
            {
                "ip_type": IP_ARTIFACT_TYPE_EXTERNAL,
                "ip_text": "192.0.2.1\n198.51.100.2\n192.0.2.1",
            },
        )

        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.url, f"{self.detail_url}#supplementals")

        self.project.refresh_from_db()
        definition = IP_ARTIFACT_DEFINITIONS[IP_ARTIFACT_TYPE_EXTERNAL]
        data_file = self.project.data_files.get(requirement_slug=definition.slug)
        self.addCleanup(lambda: (data_file.file.delete(save=False), data_file.delete()))

        artifacts = self.project.data_artifacts
        self.assertIn(definition.artifact_key, artifacts)
        self.assertEqual(artifacts[definition.artifact_key], ["192.0.2.1", "198.51.100.2"])

    def test_internal_ip_submission_accepts_file_upload(self):
        upload_url = reverse("rolodex:project_ip_artifact_upload", kwargs={"pk": self.project.pk})
        ip_file = SimpleUploadedFile(
            "internal_ips.txt",
            b"203.0.113.10\n198.51.100.25\n",
            content_type="text/plain",
        )

        response = self.client_auth.post(
            upload_url,
            {
                "ip_type": IP_ARTIFACT_TYPE_INTERNAL,
                "ip_file": ip_file,
                "ip_text": "198.51.100.25\n",
            },
        )

        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.url, f"{self.detail_url}#supplementals")

        self.project.refresh_from_db()
        definition = IP_ARTIFACT_DEFINITIONS[IP_ARTIFACT_TYPE_INTERNAL]
        data_file = self.project.data_files.get(requirement_slug=definition.slug)
        self.addCleanup(lambda: (data_file.file.delete(save=False), data_file.delete()))

        artifacts = self.project.data_artifacts
        self.assertIn(definition.artifact_key, artifacts)
        self.assertEqual(
            artifacts[definition.artifact_key],
            ["203.0.113.10", "198.51.100.25"],
        )

    def test_data_file_deletion_refreshes_project_artifacts(self):
        self.project.workbook_data = {"dns": {"records": [{"domain": "example.com"}]}}
        self.project.save(update_fields=["workbook_data"])

        upload = ProjectDataFile.objects.create(
            project=self.project,
            file=SimpleUploadedFile(
                "dns_report.csv",
                b"Status,Info\nFAIL,One or more SOA fields are outside recommended ranges\n",
                content_type="text/csv",
            ),
            requirement_slug="required_dns-report-csv_example-com",
            requirement_label="dns_report.csv",
            requirement_context="example.com",
        )
        self.project.rebuild_data_artifacts()

        delete_url = reverse("rolodex:project_data_file_delete", kwargs={"pk": upload.pk})
        response = self.client_auth.post(delete_url)

        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.url, f"{self.detail_url}#supplementals")

        self.project.refresh_from_db()
        assert_default_nexpose_artifacts(self, self.project.data_artifacts)
        expected_keys = {
            definition["artifact_key"] for definition in NEXPOSE_ARTIFACT_DEFINITIONS.values()
        }
        self.assertEqual(set(self.project.data_artifacts.keys()), expected_keys)

    def test_data_file_deletion_returns_json_for_ajax_request(self):
        self.project.workbook_data = {"dns": {"records": [{"domain": "example.com"}]}}
        self.project.save(update_fields=["workbook_data"])

        upload = ProjectDataFile.objects.create(
            project=self.project,
            file=SimpleUploadedFile(
                "dns_report.csv",
                b"Status,Info\nFAIL,One or more SOA fields are outside recommended ranges\n",
                content_type="text/csv",
            ),
            requirement_slug="required_dns-report-csv_example-com",
            requirement_label="dns_report.csv",
            requirement_context="example.com",
        )
        self.project.rebuild_data_artifacts()

        delete_url = reverse("rolodex:project_data_file_delete", kwargs={"pk": upload.pk})
        response = self.client_auth.post(
            delete_url,
            HTTP_X_REQUESTED_WITH="XMLHttpRequest",
        )

        self.assertEqual(response.status_code, 200)
        payload = response.json()
        self.assertTrue(payload.get("success"))
        self.assertEqual(payload.get("redirect_url"), f"{self.detail_url}#supplementals")
        self.assertFalse(self.project.data_files.filter(pk=upload.pk).exists())

    def test_data_file_deletion_falls_back_to_requirement_slug(self):
        self.project.workbook_data = {"dns": {"records": [{"domain": "example.com"}]}}
        self.project.save(update_fields=["workbook_data"])

        upload = ProjectDataFile.objects.create(
            project=self.project,
            file=SimpleUploadedFile(
                "dns_report.csv",
                b"Status,Info\nFAIL,One or more SOA fields are outside recommended ranges\n",
                content_type="text/csv",
            ),
            requirement_slug="required_dns-report-csv_example-com",
            requirement_label="dns_report.csv",
            requirement_context="example.com",
        )
        self.project.rebuild_data_artifacts()

        delete_url = reverse(
            "rolodex:project_data_file_delete",
            kwargs={"pk": upload.pk + 999},
        )
        response = self.client_auth.post(
            delete_url,
            {
                "project_id": str(self.project.pk),
                "requirement_slug": upload.requirement_slug,
            },
        )

        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.url, f"{self.detail_url}#supplementals")
        self.assertFalse(self.project.data_files.filter(pk=upload.pk).exists())
        self.project.refresh_from_db()
        assert_default_nexpose_artifacts(self, self.project.data_artifacts)

    def test_required_artifact_delete_forms_include_success_anchor(self):
        self.project.workbook_data = {"dns": {"records": [{"domain": "example.com"}]}}
        self.project.save(update_fields=["workbook_data"])

        upload = ProjectDataFile.objects.create(
            project=self.project,
            file=SimpleUploadedFile(
                "dns_report.csv",
                b"Status,Info\nFAIL,One or more SOA fields are outside recommended ranges\n",
                content_type="text/csv",
            ),
            requirement_slug="required_dns-report-csv_example-com",
            requirement_label="dns_report.csv",
            requirement_context="example.com",
        )
        self.addCleanup(lambda: upload.delete())

        self.project.rebuild_data_artifacts()
        response = self.client_auth.get(self.detail_url)

        self.assertContains(response, "project-data-file-delete-form")
        self.assertIn(
            f'data-success-url="{self.detail_url}#supplementals"',
            response.content.decode("utf-8"),
        )


class MatrixViewTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.manager = UserFactory(username="matrix_manager", role="manager")
        cls.manager.set_password(PASSWORD)
        cls.manager.save()
        cls.user = UserFactory(username="matrix_user", role="user")
        cls.user.set_password(PASSWORD)
        cls.user.save()

    def test_manager_can_view_vulnerability_matrix(self):
        VulnerabilityMatrixEntry.objects.create(
            vulnerability="SQL Injection",
            action_required="Update all input validation.",
            remediation_impact="High",
            vulnerability_threat="Data exfiltration",
            category="Injection",
        )
        self.client.login(username=self.manager.username, password=PASSWORD)
        response = self.client.get(reverse("rolodex:vulnerability_matrix"))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "SQL Injection")

    def test_vulnerability_matrix_search_filters_results(self):
        VulnerabilityMatrixEntry.objects.create(
            vulnerability="SQL Injection",
            action_required="Update all input validation.",
            remediation_impact="High",
            vulnerability_threat="Data exfiltration",
            category="Injection",
        )
        VulnerabilityMatrixEntry.objects.create(
            vulnerability="Cross-Site Request Forgery",
            action_required="Add CSRF tokens",
            remediation_impact="Medium",
            vulnerability_threat="Session hijacking",
            category="Web",
        )
        self.client.login(username=self.manager.username, password=PASSWORD)
        response = self.client.get(reverse("rolodex:vulnerability_matrix") + "?q=SQL")
        self.assertContains(response, "SQL Injection")
        self.assertNotContains(response, "Cross-Site Request Forgery")

    def test_non_privileged_user_redirected(self):
        self.client.login(username=self.user.username, password=PASSWORD)
        response = self.client.get(reverse("rolodex:web_issue_matrix"))
        self.assertRedirects(response, reverse("home:dashboard"))

    def test_manager_can_create_vulnerability_entry(self):
        self.client.login(username=self.manager.username, password=PASSWORD)
        response = self.client.post(
            reverse("rolodex:vulnerability_matrix_add"),
            {
                "vulnerability": "Cross-Site Scripting",
                "action_required": "Sanitize all user-supplied output.",
                "remediation_impact": "Medium",
                "vulnerability_threat": "Attackers <EC> achieve account takeover.",
                "category": "Injection",
            },
        )
        self.assertRedirects(response, reverse("rolodex:vulnerability_matrix"))
        self.assertTrue(
            VulnerabilityMatrixEntry.objects.filter(vulnerability="Cross-Site Scripting").exists()
        )

    def test_manager_can_import_vulnerability_matrix_csv(self):
        self.client.login(username=self.manager.username, password=PASSWORD)
        csv_content = (
            "vulnerability,action_required,remediation_impact,vulnerability_threat,category\n"
            "Old Vuln,Apply patch,Low,Info leak <EC>,OOD\n"
        )
        upload = SimpleUploadedFile("matrix.csv", csv_content.encode("utf-8"), content_type="text/csv")
        response = self.client.post(
            reverse("rolodex:vulnerability_matrix_import"),
            {"csv_file": upload},
        )
        self.assertRedirects(response, reverse("rolodex:vulnerability_matrix"))
        self.assertTrue(VulnerabilityMatrixEntry.objects.filter(vulnerability="Old Vuln").exists())

    def test_import_rejects_missing_required_fields(self):
        self.client.login(username=self.manager.username, password=PASSWORD)
        csv_content = (
            "vulnerability,action_required,remediation_impact,vulnerability_threat,category\n"
            "Missing Data,,Low,Info leak <EC>,OOD\n"
        )
        upload = SimpleUploadedFile("matrix.csv", csv_content.encode("utf-8"), content_type="text/csv")
        response = self.client.post(
            reverse("rolodex:vulnerability_matrix_import"),
            {"csv_file": upload},
        )
        self.assertRedirects(response, reverse("rolodex:vulnerability_matrix"))
        self.assertFalse(
            VulnerabilityMatrixEntry.objects.filter(vulnerability="Missing Data").exists()
        )

    def test_import_rejects_invalid_category(self):
        self.client.login(username=self.manager.username, password=PASSWORD)
        csv_content = (
            "vulnerability,action_required,remediation_impact,vulnerability_threat,category\n"
            "Bad Category,Apply patch,Low,Info leak <EC>,Other\n"
        )
        upload = SimpleUploadedFile("matrix.csv", csv_content.encode("utf-8"), content_type="text/csv")
        response = self.client.post(
            reverse("rolodex:vulnerability_matrix_import"),
            {"csv_file": upload},
        )
        self.assertRedirects(response, reverse("rolodex:vulnerability_matrix"))
        self.assertFalse(
            VulnerabilityMatrixEntry.objects.filter(vulnerability="Bad Category").exists()
        )

    def test_import_rejects_missing_ec_marker(self):
        self.client.login(username=self.manager.username, password=PASSWORD)
        csv_content = (
            "vulnerability,action_required,remediation_impact,vulnerability_threat,category\n"
            "No Marker,Apply patch,Low,Info leak,OOD\n"
        )
        upload = SimpleUploadedFile("matrix.csv", csv_content.encode("utf-8"), content_type="text/csv")
        response = self.client.post(
            reverse("rolodex:vulnerability_matrix_import"),
            {"csv_file": upload},
        )
        self.assertRedirects(response, reverse("rolodex:vulnerability_matrix"))
        self.assertFalse(
            VulnerabilityMatrixEntry.objects.filter(vulnerability="No Marker").exists()
        )

    def test_import_rejects_placeholder_values(self):
        self.client.login(username=self.manager.username, password=PASSWORD)
        csv_content = (
            "vulnerability,action_required,remediation_impact,vulnerability_threat,category\n"
            "Update Needed,UPDATE ME,Low,Info leak <EC>,OOD\n"
        )
        upload = SimpleUploadedFile("matrix.csv", csv_content.encode("utf-8"), content_type="text/csv")
        response = self.client.post(
            reverse("rolodex:vulnerability_matrix_import"),
            {"csv_file": upload},
        )
        self.assertRedirects(response, reverse("rolodex:vulnerability_matrix"))
        self.assertFalse(
            VulnerabilityMatrixEntry.objects.filter(vulnerability="Update Needed").exists()
        )

    def test_import_rejects_placeholder_values_in_extra_columns(self):
        self.client.login(username=self.manager.username, password=PASSWORD)
        csv_content = (
            "vulnerability,action_required,remediation_impact,vulnerability_threat,category,notes\n"
            "Extra Placeholder,Apply patch,Low,Info leak <EC>,ISC,UPDATE ME soon\n"
        )
        upload = SimpleUploadedFile("matrix.csv", csv_content.encode("utf-8"), content_type="text/csv")
        response = self.client.post(
            reverse("rolodex:vulnerability_matrix_import"),
            {"csv_file": upload},
        )
        self.assertRedirects(response, reverse("rolodex:vulnerability_matrix"))
        self.assertFalse(
            VulnerabilityMatrixEntry.objects.filter(vulnerability="Extra Placeholder").exists()
        )

    def test_import_ignores_additional_columns(self):
        self.client.login(username=self.manager.username, password=PASSWORD)
        csv_content = (
            "vulnerability,action_required,remediation_impact,vulnerability_threat,category,extra\n"
            "Extra Column,Apply patch,Low,Info leak <EC>,ISC,Ignore me\n"
        )
        upload = SimpleUploadedFile("matrix.csv", csv_content.encode("utf-8"), content_type="text/csv")
        response = self.client.post(
            reverse("rolodex:vulnerability_matrix_import"),
            {"csv_file": upload},
        )
        self.assertRedirects(response, reverse("rolodex:vulnerability_matrix"))
        self.assertTrue(
            VulnerabilityMatrixEntry.objects.filter(vulnerability="Extra Column").exists()
        )

    def test_manager_can_export_web_issue_matrix(self):
        WebIssueMatrixEntry.objects.create(title="Missing CSP", impact="Medium", fix="Add policy")
        self.client.login(username=self.manager.username, password=PASSWORD)
        response = self.client.get(reverse("rolodex:web_issue_matrix_export"))
        self.assertEqual(response.status_code, 200)
        self.assertIn("text/csv", response["Content-Type"])
        self.assertIn("Missing CSP", response.content.decode("utf-8"))

    def test_web_issue_matrix_search_filters_results(self):
        WebIssueMatrixEntry.objects.create(title="Missing CSP", impact="Medium", fix="Add policy")
        WebIssueMatrixEntry.objects.create(title="Cross-Site Scripting", impact="High", fix="Encode output")
        self.client.login(username=self.manager.username, password=PASSWORD)
        response = self.client.get(reverse("rolodex:web_issue_matrix") + "?q=Missing")
        self.assertContains(response, "Missing CSP")
        self.assertNotContains(response, "Cross-Site Scripting")

    def test_editing_vulnerability_entry_strips_wysiwyg_html(self):
        # Regression test: manually editing a matrix entry used to save
        # "<p>...</p>" wrapping (and other WYSIWYG markup) into every field
        # on the form, even fields the user didn't touch, because the
        # global TinyMCE bundle auto-attached to the form's textareas. The
        # editor is now opted out, and the form also normalizes any HTML
        # that still arrives back to plain text.
        entry = VulnerabilityMatrixEntry.objects.create(
            vulnerability="Outdated TLS Configuration",
            action_required="Disable weak cipher suites.",
            remediation_impact="Low",
            vulnerability_threat="Attackers <EC> intercept traffic.",
            category="OOD",
        )
        self.client.login(username=self.manager.username, password=PASSWORD)
        response = self.client.post(
            reverse("rolodex:vulnerability_matrix_edit", args=[entry.pk]),
            {
                "vulnerability": "<p>Outdated TLS Configuration</p>",
                "action_required": "<p>Disable weak cipher suites.</p>",
                "remediation_impact": "<p>Low</p>",
                "vulnerability_threat": "<p>Attackers &lt;EC&gt; intercept traffic.</p>",
                "category": "OOD",
            },
        )
        self.assertRedirects(response, reverse("rolodex:vulnerability_matrix"))
        entry.refresh_from_db()
        self.assertEqual(entry.vulnerability, "Outdated TLS Configuration")
        self.assertEqual(entry.action_required, "Disable weak cipher suites.")
        self.assertEqual(entry.remediation_impact, "Low")
        self.assertEqual(entry.vulnerability_threat, "Attackers <EC> intercept traffic.")
        for field_value in (
            entry.vulnerability,
            entry.action_required,
            entry.remediation_impact,
            entry.vulnerability_threat,
        ):
            self.assertNotIn("<p>", field_value)
            self.assertNotIn("</p>", field_value)

    def test_editing_vulnerability_entry_rejects_missing_ec_marker(self):
        entry = VulnerabilityMatrixEntry.objects.create(
            vulnerability="Outdated TLS Configuration",
            action_required="Disable weak cipher suites.",
            remediation_impact="Low",
            vulnerability_threat="Attackers <EC> intercept traffic.",
            category="OOD",
        )
        self.client.login(username=self.manager.username, password=PASSWORD)
        response = self.client.post(
            reverse("rolodex:vulnerability_matrix_edit", args=[entry.pk]),
            {
                "vulnerability": entry.vulnerability,
                "action_required": entry.action_required,
                "remediation_impact": entry.remediation_impact,
                "vulnerability_threat": "<p>Attackers intercept traffic.</p>",
                "category": "OOD",
            },
        )
        self.assertEqual(response.status_code, 200)
        entry.refresh_from_db()
        self.assertEqual(entry.vulnerability_threat, "Attackers <EC> intercept traffic.")

    def test_editing_web_issue_entry_strips_wysiwyg_html(self):
        entry = WebIssueMatrixEntry.objects.create(
            title="Missing CSP",
            impact="Attackers can inject scripts.",
            fix="Add a Content-Security-Policy header.",
        )
        self.client.login(username=self.manager.username, password=PASSWORD)
        response = self.client.post(
            reverse("rolodex:web_issue_matrix_edit", args=[entry.pk]),
            {
                "title": "<p>Missing CSP</p>",
                "impact": "<p>Attackers can inject scripts.</p>",
                "fix": "<p>Add a Content-Security-Policy header.</p>",
            },
        )
        self.assertRedirects(response, reverse("rolodex:web_issue_matrix"))
        entry.refresh_from_db()
        self.assertEqual(entry.title, "Missing CSP")
        self.assertEqual(entry.impact, "Attackers can inject scripts.")
        self.assertEqual(entry.fix, "Add a Content-Security-Policy header.")


class AiReviewAttackPathsParityTests(TestCase):
    """Confirm AD Attack Paths reaches AI Review parity with AD/Password."""

    @classmethod
    def setUpTestData(cls):
        cls.project = ProjectFactory()

    def test_section_appears_when_scoped(self):
        scoping_state = {
            "iam": {"selected": True, "ad": True, "ad_attack_paths": True, "password": True},
        }
        sections = _build_ai_review_sections(scoping_state, {})
        section_keys = {section["key"] for section in sections}
        self.assertIn("ad_attack_paths_rt", section_keys)
        attack_paths_section = next(s for s in sections if s["key"] == "ad_attack_paths_rt")
        self.assertEqual(attack_paths_section["label"], "AD Attack Paths")

    def test_section_omitted_when_not_scoped(self):
        scoping_state = {
            "iam": {"selected": True, "ad": True, "ad_attack_paths": False, "password": True},
        }
        sections = _build_ai_review_sections(scoping_state, {})
        section_keys = {section["key"] for section in sections}
        self.assertNotIn("ad_attack_paths_rt", section_keys)

    def test_prompt_includes_domain_metrics_and_risk(self):
        workbook = {
            "ad_attack_paths": {
                "domains": [
                    {"domain": "corp.example.com", "kerberoastable": 2, "gpp_passwords": 1},
                ]
            },
            "external_internal_grades": {
                "iam": {
                    "ad_attack_paths": {
                        "score": 6.0,
                        "risk": "High",
                        "metric_scores": {"kerberoastable": 6, "gpp_passwords": 5},
                    }
                }
            },
        }
        prompt = _build_ai_review_prompt("ad_attack_paths_rt", self.project, workbook, {})
        self.assertIn("Active Directory attack path findings", prompt)
        self.assertIn("corp.example.com", prompt)
        self.assertIn("Kerberoastable Accounts", prompt)
        self.assertIn("High", prompt)


class ProjectFileCleanupSignalTests(TestCase):
    """Tests that deleting ProjectDataFile/ProjectArtifactFile/Project rows
    also removes their underlying files from storage (see
    ghostwriter/rolodex/signals.py's post_delete receivers)."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        # Real filesystem storage (the default -- see MEDIA_ROOT,
        # config/settings/base.py), pointed at a throwaway temp dir so
        # these tests can assert files are actually gone from disk without
        # touching real media. Matches ProjectWorkbookUploadViewTests above.
        cls._media_root = tempfile.mkdtemp()
        cls._override = override_settings(MEDIA_ROOT=cls._media_root)
        cls._override.enable()

    @classmethod
    def tearDownClass(cls):
        cls._override.disable()
        shutil.rmtree(cls._media_root, ignore_errors=True)
        super().tearDownClass()

    def setUp(self):
        self.project = ProjectFactory()
        self.user = MgrFactory(password=PASSWORD)
        self.client_auth = Client()
        self.assertTrue(self.client_auth.login(username=self.user.username, password=PASSWORD))
        self.detail_url = reverse("rolodex:project_detail", kwargs={"pk": self.project.pk})

    def test_deleting_project_data_file_removes_file_from_storage(self):
        data_file = ProjectDataFile.objects.create(
            project=self.project,
            file=SimpleUploadedFile("evidence.txt", b"content"),
            requirement_label="evidence.txt",
        )
        file_path = data_file.file.path
        self.assertTrue(os.path.exists(file_path))

        data_file.delete()

        self.assertFalse(os.path.exists(file_path))

    def test_deleting_project_artifact_file_removes_file_from_storage(self):
        artifact_file = ProjectArtifactFile.objects.create(
            project=self.project,
            artifact_key="internal_nexpose_metrics",
            file=SimpleUploadedFile("internal_nexpose.xlsx", b"PK\x03\x04"),
            filename="internal_nexpose.xlsx",
            byte_size=4,
        )
        file_path = artifact_file.file.path
        self.assertTrue(os.path.exists(file_path))

        artifact_file.delete()

        self.assertFalse(os.path.exists(file_path))

    def test_queryset_delete_removes_files_from_storage(self):
        # Mirrors remove_sql / DNS domain removal / a dns_csv re-upload
        # (views.py) -- all remove ProjectDataFile rows via a queryset
        # .delete() rather than an instance .delete(), which still emits
        # post_delete per row (documented Django behavior), not just a bulk
        # SQL DELETE with no signals.
        data_file = ProjectDataFile.objects.create(
            project=self.project,
            file=SimpleUploadedFile("sql_report.xlsx", b"content"),
            requirement_label="sql_report.xlsx",
            requirement_slug="required_sql-report-xlsx",
        )
        file_path = data_file.file.path
        self.assertTrue(os.path.exists(file_path))

        self.project.data_files.filter(requirement_slug="required_sql-report-xlsx").delete()

        self.assertFalse(os.path.exists(file_path))

    def test_deleting_project_removes_workbook_and_related_files(self):
        self.project.workbook_file = SimpleUploadedFile("workbook.json", b"{}")
        self.project.save(update_fields=["workbook_file"])
        workbook_path = self.project.workbook_file.path

        data_file = ProjectDataFile.objects.create(
            project=self.project,
            file=SimpleUploadedFile("firewall_xml.xml", b"<root/>"),
            requirement_label="firewall_xml.xml",
        )
        data_file_path = data_file.file.path

        artifact_file = ProjectArtifactFile.objects.create(
            project=self.project,
            artifact_key="firewall_metrics",
            file=SimpleUploadedFile("firewall_data.xlsx", b"PK\x03\x04"),
            filename="firewall_data.xlsx",
            byte_size=4,
        )
        artifact_file_path = artifact_file.file.path

        for path in (workbook_path, data_file_path, artifact_file_path):
            self.assertTrue(os.path.exists(path))

        self.project.delete()

        for path in (workbook_path, data_file_path, artifact_file_path):
            self.assertFalse(os.path.exists(path))

    def test_deleting_supplemental_file_also_removes_its_artifact_file(self):
        # ProjectDataFileDelete (the generic single-file "Supplementals"
        # delete view) only sees the ProjectDataFile being removed, not
        # which upload branch created it -- see
        # _XML_REQUIREMENT_LABEL_TO_ARTIFACT_KEY (views.py). Deleting a
        # Nexpose/firewall XML through it must still clean up that file's
        # generated workbook.
        data_file = ProjectDataFile.objects.create(
            project=self.project,
            file=SimpleUploadedFile("firewall_xml.xml", b"<root/>"),
            requirement_label="firewall_xml.xml",
        )
        data_file_path = data_file.file.path

        artifact_file = ProjectArtifactFile.objects.create(
            project=self.project,
            artifact_key="firewall_metrics",
            file=SimpleUploadedFile("firewall_data.xlsx", b"PK\x03\x04"),
            filename="firewall_data.xlsx",
            byte_size=4,
        )
        artifact_file_path = artifact_file.file.path

        self.assertTrue(os.path.exists(data_file_path))
        self.assertTrue(os.path.exists(artifact_file_path))

        delete_url = reverse("rolodex:project_data_file_delete", kwargs={"pk": data_file.pk})
        response = self.client_auth.post(delete_url)

        self.assertEqual(response.status_code, 302)
        self.assertFalse(os.path.exists(data_file_path))
        self.assertFalse(os.path.exists(artifact_file_path))
        self.assertFalse(
            ProjectArtifactFile.objects.filter(pk=artifact_file.pk).exists()
        )

    def test_clear_workbook_removes_artifact_files(self):
        # clear_workbook (ProjectWorkbookUpload.post) deletes every
        # ProjectDataFile but, before this fix, never touched
        # project.artifact_files -- a generated Nexpose/firewall workbook
        # would survive with nothing left pointing at it.
        self.project.workbook_file = SimpleUploadedFile("workbook.json", b"{}")
        self.project.save(update_fields=["workbook_file"])

        artifact_file = ProjectArtifactFile.objects.create(
            project=self.project,
            artifact_key="internal_nexpose_metrics",
            file=SimpleUploadedFile("internal_nexpose.xlsx", b"PK\x03\x04"),
            filename="internal_nexpose.xlsx",
            byte_size=4,
        )
        artifact_file_path = artifact_file.file.path
        self.assertTrue(os.path.exists(artifact_file_path))

        upload_url = reverse("rolodex:project_workbook", kwargs={"pk": self.project.pk})
        response = self.client_auth.post(upload_url, {"clear_workbook": "1"})

        self.assertEqual(response.status_code, 302)
        self.assertFalse(os.path.exists(artifact_file_path))
        self.assertFalse(
            ProjectArtifactFile.objects.filter(pk=artifact_file.pk).exists()
        )


class EndpointMetricsPayloadTests(TestCase):
    """Tests for ProjectWorkbookDataUpdate._build_endpoint_metrics_payload."""

    def test_non_online_systems_show_computer_name_not_na(self):
        # Regression test: the "not online" branch used to hardcode "N/A"
        # for the Computer column instead of reusing the already-computed
        # computer_name, for every status other than exactly "Online" --
        # confirmed by the user for both "Unreachable" and
        # "AdminRestricted" (see _build_endpoint_metrics_payload, views.py).
        computers = [
            {
                "Computer": "CORP-LAP-01",
                "Online_Status": "Online",
                "securityproducts": [
                    {
                        "SecurityProduct": "Defender",
                        "Version": "1.0",
                        "Status": "Enabled, UpToDate",
                        "LastUpdated": "2026-09-01",
                        "Running": "Yes",
                        "VTP_Enabled": "Yes",
                    }
                ],
            },
            {"Computer": "CORP-WKS-02", "Online_Status": "Unreachable"},
            {"Computer": "CORP-WKS-03", "Online_Status": "AdminRestricted"},
        ]

        payload = ProjectWorkbookDataUpdate._build_endpoint_metrics_payload(
            "example.local", computers
        )

        self.assertEqual(payload["summary"]["total_computers"], 3)
        self.assertEqual(payload["summary"]["online_count"], 1)

        workbook_bytes = base64.b64decode(payload["xlsx_base64"])
        workbook = load_workbook(BytesIO(workbook_bytes))
        sheet = workbook["example.local"]

        # Column order: Online_Status, Computer, Username, SecurityProduct,
        # Version, Status, LastUpdated, Running, VTP_Enabled, SSID, Method
        # (domain_headers, views.py). Grouping by the Computer column is
        # itself part of the regression check -- before the fix, every
        # non-online row's Computer cell was "N/A", so they'd all collapse
        # into one bogus group instead of each computer's own row.
        rows_by_computer: dict = {}
        for row in sheet.iter_rows(min_row=2, values_only=True):
            rows_by_computer.setdefault(row[1], []).append(row)

        unreachable_row = rows_by_computer.get("CORP-WKS-02", [None])[0]
        self.assertIsNotNone(unreachable_row)
        self.assertEqual(unreachable_row[0], "Unreachable")
        self.assertEqual(unreachable_row[1], "CORP-WKS-02")
        self.assertTrue(all(cell == "N/A" for cell in unreachable_row[2:]))

        restricted_row = rows_by_computer.get("CORP-WKS-03", [None])[0]
        self.assertIsNotNone(restricted_row)
        self.assertEqual(restricted_row[0], "AdminRestricted")
        self.assertEqual(restricted_row[1], "CORP-WKS-03")
        self.assertTrue(all(cell == "N/A" for cell in restricted_row[2:]))

        online_row = rows_by_computer.get("CORP-LAP-01", [None])[0]
        self.assertIsNotNone(online_row)
        self.assertEqual(online_row[3], "Defender")
class AiReviewPasswordNistGuidanceTests(TestCase):
    """Confirm the Password AI Review prompt reflects current NIST guidance."""

    @classmethod
    def setUpTestData(cls):
        cls.project = ProjectFactory()

    def _password_workbook(self):
        return {
            "password": {
                "policies": [
                    {
                        "domain": "corp.example.com",
                        "name": "Default Domain Policy",
                        "passwords_cracked": 12,
                        "admin_cracked": 1,
                        "enabled_accounts": 400,
                        "max_age": 0,
                        "complexity_enabled": "FALSE",
                    }
                ]
            },
            "external_internal_grades": {
                "iam": {"password": {"score": 4.0, "risk": "Medium"}},
            },
        }

    def test_prompt_includes_nist_guidance(self):
        prompt = _build_ai_review_prompt(
            "password_rt", self.project, self._password_workbook(), {}
        )
        self.assertIn("Password policy effectiveness", prompt)
        self.assertIn("NIST SP 800-63B", prompt)
        self.assertIn("Do not recommend periodic or forced password expiration", prompt)
        self.assertIn("Do not recommend enabling character-composition", prompt)
        self.assertIn(
            "Prioritize cracked password results and administrator credentials",
            prompt,
        )
        self.assertIn(
            "ecfirst has determined that, based on the defined and implemented password policy",
            prompt,
        )
        self.assertIn("Medium", prompt)

    def test_bare_password_key_also_gets_guidance(self):
        prompt = _build_ai_review_prompt(
            "password", self.project, self._password_workbook(), {}
        )
        self.assertIn("NIST SP 800-63B", prompt)

    def test_other_sections_do_not_receive_password_guidance(self):
        workbook = {
            "ad_attack_paths": {
                "domains": [{"domain": "corp.example.com", "kerberoastable": 1}]
            },
        }
        prompt = _build_ai_review_prompt("ad_attack_paths_rt", self.project, workbook, {})
        self.assertNotIn("NIST SP 800-63B", prompt)


class AiReviewNexposePromptTests(TestCase):
    """Confirm the Nexpose AI review prompts carry severity-ranked issues and category labels."""

    SECTIONS = (
        ("external_nexpose_rt", "external_nexpose"),
        ("internal_nexpose_rt", "internal_nexpose"),
        ("iot_iomt_nexpose_rt", "iot_iomt_nexpose"),
    )

    @classmethod
    def setUpTestData(cls):
        cls.project = ProjectFactory()

    @staticmethod
    def _unique_issue(title, severity, count, category="OOD"):
        return {
            "issue": title,
            "impact": f"{title} impact",
            "severity": severity,
            "count": count,
            "category": category,
            "risk": "High" if severity >= 8 else "Medium",
        }

    def _artifacts(self, prefix, *, include_unique_issues=True):
        # Five frequent high issues crowd out the single severity-10 finding
        # from the count-ranked ``items`` list.
        unique_issues = [
            self._unique_issue(f"Frequent High {index}", 8, count=20 + index) for index in range(5)
        ]
        unique_issues.append(self._unique_issue("Rare Critical", 10, count=1))
        unique_issues.append(self._unique_issue("Frequent Medium", 4, count=50))
        unique_issues.append(self._unique_issue("Top Medium", 7, count=2, category="ISC"))

        metrics = {
            "summary": {
                "total": 10,
                "total_high": 6,
                "total_med": 2,
                "total_low": 0,
                "unique": 8,
                "unique_high": 6,
                "unique_med": 2,
                "unique_low": 0,
                "unique_high_med": 8,
                "total_ood": 7,
                "total_isc": 1,
                "total_iwc": 0,
                "majority_count": 7,
                "minority_count": 1,
            },
            "majority_type": "OOD",
            "minority_type": "ISC",
        }
        if include_unique_issues:
            metrics["unique_issues"] = unique_issues

        frequent_items = [
            {
                "title": f"Frequent High {index}",
                "impact": f"Frequent High {index} impact",
                "count": 20 + index,
                "action_required": "",
                "remediation_impact": "",
                "vulnerability_threat": "",
                "category": "",
            }
            for index in reversed(range(5))
        ]
        vulnerabilities = {
            "label": prefix.replace("_", " ").title(),
            "high": {"total_unique": 6, "items": frequent_items},
            "med": {
                "total_unique": 2,
                "items": [
                    {
                        "title": "Frequent Medium",
                        "impact": "Frequent Medium impact",
                        "count": 50,
                        "action_required": "",
                        "remediation_impact": "",
                        "vulnerability_threat": "",
                        "category": "",
                    }
                ],
            },
            "low": {"total_unique": 0, "items": []},
        }
        return {
            f"{prefix}_metrics": metrics,
            f"{prefix}_vulnerabilities": vulnerabilities,
        }

    @staticmethod
    def _extract_json(prompt):
        start = prompt.index("{")
        end = prompt.rindex("}") + 1
        return json.loads(prompt[start:end])

    def test_prompt_includes_highest_rated_and_category_labels(self):
        matrix = {
            "rare critical": {
                "action_required": "Patch immediately",
                "remediation_impact": "Service restart",
                "vulnerability_threat": "Remote code execution",
                "category": "OOD",
            }
        }
        workbook = {
            "external_internal_grades": {
                "external": {"nexpose": {"score": 5.0, "risk": "High"}},
                "internal": {
                    "nexpose": {"score": 5.0, "risk": "High"},
                    "iot_iomt": {"score": 5.0, "risk": "High"},
                },
            }
        }

        for section_key, prefix in self.SECTIONS:
            with self.subTest(section=section_key):
                with mock.patch(
                    "ghostwriter.rolodex.views.load_vulnerability_matrix", return_value=matrix
                ):
                    prompt = _build_ai_review_prompt(
                        section_key, self.project, workbook, self._artifacts(prefix)
                    )

                payload = self._extract_json(prompt)

                summary = payload["summary"]
                self.assertEqual(summary["majority_type"], "OOD")
                self.assertEqual(summary["majority_label"], "OOD Software or Missing Patches")
                self.assertEqual(summary["minority_type"], "ISC")
                self.assertEqual(summary["minority_label"], "Insecure System Configurations")
                self.assertEqual(summary["majority_count"], 7)

                high = payload["high"]
                self.assertEqual(high["total_unique"], 6)
                self.assertEqual(
                    [item["title"] for item in high["items"]],
                    [f"Frequent High {index}" for index in reversed(range(5))],
                )
                self.assertEqual(high["highest_rated"][0]["title"], "Rare Critical")
                self.assertEqual(high["highest_rated"][0]["severity"], 10)
                self.assertEqual(high["highest_rated"][0]["action_required"], "Patch immediately")
                self.assertEqual(
                    high["highest_rated"][0]["vulnerability_threat"], "Remote code execution"
                )
                self.assertEqual(len(high["highest_rated"]), 5)
                self.assertNotIn(
                    "Rare Critical", [item["title"] for item in high["items"]]
                )

                medium = payload["medium"]
                self.assertEqual(
                    [item["title"] for item in medium["highest_rated"]],
                    ["Top Medium", "Frequent Medium"],
                )
                self.assertEqual(medium["highest_rated"][0]["category"], "ISC")
                self.assertEqual(medium["highest_rated"][0]["action_required"], "")

                self.assertEqual(payload["risk"], "High")
                self.assertIn("End the paragraph with this risk statement", prompt)

    def test_prompt_without_unique_issues_sends_empty_highest_rated(self):
        with mock.patch("ghostwriter.rolodex.views.load_vulnerability_matrix", return_value={}):
            prompt = _build_ai_review_prompt(
                "internal_nexpose_rt",
                self.project,
                {},
                self._artifacts("internal_nexpose", include_unique_issues=False),
            )

        payload = self._extract_json(prompt)
        self.assertEqual(payload["high"]["highest_rated"], [])
        self.assertEqual(payload["medium"]["highest_rated"], [])
        self.assertEqual(len(payload["high"]["items"]), 5)
        self.assertEqual(payload["summary"]["majority_label"], "OOD Software or Missing Patches")

    def test_prompt_omits_category_labels_when_types_missing(self):
        artifacts = self._artifacts("external_nexpose")
        artifacts["external_nexpose_metrics"]["majority_type"] = None
        artifacts["external_nexpose_metrics"]["minority_type"] = None

        with mock.patch("ghostwriter.rolodex.views.load_vulnerability_matrix", return_value={}):
            prompt = _build_ai_review_prompt("external_nexpose_rt", self.project, {}, artifacts)

        summary = self._extract_json(prompt)["summary"]
        for key in ("majority_type", "majority_label", "minority_type", "minority_label"):
            self.assertNotIn(key, summary)
        self.assertEqual(summary["majority_count"], 7)


class AiReviewEndpointPromptTests(TestCase):
    """Confirm the Endpoint AI review prompt sends metrics without the generated workbook bytes."""

    FAKE_XLSX = "UEsDBBQABgAIAAAAIQBi7p1oXgEAAJAEAAATAAgCW0NvbnRlbnRfVHlwZXNdLnhtbCCiBAIooAAC"

    @classmethod
    def setUpTestData(cls):
        cls.project = ProjectFactory()

    def _entry(self, domain, total, online, ood, wifi):
        return {
            "domain": domain,
            "summary": {
                "total_computers": total,
                "online_count": online,
                "systems_ood": ood,
                "wifi_count": wifi,
                "file_name": f"{domain}-endpoint.csv",
            },
            "xlsx_filename": f"endpoint_data_{domain.replace('.', '-')}.xlsx",
            "xlsx_base64": self.FAKE_XLSX,
        }

    @staticmethod
    def _extract_json(prompt):
        return json.loads(prompt[prompt.index("{") : prompt.rindex("}") + 1])

    def test_workbook_keys_are_dropped_from_each_domain_entry(self):
        artifacts = {
            "endpoint": {
                "metrics": {
                    "corp.example.com": self._entry("corp.example.com", 412, 388, 23, 61),
                    "lab.example.com": self._entry("lab.example.com", 40, 35, 2, 0),
                },
                "domains": [],
            }
        }
        workbook = {"external_internal_grades": {"internal": {"endpoint": {"score": 3.0, "risk": "Medium"}}}}

        prompt = _build_ai_review_prompt("endpoint_rt", self.project, workbook, artifacts)
        payload = self._extract_json(prompt)

        self.assertNotIn(self.FAKE_XLSX, prompt)
        self.assertNotIn("xlsx", prompt)
        self.assertEqual(set(payload), {"corp.example.com", "lab.example.com", "risk"})
        self.assertEqual(payload["risk"], "Medium")
        for domain in ("corp.example.com", "lab.example.com"):
            self.assertEqual(set(payload[domain]), {"domain", "summary"})
        self.assertEqual(payload["corp.example.com"]["summary"]["systems_ood"], 23)
        self.assertEqual(payload["corp.example.com"]["summary"]["wifi_count"], 61)
        self.assertEqual(payload["lab.example.com"]["summary"]["total_computers"], 40)
        # The stored artifact is left untouched.
        self.assertEqual(artifacts["endpoint"]["metrics"]["corp.example.com"]["xlsx_base64"], self.FAKE_XLSX)

    def test_legacy_flat_metrics_still_drop_workbook_keys(self):
        artifacts = {
            "endpoint": {
                "metrics": {
                    "domain": "corp.example.com",
                    "summary": {"total_computers": 5},
                    "xlsx_filename": "endpoint_data.xlsx",
                    "xlsx_base64": self.FAKE_XLSX,
                }
            }
        }

        prompt = _build_ai_review_prompt("endpoint_rt", self.project, {}, artifacts)
        payload = self._extract_json(prompt)

        self.assertNotIn(self.FAKE_XLSX, prompt)
        self.assertEqual(set(payload), {"domain", "summary"})

    def test_empty_metrics_sends_note(self):
        prompt = _build_ai_review_prompt("endpoint_rt", self.project, {}, {"endpoint": {"metrics": {}}})

        self.assertIn("No endpoint metrics provided.", prompt)


class AiReviewPromptTemplateOverrideTests(TestCase):
    """Confirm admin-edited prompt text replaces the built-in instruction and footer."""

    @classmethod
    def setUpTestData(cls):
        cls.project = ProjectFactory()

    def _workbook(self):
        return {
            "external_internal_grades": {
                "internal": {"nexpose": {"score": 5.0, "risk": "High"}},
            }
        }

    def _set_prompt(self, section_key, instruction, footer):
        from ghostwriter.commandcenter.models import AIReviewPromptTemplate

        AIReviewPromptTemplate.objects.update_or_create(
            section_key=section_key, defaults={"instruction": instruction, "footer": footer}
        )

    def test_custom_instruction_and_footer_are_used(self):
        from ghostwriter.rolodex.ai_review_prompts import AI_REVIEW_PROMPT_DEFAULTS

        self._set_prompt(
            "internal_nexpose_rt",
            "Write three bullet points about the internal scan ({risk} risk).",
            "Close with: internal risk is {risk}.",
        )

        with mock.patch("ghostwriter.rolodex.views.load_vulnerability_matrix", return_value={}):
            prompt = _build_ai_review_prompt("internal_nexpose_rt", self.project, self._workbook(), {})

        self.assertTrue(prompt.startswith("Write three bullet points about the internal scan (High risk).\n\n{"))
        self.assertTrue(prompt.endswith("}\n\nClose with: internal risk is High."))
        self.assertNotIn(AI_REVIEW_PROMPT_DEFAULTS["internal_nexpose_rt"]["instruction"], prompt)
        self.assertNotIn("End the paragraph with this risk statement", prompt)

    def test_blank_footer_sends_no_footer(self):
        self._set_prompt("internal_nexpose_rt", "Summarize the internal scan.", "")

        with mock.patch("ghostwriter.rolodex.views.load_vulnerability_matrix", return_value={}):
            prompt = _build_ai_review_prompt("internal_nexpose_rt", self.project, self._workbook(), {})

        self.assertTrue(prompt.startswith("Summarize the internal scan.\n\n{"))
        self.assertTrue(prompt.endswith("}"))

    def test_missing_risk_renders_unknown(self):
        self._set_prompt("snmp_rt", "SNMP summary.", "Risk: {risk}.")

        prompt = _build_ai_review_prompt("snmp_rt", self.project, {}, {})

        self.assertTrue(prompt.endswith("Risk: unknown."))

    def test_prompt_texts_mapping_is_preferred_over_lookup(self):
        from ghostwriter.commandcenter.models import AIReviewPromptTemplate

        self._set_prompt("sql_rt", "Stored SQL instruction.", "Stored SQL footer.")
        provided = {"sql_rt": {"instruction": "Provided SQL instruction.", "footer": ""}}

        with mock.patch.object(AIReviewPromptTemplate, "get_prompt_text") as lookup:
            prompt = _build_ai_review_prompt("sql_rt", self.project, {}, {}, prompt_texts=provided)

        lookup.assert_not_called()
        self.assertTrue(prompt.startswith("Provided SQL instruction.\n\n"))
        self.assertNotIn("Stored SQL", prompt)

    def test_default_text_unchanged_without_edits(self):
        from ghostwriter.rolodex.ai_review_prompts import AI_REVIEW_PROMPT_DEFAULTS

        prompt = _build_ai_review_prompt("snmp_rt", self.project, {}, {})

        self.assertTrue(prompt.startswith(AI_REVIEW_PROMPT_DEFAULTS["snmp_rt"]["instruction"] + "\n\n"))
        self.assertTrue(
            prompt.endswith(AI_REVIEW_PROMPT_DEFAULTS["snmp_rt"]["footer"].replace("{risk}", "unknown"))
        )

