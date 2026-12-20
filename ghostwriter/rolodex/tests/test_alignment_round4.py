"""The fourth review of the template alignment work (2026-12-19), on commit ``94c142d4``.

CW-TA-02: a project scoped by Profile, Depth and Size with no endpoint mode
stored and a scope that cannot give one (resolved scope missing, empty, not
a mapping, without flags for the option, or naming a mode that is not one)
was taken for Active Directory mode, and open wireless figures kept from
an earlier mode were reported. Only an exception while reading the scope
held them back.

Every case is a saved project read the ways a report reads it: the
serializer, the AI request, the supplemental bundle and the action plan.
Synthetic data only.

``Project.save()`` resolves a scope again from its answers whenever the
scope is written, and the manager refuses ``update()`` of it, so a resolved
scope that cannot be read is found only in a row written past the model (an
older version, a migration, the database itself). An ordinary save of
anything else leaves it as it is. The fixtures write theirs the same way,
straight to the row.
"""

# Standard Libraries
import copy
import json
from unittest import mock

# Django Imports
from django.db import connection
from django.test import TestCase

# Ghostwriter Libraries
from ghostwriter.factories import ProjectFactory
from ghostwriter.modules.custom_serializers import ProjectSerializer
from ghostwriter.rolodex import views as rolodex_views
from ghostwriter.rolodex.models import Project
from ghostwriter.rolodex.scoring import endpoint_cloud
from ghostwriter.rolodex.tests.test_alignment_review import scoped_project
from ghostwriter.rolodex.tests.test_alignment_round2 import ENDPOINT_FILE, PROMPTS, bundle, endpoint_area, names_with
from ghostwriter.rolodex.tests.test_alignment_round3 import FLAT_METRICS, flat_evidence, wifi_text

OPTION = endpoint_cloud.OPTION_ID
WIFI_ISSUE = endpoint_cloud.WIFI_CAP_ISSUES[0]
# Answers kept from an earlier mode, with values that are found nowhere else.
RESPONSES = {
    "endpoint": {
        "entries": [{"domain": "corp.test", "av_gap": "Low", "open_wifi": "wifi-risk-sentinel"}],
        "domains_str": "corp.test",
        "ood_count_str": "2",
        "ood_risk_string": "Low",
        "wifi_count_str": "wifi-count-sentinel",
        "wifi_risk_string": "wifi-risk-sentinel",
    }
}


def without_resolved(scope):
    scope.pop("resolved", None)


def resolved_as(value):
    def change(scope):
        scope["resolved"] = value

    return change


def flags_as(value):
    def change(scope):
        scope["resolved"] = dict(scope["resolved"], option_flags=value)

    return change


def option_as(value):
    def change(scope):
        flags = dict(scope["resolved"]["option_flags"])
        if value is None:
            flags.pop(OPTION, None)
        else:
            flags[OPTION] = value
        scope["resolved"] = dict(scope["resolved"], option_flags=flags)

    return change


# Every way the scope can fail to name a mode, short of raising.
BROKEN_SCOPES = {
    "no resolved scope": without_resolved,
    "resolved scope is null": resolved_as(None),
    "resolved scope is a list": resolved_as(["internal.endpoint"]),
    "resolved scope is text": resolved_as("ad"),
    "resolved scope is empty": resolved_as({}),
    "no option flags": flags_as(None),
    "option flags are a list": flags_as([OPTION]),
    "no flags for the option": option_as(None),
    "flags for the option are text": option_as("ad"),
    "no mode among the flags": option_as({}),
    "mode is null": option_as({"endpoint_mode": None}),
    "mode is not one": option_as({"endpoint_mode": "hybrid"}),
    "mode is a number": option_as({"endpoint_mode": 1}),
    "mode is a list": option_as({"endpoint_mode": ["ad"]}),
}


class UnverifiedEndpointModeTests(TestCase):
    """No mode stored and none to be had from the scope: the figures are held back, and return with a mode."""

    def seeded(self, mode=None, change=None, project=None):
        project = project or scoped_project()
        project.workbook_data = {"endpoint": endpoint_area(mode)}
        project.data_artifacts = flat_evidence()
        project.data_responses = copy.deepcopy(RESPONSES)
        project.cap = {
            "endpoint": {"endpoint_cap_map": {"corp.test": {WIFI_ISSUE: {"score": 4}, "Another issue": {"score": 2}}}}
        }
        project.save()
        if change is not None:
            scope = copy.deepcopy(project.ca_scope)
            change(scope)
            # Past the model, as such a row comes to be: a save would resolve the scope again.
            with connection.cursor() as cursor:
                cursor.execute(
                    f"UPDATE {Project._meta.db_table} SET ca_scope = %s::jsonb WHERE id = %s",  # nosec B608
                    [json.dumps(scope), project.pk],
                )
        return Project.objects.get(pk=project.pk)

    def prompt(self, project):
        return rolodex_views._build_ai_review_prompt(
            "endpoint", project, project.workbook_data, project.data_artifacts, prompt_texts=PROMPTS
        )

    def assert_held_back(self, project, case):
        self.assertTrue(project.is_ca_model, case)
        with mock.patch.object(endpoint_cloud.logger, "warning") as warned:
            self.assertEqual(endpoint_cloud.project_wifi_state(project), endpoint_cloud.WIFI_UNVERIFIED, case)
            self.assertFalse(endpoint_cloud.project_wifi_assessed(project), case)
        self.assertTrue(warned.called, case)
        # The log names the project and why. Nothing of its data is in the line.
        self.assertNotIn("corp.test", wifi_text(warned.call_args.args))
        with mock.patch.object(endpoint_cloud.logger, "warning"):
            data = ProjectSerializer(project).data
            prompt = self.prompt(project)
            files = bundle(project)
        report = wifi_text(data)
        for held in ("Cafe-Free", "wifi-count-sentinel", "wifi-risk-sentinel", WIFI_ISSUE):
            self.assertNotIn(held, report, (case, held))
        for held in ("wifi_count", "Cafe-Free", "xlsx"):
            self.assertNotIn(held, prompt, (case, held))
            self.assertNotIn(held, wifi_text(data["data_artifacts"]["endpoint"]), (case, held))
        # The answers keep their names and say nothing.
        answers = data["data_responses"]["endpoint"]
        self.assertEqual((answers["wifi_count_str"], answers["wifi_risk_string"]), ("", ""), case)
        self.assertEqual(answers["ood_count_str"], "2", case)
        self.assertIn("Another issue", wifi_text(data["cap"]), case)
        # What is not a wireless figure is still reported.
        self.assertEqual(data["data_artifacts"]["endpoint"]["metrics"]["summary"]["systems_ood"], 2, case)
        self.assertIn('"systems_ood": 2', prompt, case)
        # The request says why there is no figure, and does not say the mode was cloud.
        self.assertIn("could not be established", prompt, case)
        self.assertNotIn("was not collected", prompt, case)
        area = data["workbook_data"]["endpoint"]
        self.assertEqual(area["domains"][0]["open_wifi"], None, case)
        self.assertEqual(area["domains"][0]["systems_ood"], 2, case)
        self.assertNotEqual(area.get("endpoint_mode"), "cloud", case)
        self.assertIs(area[endpoint_cloud.WIFI_UNVERIFIED_KEY], True, case)
        self.assertEqual(names_with(files, ENDPOINT_FILE), [], case)

    def test_every_way_the_scope_can_fail_to_name_a_mode_holds_the_figures_back(self):
        for case, change in BROKEN_SCOPES.items():
            with self.subTest(case=case):
                project = self.seeded(change=change)
                self.assert_held_back(project, case)
                # Nothing stored was changed by reading it.
                stored = Project.objects.get(pk=project.pk)
                self.assertEqual(stored.data_artifacts["endpoint"]["metrics"], FLAT_METRICS)
                self.assertEqual(stored.data_responses["endpoint"]["wifi_count_str"], "wifi-count-sentinel")
                self.assertIn(WIFI_ISSUE, stored.cap["endpoint"]["endpoint_cap_map"]["corp.test"])
                self.assertEqual(stored.workbook_data["endpoint"]["domains"][0]["open_wifi"], 13)

    def test_the_review_case(self):
        # No stored mode, ``_ca_resolved()`` answering {}, a count kept from before.
        project = self.seeded(change=resolved_as({}))
        self.assertEqual(project._ca_resolved(), {})  # pylint: disable=protected-access
        with mock.patch.object(endpoint_cloud.logger, "warning"):
            self.assertFalse(endpoint_cloud.project_wifi_assessed(project))
            self.assertNotIn('"wifi_count": 13', self.prompt(project))

    def test_an_ordinary_save_leaves_the_scope_as_unreadable_as_it_was(self):
        project = self.seeded(change=resolved_as({}))
        project.note = "Edited by hand"
        project.save()
        project = Project.objects.get(pk=project.pk)
        self.assertEqual(project._ca_resolved(), {})  # pylint: disable=protected-access
        self.assert_held_back(project, "after a save")

    def test_the_figures_return_with_a_mode(self):
        broken = self.seeded(change=resolved_as({}))
        with mock.patch.object(endpoint_cloud.logger, "warning"):
            self.assertNotIn("wifi_count", self.prompt(broken))
        # A mode stored with the workbook decides, whatever the scope can say.
        workbook = copy.deepcopy(broken.workbook_data)
        workbook["endpoint"]["endpoint_mode"] = "ad"
        broken.workbook_data = workbook
        broken.save()
        stored = Project.objects.get(pk=broken.pk)
        self.assertEqual(endpoint_cloud.project_wifi_state(stored), endpoint_cloud.WIFI_ASSESSED)
        self.assertIn('"wifi_count": 13', self.prompt(stored))
        data = ProjectSerializer(stored).data
        self.assertEqual(data["data_artifacts"]["endpoint"]["metrics"]["wifi_count"], 13)
        self.assertEqual(data["workbook_data"]["endpoint"]["domains"][0]["open_wifi"], 13)
        self.assertNotIn(endpoint_cloud.WIFI_UNVERIFIED_KEY, data["workbook_data"]["endpoint"])
        # And so does a scope that names one again.
        mended = self.seeded(change=option_as({"endpoint_mode": "ad"}))
        self.assertEqual(endpoint_cloud.project_wifi_state(mended), endpoint_cloud.WIFI_ASSESSED)
        self.assertIn('"wifi_count": 13', self.prompt(mended))

    def test_a_mode_that_is_known_is_read_as_before(self):
        cases = (
            ("ad", None, endpoint_cloud.WIFI_ASSESSED),
            ("cloud", None, endpoint_cloud.WIFI_CLOUD),
            # The stored mode wins over the scope's, as the card's typed mode does.
            ("cloud", option_as({"endpoint_mode": "ad"}), endpoint_cloud.WIFI_CLOUD),
            ("ad", resolved_as({}), endpoint_cloud.WIFI_ASSESSED),
            (None, option_as({"endpoint_mode": "cloud"}), endpoint_cloud.WIFI_CLOUD),
            (None, option_as({"endpoint_mode": " AD "}), endpoint_cloud.WIFI_ASSESSED),
            (None, None, endpoint_cloud.WIFI_ASSESSED),
        )
        for mode, change, state in cases:
            with self.subTest(mode=mode, state=state):
                project = self.seeded(mode=mode, change=change)
                with mock.patch.object(endpoint_cloud.logger, "warning") as warned:
                    self.assertEqual(endpoint_cloud.project_wifi_state(project), state)
                self.assertFalse(warned.called)
        cloud = self.seeded(mode="cloud")
        prompt = self.prompt(cloud)
        self.assertIn("was not collected", prompt)
        self.assertNotIn("could not be established", prompt)
        area = ProjectSerializer(cloud).data["workbook_data"]["endpoint"]
        self.assertEqual((area["endpoint_mode"], area["domains"][0]["open_wifi"]), ("cloud", None))
        self.assertNotIn(endpoint_cloud.WIFI_UNVERIFIED_KEY, area)

    def test_a_mode_stored_but_not_one_is_no_mode(self):
        project = self.seeded(change=resolved_as({}))
        workbook = copy.deepcopy(project.workbook_data)
        for stored in ("hybrid", "", 3, ["ad"], {"mode": "ad"}):
            workbook["endpoint"]["endpoint_mode"] = stored
            with mock.patch.object(endpoint_cloud.logger, "warning"):
                self.assertEqual(
                    endpoint_cloud.project_wifi_state(project, workbook), endpoint_cloud.WIFI_UNVERIFIED, stored
                )

    def test_a_tier_project_has_no_scope_to_ask_and_reports_its_figures(self):
        tier = self.seeded(project=ProjectFactory())
        self.assertFalse(tier.is_ca_model)
        with mock.patch.object(endpoint_cloud.logger, "warning") as warned:
            self.assertEqual(endpoint_cloud.project_wifi_state(tier), endpoint_cloud.WIFI_ASSESSED)
        self.assertFalse(warned.called)
        data = ProjectSerializer(tier).data
        self.assertEqual(data["data_artifacts"]["endpoint"]["metrics"]["wifi_count"], 13)
        self.assertIn("wifi-count-sentinel", wifi_text(data))
        self.assertIn('"wifi_count": 13', self.prompt(tier))

    def test_answers_kept_with_no_endpoint_values_in_the_workbook_are_held_back_too(self):
        project = self.seeded(change=resolved_as({}))
        project.workbook_data = {}
        project.save()
        project = Project.objects.get(pk=project.pk)
        with mock.patch.object(endpoint_cloud.logger, "warning"):
            data = ProjectSerializer(project).data
        self.assertNotIn("wifi-count-sentinel", wifi_text(data))
        self.assertNotIn("wifi-risk-sentinel", wifi_text(data))
        # The same for a cloud scope whose workbook holds no mode yet.
        native = self.seeded(project=scoped_project("Cloud-Native"))
        native.workbook_data = {}
        native.save()
        native = Project.objects.get(pk=native.pk)
        self.assertEqual(endpoint_cloud.project_wifi_state(native), endpoint_cloud.WIFI_CLOUD)
        self.assertNotIn("wifi-count-sentinel", wifi_text(ProjectSerializer(native).data))

    def test_the_summary_written_for_the_page_holds_the_strings_back(self):
        entries = [{"domain": "corp.test", "av_gap": "Low", "open_wifi": "High"}]
        workbook = {"endpoint": endpoint_area()}
        for assessed, expected in ((True, ("13", "High")), (False, ("", "")), (None, ("13", "High"))):
            section = {"entries": copy.deepcopy(entries)}
            rolodex_views._merge_endpoint_summary(section, workbook, assessed)  # pylint: disable=protected-access
            self.assertEqual((section["wifi_count_str"], section["wifi_risk_string"]), expected, assessed)
            self.assertEqual(section["ood_count_str"], "2")
        # Given the project's own answer, a scope that names no mode writes no string.
        project = self.seeded(change=resolved_as({}))
        with mock.patch.object(endpoint_cloud.logger, "warning"):
            grouped = rolodex_views._build_grouped_data_responses(  # pylint: disable=protected-access
                copy.deepcopy(RESPONSES),
                [],
                existing_grouped=copy.deepcopy(RESPONSES),
                workbook_data=project.workbook_data,
                wifi_assessed=endpoint_cloud.project_wifi_assessed(project, project.workbook_data),
            )
        self.assertEqual((grouped["endpoint"]["wifi_count_str"], grouped["endpoint"]["wifi_risk_string"]), ("", ""))

    def test_a_rebuild_raises_no_open_wireless_action_while_the_mode_is_not_known(self):
        known = self.seeded()
        known.rebuild_data_artifacts()
        self.assertIn(WIFI_ISSUE, json.dumps(known.cap))
        project = self.seeded(change=option_as({"endpoint_mode": "hybrid"}))
        with mock.patch.object(endpoint_cloud.logger, "warning"):
            project.rebuild_data_artifacts()
            project.save()
            project = Project.objects.get(pk=project.pk)
            self.assertNotIn(WIFI_ISSUE, json.dumps(project.cap))
            self.assertNotIn(WIFI_ISSUE, wifi_text(ProjectSerializer(project).data))
        # The count the analyst typed is still stored.
        self.assertEqual(project.workbook_data["endpoint"]["domains"][0]["open_wifi"], 13)
