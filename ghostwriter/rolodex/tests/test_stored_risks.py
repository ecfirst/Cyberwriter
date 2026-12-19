"""Stored risks and older grade names left by an earlier version (Part B validation, round 4).

``Project.risks`` is a copy of what the workbook gave at the project's last
save. A project last saved by an earlier version of the application keeps
what that version worked out, and a workbook can carry a grade under an
older name that the report card no longer gives. These tests cover the
three things that keep such a row from reaching anyone:

* a report, the project's pages and the prompt for a review work the risks
  out afresh, and are handed older grade names that agree with the report
  card;
* ``refresh_project_risks`` lists the rows that differ and changes nothing
  unless it is told to;
* with ``--apply`` it stores the current values, and never touches a score,
  a grade, the list of grades set by hand or an older name that may be the
  only place an analyst's grade was kept.

Synthetic projects only.
"""

# Standard Libraries
import copy
import io
from unittest import mock

# Django Imports
from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import SimpleTestCase, TestCase
from django.urls import reverse

# Ghostwriter Libraries
from ghostwriter.factories import ProjectFactory
from ghostwriter.modules.custom_serializers import ProjectSerializer
from ghostwriter.rolodex import views as rolodex_views
from ghostwriter.rolodex.management.commands import refresh_project_risks as command
from ghostwriter.rolodex.models import Project, ProjectBusyError
from ghostwriter.rolodex.report_card_grades import alias_differences, has_provenance, sync_grade_aliases
from ghostwriter.rolodex.risk import stored_risk_differences
from ghostwriter.rolodex.tests.test_ca_part_b_round2 import OLDER_PLACES, ReportCardProjectBase

STORED_FIELDS = ("workbook_data", "risks", "data_artifacts", "cap", "data_responses", "scoping", "ca_scope")


def tier_workbook():
    """A workbook as the workbook tool wrote it for a tier project: Wireless graded, Firewall not."""

    return {
        "external_internal_grades": {
            "wireless": {"grade": "High", "total": 5.0},
            "firewall": {"os": {"score": None, "risk": None}},
        },
        "report_card": {"overall": "Medium", "wireless": "High"},
    }


# What the version before this work stored for ``tier_workbook``: it read
# ``grade`` from whichever area came first, so the ungraded Firewall area
# was given the Wireless grade.
STORED_BY_THE_EARLIER_VERSION = {"firewall": "High", "overall_risk": "Medium", "wireless": "High"}
CURRENT_FOR_THE_TIER_WORKBOOK = {"overall_risk": "Medium", "wireless": "High"}


def tier_project(risks=None, workbook=None):
    project = ProjectFactory()
    project.workbook_data = tier_workbook() if workbook is None else workbook
    project.save()
    if risks is not None:
        Project.objects.filter(pk=project.pk).update(risks=risks)
    return Project.objects.get(pk=project.pk)


def stored(project):
    """Everything the project has stored that a refresh could reach, read from the database."""

    row = Project.objects.get(pk=project.pk)
    return {name: copy.deepcopy(getattr(row, name)) for name in STORED_FIELDS}


def run(*arguments):
    out = io.StringIO()
    call_command("refresh_project_risks", *arguments, stdout=out)
    return out.getvalue()


def other_grade(grade):
    return "Low" if grade != "Low" else "High"


class AliasDifferenceTests(SimpleTestCase):
    """What ``alias_differences`` lists is exactly what ``sync_grade_aliases`` would change."""

    def workbook(self):
        return {
            "report_card": {"overall": "High", "external": "Low", "firewall": None},
            "external_internal_grades": {"external": {"total": 1.0, "osint": {"score": 1.0, "risk": "Low"}}},
            "report_card_manual": [],
        }

    def test_each_older_place_is_listed_with_what_it_holds_and_what_the_report_card_holds(self):
        for place, write in OLDER_PLACES.items():
            with self.subTest(place=place):
                workbook = self.workbook()
                write(workbook, "overall", "Medium")
                found = alias_differences(workbook)
                self.assertEqual(len(found), 1, found)
                self.assertEqual(
                    (found[0]["grade"], found[0]["stored"], found[0]["report_card"]), ("overall", "Medium", "High")
                )
                self.assertTrue(sync_grade_aliases(workbook))
                self.assertEqual(alias_differences(workbook), [])

    def test_an_older_name_that_outlived_a_cleared_grade_is_listed(self):
        for place, write in OLDER_PLACES.items():
            with self.subTest(place=place):
                workbook = self.workbook()
                write(workbook, "firewall", "High")
                found = alias_differences(workbook)
                self.assertEqual([(row["stored"], row["report_card"]) for row in found], [("High", None)])

    def test_names_that_agree_and_things_that_are_not_grades_are_not_listed(self):
        workbook = self.workbook()
        for write in OLDER_PLACES.values():
            write(workbook, "overall", "High")
        # A dictionary kept under an area's name is that area's data.
        workbook["grades"]["external"] = {"detail": "kept"}
        self.assertEqual(alias_differences(workbook), [])
        self.assertFalse(sync_grade_aliases(copy.deepcopy(workbook)))

    def test_it_agrees_with_the_sync_and_changes_nothing(self):
        cases = [None, "text", {}, {"report_card": None}, {"report_card": []}, self.workbook()]
        for place, write in OLDER_PLACES.items():
            for key in ("overall", "external", "firewall"):
                workbook = self.workbook()
                write(workbook, key, "Medium")
                cases.append(workbook)
        for workbook in cases:
            with self.subTest(workbook=workbook):
                before = copy.deepcopy(workbook)
                found = alias_differences(workbook)
                self.assertEqual(workbook, before)
                changed = sync_grade_aliases(copy.deepcopy(workbook)) if isinstance(workbook, dict) else False
                self.assertEqual(bool(found), changed)


class StoredRiskDifferenceTests(TestCase):
    def test_a_project_saved_by_this_version_has_none(self):
        project = tier_project()
        self.assertEqual(project.risks, CURRENT_FOR_THE_TIER_WORKBOOK)
        self.assertEqual(stored_risk_differences(project), {})

    def test_what_an_earlier_version_stored_is_named_by_key(self):
        project = tier_project(risks=STORED_BY_THE_EARLIER_VERSION)
        self.assertEqual(stored_risk_differences(project), {"firewall": {"stored": "High", "current": None}})

    def test_a_missing_and_a_changed_rating_are_named(self):
        project = tier_project(risks={"overall_risk": "High"})
        self.assertEqual(
            stored_risk_differences(project),
            {
                "overall_risk": {"stored": "High", "current": "Medium"},
                "wireless": {"stored": None, "current": "High"},
            },
        )

    def test_nothing_stored_and_nothing_to_store_is_no_difference(self):
        for risks in (None, {}):
            project = tier_project(workbook={}, risks=risks)
            self.assertEqual(stored_risk_differences(project), {})

    def test_reading_writes_nothing(self):
        project = tier_project(risks=STORED_BY_THE_EARLIER_VERSION)
        before = stored(project)
        stored_risk_differences(project)
        project.current_risks()
        self.assertEqual(project.risks, STORED_BY_THE_EARLIER_VERSION)
        self.assertEqual(stored(project), before)


class TierReaderTests(TestCase):
    """A tier project last saved by the earlier version: nothing shown or reported reads its stored copy."""

    def setUp(self):
        self.project = tier_project(risks=STORED_BY_THE_EARLIER_VERSION)

    def test_a_report_gets_the_current_risks(self):
        before = stored(self.project)
        context = ProjectSerializer(self.project).data
        self.assertEqual(
            {key: value for key, value in context["risks"].items() if not key.endswith("_rt")},
            CURRENT_FOR_THE_TIER_WORKBOOK,
        )
        self.assertNotIn("firewall_rt", context["risks"])
        self.assertIn("overall_risk_rt", context["risks"])
        # Reading for a report stores nothing, and the project object is left as it was read.
        self.assertEqual(self.project.risks, STORED_BY_THE_EARLIER_VERSION)
        self.assertEqual(stored(self.project), before)

    def test_the_prompt_for_a_review_does_not_carry_the_stored_rating(self):
        workbook = self.project.workbook_data
        prompt = rolodex_views._build_ai_review_prompt("firewall_rt", self.project, workbook, {})
        self.assertNotIn('"risk"', prompt)
        # A rating the workbook does give is still carried.
        prompt = rolodex_views._build_ai_review_prompt("wireless_rt", self.project, workbook, {})
        self.assertIn('"risk": "High"', prompt)

    def test_a_workbook_that_records_nothing_yet_is_handed_over_as_stored(self):
        workbook = tier_workbook()
        workbook["report_card"]["overall_grade"] = "High"
        project = tier_project(workbook=workbook)
        self.assertFalse(has_provenance(project.workbook_data))
        context = ProjectSerializer(project).data
        self.assertEqual(context["workbook_data"]["report_card"]["overall_grade"], "High")
        self.assertEqual(context["workbook_data"]["report_card"]["overall"], "Medium")


class CaReaderTests(ReportCardProjectBase):
    """The same on a project scoped by profile, depth and size, through its real pages."""

    def scored(self):
        return self.score(external={"osint": 1.0}, firewall={"os": 6.0})

    def stale(self, project):
        """Leave the stored row as an earlier build could have: old risks, and an older name out of step."""

        workbook = project.workbook_data
        card = workbook["report_card"]
        self.assertTrue(has_provenance(workbook))
        wrong = other_grade(card["overall"])
        card["overall_grade"] = wrong
        workbook.setdefault("grades", {})["overall"] = wrong
        risks = dict(project.risks)
        risks.update({"overall_risk": wrong, "wireless": "High"})
        Project.objects.filter(pk=project.pk).update(workbook_data=workbook, risks=risks)
        return Project.objects.get(pk=project.pk), wrong

    def test_a_save_leaves_the_stored_copy_current(self):
        project = self.scored()
        self.assertEqual(stored_risk_differences(project), {})
        self.assertEqual(alias_differences(project.workbook_data), [])
        project = self.rescope(q6=False, firewalls=0)
        self.assertEqual(stored_risk_differences(project), {})
        self.assertNotIn("firewall", project.risks)

    def test_a_report_gets_the_current_risks_and_older_names_that_agree(self):
        project, wrong = self.stale(self.scored())
        overall = project.workbook_data["report_card"]["overall"]
        before = stored(project)
        context = ProjectSerializer(project).data
        self.assertEqual(context["risks"]["overall_risk"], overall)
        self.assertNotIn("wireless", context["risks"])
        shown = context["workbook_data"]
        self.assertEqual(shown["report_card"]["overall"], overall)
        self.assertEqual(shown["report_card"]["overall_grade"], overall)
        self.assertEqual(shown["grades"]["overall"], overall)
        # The stored row, and the workbook the project object holds, still say what they said.
        self.assertEqual(project.workbook_data["report_card"]["overall_grade"], wrong)
        self.assertEqual(project.workbook_data["grades"]["overall"], wrong)
        self.assertEqual(stored(project), before)

    def test_the_project_page_asks_its_questions_from_the_current_risks(self):
        project, wrong = self.stale(self.scored())
        current = project.current_risks()
        self.assertNotEqual(current.get("overall_risk"), wrong)
        with mock.patch.object(
            rolodex_views, "build_data_configuration", wraps=rolodex_views.build_data_configuration
        ) as built:
            response = self.client_auth.get(reverse("rolodex:project_detail", kwargs={"pk": project.pk}))
        self.assertEqual(response.status_code, 200)
        self.assertTrue(built.call_args_list)
        for call in built.call_args_list:
            self.assertEqual(call.kwargs["project_risks"], current)
        self.assertEqual(stored(project)["risks"]["overall_risk"], wrong)

    def test_the_next_save_stores_the_current_values(self):
        project, _wrong = self.stale(self.scored())
        project = self.score(external={"osint": 2.0})
        self.assertEqual(stored_risk_differences(project), {})
        self.assertEqual(alias_differences(project.workbook_data), [])


class RefreshCommandTests(ReportCardProjectBase):
    def test_it_needs_to_be_told_which_projects(self):
        with self.assertRaises(CommandError):
            run()
        with self.assertRaises(CommandError):
            run("--project-id", "999999")

    def test_projects_that_are_current_are_not_listed(self):
        tier_project()
        self.score(external={"osint": 1.0})
        output = run("--all")
        self.assertIn("0 project(s) differ. Nothing was changed.", output)
        self.assertNotIn("stored risk", output)

    def test_without_apply_it_lists_and_changes_nothing(self):
        project = tier_project(risks=STORED_BY_THE_EARLIER_VERSION)
        before = stored(project)
        output = run("--all")
        self.assertRegex(output, rf"(?m)^{project.pk}\s+stored risk\s+risks\.firewall\s+High -> \(none\)$")
        self.assertIn("1 project(s) differ. Nothing was changed.", output)
        self.assertEqual(stored(project), before)

    def test_apply_stores_the_current_risks_and_nothing_else(self):
        project = tier_project(risks=STORED_BY_THE_EARLIER_VERSION)
        before = stored(project)
        output = run("--all", "--apply")
        self.assertIn("1 project(s) differed. 1 brought up to date.", output)
        after = stored(project)
        self.assertEqual(after.pop("risks"), CURRENT_FOR_THE_TIER_WORKBOOK)
        before.pop("risks")
        self.assertEqual(after, before)
        self.assertIn("0 project(s) differ.", run("--all"))

    def test_only_the_projects_named_are_looked_at(self):
        first = tier_project(risks=STORED_BY_THE_EARLIER_VERSION)
        second = tier_project(risks=STORED_BY_THE_EARLIER_VERSION)
        output = run("--project-id", str(first.pk), "--apply")
        self.assertIn("1 project(s) differed. 1 brought up to date.", output)
        self.assertEqual(stored(first)["risks"], CURRENT_FOR_THE_TIER_WORKBOOK)
        self.assertEqual(stored(second)["risks"], STORED_BY_THE_EARLIER_VERSION)

    def test_an_older_name_out_of_step_is_set_where_the_workbook_records_its_manual_grades(self):
        project = self.score(external={"osint": 1.0}, firewall={"os": 6.0})
        workbook = project.workbook_data
        overall = workbook["report_card"]["overall"]
        wrong = other_grade(overall)
        workbook["report_card"]["overall_grade"] = wrong
        workbook["external_internal_grades"]["external"]["external_grade"] = "High"
        Project.objects.filter(pk=project.pk).update(workbook_data=workbook, risks={"overall_risk": wrong})
        before = stored(project)

        listed = run("--all")
        self.assertRegex(listed, rf"(?m)^{project.pk}\s+older grade name\s+report_card\.overall_grade\s+{wrong} -> ")
        self.assertRegex(listed, rf"(?m)^{project.pk}\s+stored risk\s+risks\.overall_risk\s+{wrong} -> {overall}$")
        self.assertEqual(stored(project), before)

        run("--all", "--apply")
        after = stored(project)
        fresh = Project.objects.get(pk=project.pk)
        self.assertEqual(after["workbook_data"]["report_card"]["overall_grade"], overall)
        self.assertEqual(
            after["workbook_data"]["external_internal_grades"]["external"]["external_grade"],
            after["workbook_data"]["report_card"]["external"],
        )
        self.assertEqual(after["risks"], fresh.current_risks())
        self.assertEqual(stored_risk_differences(fresh), {})
        self.assertEqual(alias_differences(after["workbook_data"]), [])
        # Only the two older names changed: every score, grade, the list of grades set by hand and
        # the history are as they were.
        expected = copy.deepcopy(before["workbook_data"])
        expected["report_card"]["overall_grade"] = overall
        expected["external_internal_grades"]["external"]["external_grade"] = expected["report_card"]["external"]
        self.assertEqual(after["workbook_data"], expected)
        for name in ("data_artifacts", "cap", "data_responses", "scoping", "ca_scope"):
            self.assertEqual(after[name], before[name], name)

    def test_a_grade_kept_only_under_an_older_name_is_listed_and_never_changed(self):
        # A tier workbook that records nothing yet: the older name is where the grade lives, and
        # the risks are still read from it as they always were.
        workbook = tier_workbook()
        workbook["report_card"] = {"overall": None, "overall_grade": "High", "wireless": "High"}
        project = tier_project(workbook=workbook)
        self.assertEqual(project.risks.get("overall_risk"), "High")
        before = stored(project)
        for arguments in (("--all",), ("--all", "--apply")):
            output = run(*arguments)
            self.assertRegex(
                output,
                rf"(?m)^{project.pk}\s+older grade name, kept\s+report_card\.overall_grade\s+High -> \(none\)$",
            )
            self.assertIn("1 older grade name(s) are in workbooks that do not yet record", output)
            self.assertNotIn("stored risk", output)
            self.assertEqual(stored(project), before)
        self.assertIn("0 brought up to date", output)

    def test_a_conflicting_older_name_is_kept_while_the_stored_risks_are_refreshed(self):
        workbook = tier_workbook()
        workbook["report_card"]["wireless_grade"] = "Low"
        project = tier_project(workbook=workbook, risks=STORED_BY_THE_EARLIER_VERSION)
        before = stored(project)
        output = run("--all", "--apply")
        self.assertIn("older grade name, kept", output)
        after = stored(project)
        self.assertEqual(after["workbook_data"], before["workbook_data"])
        self.assertEqual(after["risks"], Project.objects.get(pk=project.pk).current_risks())
        self.assertNotIn("firewall", after["risks"])

    def test_a_project_another_request_is_changing_is_skipped_and_named(self):
        project = tier_project(risks=STORED_BY_THE_EARLIER_VERSION)
        before = stored(project)
        with mock.patch.object(Project, "lock_for_data_update", side_effect=ProjectBusyError("busy")):
            output = run("--project-id", str(project.pk), "--apply")
        self.assertIn(f"Skipped, because another request was changing them: {project.pk}.", output)
        self.assertIn("0 brought up to date", output)
        self.assertEqual(stored(project), before)

    def test_apply_works_from_the_row_as_it_is_stored_under_the_lock(self):
        project = tier_project(risks=STORED_BY_THE_EARLIER_VERSION)
        seen = []
        real = command.refresh_project

        def recorded(locked):
            seen.append(copy.deepcopy(locked.risks))
            return real(locked)

        with mock.patch.object(command, "refresh_project", side_effect=recorded):
            run("--project-id", str(project.pk), "--apply")
        self.assertEqual(seen, [STORED_BY_THE_EARLIER_VERSION])
        self.assertEqual(stored(project)["risks"], CURRENT_FOR_THE_TIER_WORKBOOK)

    def test_running_it_twice_changes_nothing_more(self):
        project = tier_project(risks=STORED_BY_THE_EARLIER_VERSION)
        run("--all", "--apply")
        once = stored(project)
        output = run("--all", "--apply")
        self.assertIn("0 project(s) differed. 0 brought up to date.", output)
        self.assertEqual(stored(project), once)
