"""Part C review, finding CW-C03: a firewall score needs proof the audit was run, on the report as it is now.

Real rebuilds of projects with synthetic Nipper reports in both export
formats. A score of "no findings" is given only when the stored results
are current and the report itself shows the audit.
"""

from unittest import mock

from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import SimpleTestCase, TestCase

from ghostwriter.factories import ProjectFactory
from ghostwriter.rolodex import data_parsers
from ghostwriter.rolodex.constants import (
    FIREWALL_AUDITS_FOUND_KEY,
    FIREWALL_AUDITS_KEY,
    FIREWALL_PARSE_ERROR_KEY,
    FIREWALL_SOURCE_KEY,
)
from ghostwriter.rolodex.models import OptionScoringMode, Project, ProjectDataFile
from ghostwriter.rolodex.scoring import rule_inputs
from ghostwriter.rolodex.scoring.context import build_scoring_context, firewall_evidence
from ghostwriter.rolodex.scoring.rules import NOT_IN_SCOPE, NOTES_KEY
from ghostwriter.rolodex.tests.ca_helpers import apply_scope, store_unchecked
from ghostwriter.rolodex.tests.test_ca_followup import attach_firewall, ca_project, tier
from ghostwriter.rolodex.tests.test_ca_remediation import NIPPER_DOCUMENT, NIPPER_REPORT_ROOT, answers_for

ALL_AUDITS = ["VULNAUDIT", "SECURITYAUDIT", "COMPLEXITY"]


def section(ref, body=""):
    return f'<section ref="{ref}">{body}</section>'


def document(*sections):
    return ("<root>" + "".join(sections) + "</root>").encode()


VULN_HIGH = (
    '<section ref="VULNAUDIT.CVE-2017-0001" title="CVE-2017-0001">'
    '<infobox title="Overall Rating: High" dataformat="dual"><infodata label="CVSSv2 Score">9.0</infodata></infobox>'
    '<section title="Summary"><text>FW-EDGE is affected.</text></section></section>'
)
CONFIG_FINDING = (
    '<section ref="AUTH.WEAK" title="Weak administration service">'
    "<issuedetails><devices><device><name>FW-EDGE</name></device></devices>"
    '<ratings><rating>High</rating><cvssv2-temporal score="8.1" /></ratings></issuedetails>'
    '<section ref="IMPACT"><text>Impact.</text></section><section ref="RECOMMENDATION"><text>Fix.</text></section>'
    '<section ref="FINDING"><list><item>Telnet is enabled</item></list></section></section>'
)
# One audit only, each with a finding; and every audit run with nothing found.
OS_ONLY = document(section("VULNAUDIT", VULN_HIGH))
CONFIG_ONLY = document(section("SECURITYAUDIT", CONFIG_FINDING))
CONFIG_ONLY_CLEAN = document(section("SECURITYAUDIT"))
ALL_CLEAN = document(section("VULNAUDIT"), section("SECURITYAUDIT"), section("COMPLEXITY"))
BOTH = document(section("VULNAUDIT", VULN_HIGH), section("SECURITYAUDIT", CONFIG_FINDING), section("COMPLEXITY"))
REPORT_ROOT_EMPTY = b"<report><sections></sections></report>"


def rebuilt(project, xml=None):
    if xml is not None:
        attach_firewall(project, xml)
    project.rebuild_data_artifacts()
    return Project.objects.get(pk=project.pk)


def grade(project, option):
    return project.workbook_data["external_internal_grades"]["firewall"][option]


def why(project, option):
    return grade(project, option)["explanations"]["score"]


class CoverageRecordedTests(TestCase):
    """What the parser says a report holds, and what the rebuild keeps of it."""

    def found(self, xml, audits=None):
        coverage = {}
        data_parsers.parse_nipper_firewall_report(
            SimpleUploadedFile("fw.xml", xml), audits=audits or ALL_AUDITS, strict=True, coverage=coverage
        )
        return coverage["audits_found"]

    def test_a_document_reports_the_sections_it_has(self):
        self.assertEqual(self.found(OS_ONLY), ["VULNAUDIT"])
        self.assertEqual(self.found(CONFIG_ONLY), ["SECURITYAUDIT"])
        self.assertEqual(self.found(CONFIG_ONLY_CLEAN), ["SECURITYAUDIT"])
        self.assertEqual(self.found(ALL_CLEAN), ALL_AUDITS)
        self.assertEqual(self.found(NIPPER_DOCUMENT), ["VULNAUDIT", "COMPLEXITY"])
        # A document with no Nipper section at all is not a report, and is refused as before.
        with self.assertRaises(data_parsers.NipperParseError):
            self.found(document())

    def test_a_section_that_was_not_read_is_not_reported(self):
        self.assertEqual(self.found(ALL_CLEAN, audits=["VULNAUDIT"]), ["VULNAUDIT"])

    def test_the_other_format_reports_the_audits_it_has_a_finding_of(self):
        self.assertEqual(self.found(NIPPER_REPORT_ROOT), ALL_AUDITS)
        self.assertEqual(self.found(REPORT_ROOT_EMPTY), [])

    def test_the_parser_is_unchanged_for_callers_that_do_not_ask(self):
        plain = data_parsers.parse_nipper_firewall_report(SimpleUploadedFile("fw.xml", BOTH), audits=ALL_AUDITS)
        coverage = {}
        asked = data_parsers.parse_nipper_firewall_report(
            SimpleUploadedFile("fw.xml", BOTH), audits=ALL_AUDITS, coverage=coverage
        )
        self.assertEqual(plain, asked)
        self.assertEqual(len(plain), 2)

    def test_a_rebuild_stores_the_audits_found_and_a_cached_read_keeps_them(self):
        project = rebuilt(ca_project(), NIPPER_DOCUMENT)
        self.assertEqual(project.data_artifacts[FIREWALL_AUDITS_KEY], ALL_AUDITS)
        self.assertEqual(project.data_artifacts[FIREWALL_AUDITS_FOUND_KEY], ["VULNAUDIT", "COMPLEXITY"])
        with mock.patch(
            "ghostwriter.rolodex.data_parsers.parse_nipper_firewall_report",
            wraps=data_parsers.parse_nipper_firewall_report,
        ) as parse:
            again = rebuilt(Project.objects.get(pk=project.pk))
        parse.assert_not_called()
        self.assertEqual(again.data_artifacts[FIREWALL_AUDITS_FOUND_KEY], ["VULNAUDIT", "COMPLEXITY"])
        self.assertEqual(grade(again, "os")["computed_score"], grade(project, "os")["computed_score"])


class AuditCoverageScoringTests(TestCase):
    """The two options are scored independently, each from its own audit."""

    def test_a_configuration_only_report_does_not_clear_the_operating_system(self):
        for xml in (CONFIG_ONLY, CONFIG_ONLY_CLEAN):
            with self.subTest(clean=xml is CONFIG_ONLY_CLEAN):
                project = rebuilt(ca_project(), xml)
                self.assertEqual(project.data_artifacts[FIREWALL_AUDITS_FOUND_KEY], ["SECURITYAUDIT"])
                os_grade = grade(project, "os")
                self.assertEqual((os_grade["computed_score"], os_grade["not_assessed"]), (None, ["score"]))
                self.assertIn("nothing from the vulnerability audit", why(project, "os"))
                self.assertNotIn("No CVEs", why(project, "os"))
                expected = 1.0 if xml is CONFIG_ONLY_CLEAN else 5.0
                self.assertEqual(grade(project, "configuration")["computed_score"], expected)

    def test_an_os_only_report_does_not_clear_the_configuration(self):
        project = rebuilt(ca_project(), OS_ONLY)
        self.assertEqual(project.data_artifacts[FIREWALL_AUDITS_FOUND_KEY], ["VULNAUDIT"])
        self.assertEqual(grade(project, "os")["computed_score"], 5.0)
        configuration = grade(project, "configuration")
        self.assertEqual((configuration["computed_score"], configuration["not_assessed"]), (None, ["score"]))
        self.assertIn("nothing from the security audit", why(project, "configuration"))
        self.assertNotIn("No findings.", why(project, "configuration"))

    def test_an_audit_that_ran_and_found_nothing_is_clean(self):
        project = rebuilt(ca_project(), ALL_CLEAN)
        self.assertEqual(project.data_artifacts["firewall_findings"], [])
        self.assertEqual((grade(project, "os")["computed_score"], why(project, "os")),
                         (1.0, "No CVEs for the running version."))
        self.assertEqual((grade(project, "configuration")["computed_score"], why(project, "configuration")),
                         (1.0, "No findings."))

    def test_a_real_finding_is_scored(self):
        project = rebuilt(ca_project(), BOTH)
        self.assertEqual(grade(project, "os")["computed_score"], 5.0)
        self.assertEqual(grade(project, "configuration")["computed_score"], 5.0)
        self.assertEqual(grade(project, "configuration")["details"]["inputs"],
                         {"unique_high": 1, "unique_medium": 0, "unique_low": 0})

    def test_a_report_in_the_other_format_with_no_finding_proves_nothing(self):
        project = rebuilt(ca_project(), REPORT_ROOT_EMPTY)
        self.assertEqual(project.data_artifacts[FIREWALL_AUDITS_FOUND_KEY], [])
        self.assertFalse(project.firewall_artifacts_stale)
        for option in ("os", "configuration"):
            self.assertIsNone(grade(project, option)["computed_score"])
        with_findings = rebuilt(ca_project(), NIPPER_REPORT_ROOT)
        self.assertEqual(grade(with_findings, "os")["computed_score"], 2.0)
        self.assertEqual(grade(with_findings, "configuration")["computed_score"], 2.0)

    def test_a_typed_known_exploited_cve_stands_with_no_audit_behind_it(self):
        project = ca_project()
        store_unchecked(project, workbook_data={"firewall": {"os_known_exploited": 2}})
        project = rebuilt(Project.objects.get(pk=project.pk), CONFIG_ONLY_CLEAN)
        os_grade = grade(project, "os")
        self.assertEqual(os_grade["computed_score"], 6.0)
        self.assertIn("known to be exploited", why(project, "os"))
        self.assertIn("nothing from the vulnerability audit", why(project, "os"))

    def test_no_report_is_nothing_to_assess(self):
        project = rebuilt(ca_project())
        for option in ("os", "configuration"):
            entry = grade(project, option)
            self.assertEqual((entry["computed_score"], entry["not_assessed"]), (None, ["score"]))
            self.assertIn("Nothing has been entered or uploaded", entry["explanations"]["score"])

    def test_prefill_takes_a_proven_score_and_never_an_unproven_one(self):
        OptionScoringMode.objects.create(area="firewall", option="os", mode="prefill")
        OptionScoringMode.objects.create(area="firewall", option="configuration", mode="prefill")
        project = rebuilt(ca_project(), CONFIG_ONLY_CLEAN)
        self.assertEqual((grade(project, "os")["score"], grade(project, "os")["score_source"]), (None, "computed"))
        self.assertEqual((grade(project, "configuration")["score"], grade(project, "configuration")["risk"]),
                         (1.0, "Low"))
        # The area total rests on the option that was assessed.
        self.assertEqual(project.workbook_data["external_internal_grades"]["firewall"]["total"], 1.0)
        both = rebuilt(ca_project(), ALL_CLEAN)
        self.assertEqual(grade(both, "os")["score"], 1.0)
        nothing = rebuilt(ca_project(), REPORT_ROOT_EMPTY)
        self.assertIsNone(grade(nothing, "os")["score"])
        self.assertIsNone(nothing.workbook_data["external_internal_grades"]["firewall"].get("total"))


class FreshnessTests(TestCase):
    """Results that are not what the report gives now are kept, and are not scored."""

    def assert_not_scored(self, project, phrase):
        for option in ("os", "configuration"):
            entry = grade(project, option)
            with self.subTest(option=option):
                self.assertEqual((entry["computed_score"], entry["not_assessed"]), (None, ["score"]))
                self.assertIn(phrase, entry["explanations"]["score"])

    def test_a_report_that_cannot_be_read_scores_nothing(self):
        project = rebuilt(ca_project(), b"<report><sections>")
        self.assertIn(FIREWALL_PARSE_ERROR_KEY, project.data_artifacts)
        self.assert_not_scored(project, "could not be read")

    def test_the_same_file_failing_to_parse_keeps_the_results_and_stops_scoring_them(self):
        project = rebuilt(ca_project(), ALL_CLEAN)
        self.assertEqual(grade(project, "os")["computed_score"], 1.0)
        with mock.patch(
            "ghostwriter.rolodex.data_parsers._resolve_cached_or_fresh_parse",
            side_effect=data_parsers.NipperParseError("The firewall report could not be read."),
        ):
            project.rebuild_data_artifacts()
        project = Project.objects.get(pk=project.pk)
        self.assertIn(FIREWALL_PARSE_ERROR_KEY, project.data_artifacts)
        # Kept for reference, with what they were read under.
        self.assertEqual(project.data_artifacts.get("firewall_findings"), [])
        self.assertEqual(project.data_artifacts.get(FIREWALL_AUDITS_FOUND_KEY), ALL_AUDITS)
        self.assert_not_scored(project, "could not be read")
        # Read again without the failure, they are scored again.
        project.rebuild_data_artifacts()
        self.assertEqual(grade(Project.objects.get(pk=project.pk), "os")["computed_score"], 1.0)

    def test_a_scope_change_with_a_failed_reparse_does_not_score_the_earlier_results(self):
        project = rebuilt(ca_project(), ALL_CLEAN)
        apply_scope(project, {"form": answers_for("On-Premises", "comprehensive"),
                              "adjustments": {"fw-rules": {"state": "removed", "reason": "Client asked"}}})
        project.save()
        with mock.patch(
            "ghostwriter.rolodex.data_parsers._resolve_cached_or_fresh_parse",
            side_effect=data_parsers.NipperParseError("The firewall report could not be read."),
        ):
            project.rebuild_data_artifacts()
        project = Project.objects.get(pk=project.pk)
        self.assertTrue(project.firewall_artifacts_stale)
        self.assert_not_scored(project, "could not be read")

    def test_results_read_under_another_scope_are_not_scored(self):
        project = rebuilt(ca_project(), ALL_CLEAN)
        artifacts = dict(project.data_artifacts)
        artifacts[FIREWALL_AUDITS_KEY] = ["SECURITYAUDIT"]
        project = store_unchecked(project, data_artifacts=artifacts)
        self.assertTrue(project.firewall_artifacts_stale)
        evidence = firewall_evidence(project, project.data_artifacts)
        self.assertEqual(evidence["state"], "stale")
        context = build_scoring_context(project, project.workbook_data, project.data_artifacts)
        for inputs in (rule_inputs.firewall_os_inputs, rule_inputs.firewall_configuration_inputs):
            values = inputs({}, project.data_artifacts, context)
            self.assertTrue(values.pop(NOTES_KEY))
            self.assertEqual(set(values.values()), {None})

    def test_a_replaced_report_is_read_again_and_a_removed_one_leaves_nothing(self):
        project = rebuilt(ca_project(), ALL_CLEAN)
        self.assertEqual(grade(project, "os")["computed_score"], 1.0)
        data_file = project.data_files.get(requirement_label="firewall_xml.xml")
        data_file.file.delete(save=False)
        data_file.delete()
        # The stored results now have no report behind them.
        self.assertTrue(project.firewall_artifacts_stale)
        self.assertEqual(firewall_evidence(project, project.data_artifacts)["state"], "stale")
        replaced = rebuilt(Project.objects.get(pk=project.pk), OS_ONLY)
        self.assertEqual(replaced.data_artifacts[FIREWALL_AUDITS_FOUND_KEY], ["VULNAUDIT"])
        self.assertEqual(grade(replaced, "os")["computed_score"], 5.0)
        self.assertIsNone(grade(replaced, "configuration")["computed_score"])
        ProjectDataFile.objects.filter(project=replaced).delete()
        gone = rebuilt(Project.objects.get(pk=replaced.pk))
        self.assertNotIn("firewall_findings", gone.data_artifacts)
        for option in ("os", "configuration"):
            self.assertIsNone(grade(gone, option)["computed_score"])

    def test_results_from_before_coverage_was_recorded_need_the_report_read_again(self):
        project = rebuilt(ca_project(), ALL_CLEAN)
        artifacts = dict(project.data_artifacts)
        artifacts.pop(FIREWALL_AUDITS_FOUND_KEY)
        project = store_unchecked(project, data_artifacts=artifacts)
        # Current by every older check, and still not proof of a clean audit.
        self.assertFalse(project.firewall_artifacts_stale)
        context = build_scoring_context(project, project.workbook_data, project.data_artifacts)
        self.assertEqual(context["firewall_evidence"]["state"], "current")
        self.assertIsNone(context["firewall_evidence"]["audits_found"])
        values = rule_inputs.firewall_os_inputs({}, project.data_artifacts, context)
        self.assertIn("Upload the report again", values[NOTES_KEY][0])
        self.assertIsNone(values["cve_high"])
        # A finding of the audit is proof enough that it ran.
        legacy = dict(artifacts, firewall_findings=[{"Type": "Vuln", "Risk": "High", "Score": 9.0}])
        project = store_unchecked(project, data_artifacts=legacy)
        context = build_scoring_context(project, project.workbook_data, project.data_artifacts)
        values = rule_inputs.firewall_os_inputs({}, project.data_artifacts, context)
        self.assertEqual((values["cve_high"], values["cve_medium"], values["cve_low"]), (1, 0, 0))
        configuration = rule_inputs.firewall_configuration_inputs({}, project.data_artifacts, context)
        self.assertIsNone(configuration["unique_high"])

    def test_a_tier_project_with_results_from_before_any_record_is_not_clean_either(self):
        project = ProjectFactory(project_type=tier("Titanium"))
        project = store_unchecked(project, data_artifacts={"firewall_findings": []})
        self.assertFalse(project.firewall_artifacts_stale)
        evidence = firewall_evidence(project, project.data_artifacts)
        self.assertEqual(evidence["state"], "unrecorded")
        context = build_scoring_context(project, project.workbook_data, project.data_artifacts)
        values = rule_inputs.firewall_os_inputs({}, project.data_artifacts, context)
        self.assertEqual({values[name] for name in ("cve_high", "cve_medium", "cve_low")}, {None})


class EvidenceInputTests(SimpleTestCase):
    """The inputs, given each state of the evidence directly."""

    VULN = {"Type": "Vuln", "Risk": "Medium", "Score": 5.0}
    CONFIG = {"Type": "Config", "Risk": "Low", "Score": 2.0}

    def context(self, state="current", read=ALL_AUDITS, found=ALL_AUDITS, expected=ALL_AUDITS, reason=""):
        return {"is_ca_model": True, "firewall_evidence": {
            "state": state, "reason": reason, "audits_read": read, "audits_found": found,
            "audits_expected": expected,
        }}

    def test_the_reviews_case(self):
        # A configuration finding, read under the security audit only.
        artifacts = {"firewall_findings": [{"Type": "config", "Score": 8.0}]}
        context = self.context(read=["SECURITYAUDIT"], found=["SECURITYAUDIT"])
        values = rule_inputs.firewall_os_inputs({}, artifacts, context)
        self.assertEqual((values["cve_high"], values["cve_medium"], values["cve_low"]), (None, None, None))
        self.assertIn("read without the vulnerability audit", values[NOTES_KEY][0])
        # Without any record of the audits, the same list proves nothing about CVEs.
        bare = rule_inputs.firewall_os_inputs({}, artifacts, {"is_ca_model": True})
        self.assertEqual((bare["cve_high"], bare["cve_medium"], bare["cve_low"]), (None, None, None))

    def test_each_state(self):
        artifacts = {"firewall_findings": [self.VULN, self.CONFIG]}
        current = rule_inputs.firewall_os_inputs({}, artifacts, self.context())
        self.assertEqual((current["cve_high"], current["cve_medium"], current["cve_low"]), (0, 1, 0))
        for state in ("stale", "parse_error"):
            with self.subTest(state=state):
                context = self.context(state=state, reason="Out of date.")
                for inputs in (rule_inputs.firewall_os_inputs, rule_inputs.firewall_configuration_inputs):
                    values = inputs({}, artifacts, context)
                    self.assertEqual(values.pop(NOTES_KEY), ["Out of date."])
                    self.assertEqual(set(values.values()), {None})
        self.assertIsNone(rule_inputs.firewall_os_inputs({}, {}, self.context(state="none")))
        self.assertIsNone(rule_inputs.firewall_configuration_inputs({}, {}, self.context(state="none")))

    def test_read_and_not_in_the_report(self):
        artifacts = {"firewall_findings": [self.CONFIG]}
        context = self.context(found=["SECURITYAUDIT"])
        values = rule_inputs.firewall_os_inputs({}, artifacts, context)
        self.assertIsNone(values["cve_low"])
        self.assertEqual(rule_inputs.firewall_configuration_inputs({}, artifacts, context),
                         {"unique_high": 0, "unique_medium": 0, "unique_low": 1})

    def test_the_rule_review_waits_for_complexity_only_where_it_is_read(self):
        area = {"rules_total": 100, "rules_no_reason": 0, "rules_any_any": 0}
        artifacts = {"firewall_findings": [{"Type": "Complexity", "Risk": "Low", "Score": 1}]}
        read = rule_inputs.firewall_rules_inputs(area, artifacts, self.context())
        self.assertEqual(read["complexity_count"], 1)
        none_found = rule_inputs.firewall_rules_inputs(area, {"firewall_findings": []}, self.context())
        self.assertEqual(none_found["complexity_count"], 0)
        absent = rule_inputs.firewall_rules_inputs(area, {"firewall_findings": []},
                                                  self.context(found=["VULNAUDIT", "SECURITYAUDIT"]))
        self.assertIsNone(absent["complexity_count"])
        self.assertTrue(absent[NOTES_KEY])
        not_read = rule_inputs.firewall_rules_inputs(
            area, {"firewall_findings": []}, self.context(expected=["VULNAUDIT", "SECURITYAUDIT"])
        )
        self.assertIs(not_read["complexity_count"], NOT_IN_SCOPE)
        stale = rule_inputs.firewall_rules_inputs(area, artifacts, self.context(state="stale", reason="Old."))
        self.assertIsNone(stale["complexity_count"])
        self.assertEqual(stale[NOTES_KEY], ["Old."])

    def test_the_source_key_is_still_what_the_freshness_check_reads(self):
        self.assertEqual(FIREWALL_SOURCE_KEY, "firewall_source")
