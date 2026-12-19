"""What the report template and the last spec review asked of the branch (2026-12-19).

``Cyberwriter_Report_Template_Alignment_Spec.md``: the names of the
supplemental benchmark workbooks, a blank where a value is not recorded, and
the values the template reads that were not built. And the gaps the review of
the model spec found: the never-expire recommendation, a full scan's host
count, scope items added to an Express, and evidence that is missing with no
required file to say so.
"""

# Standard Libraries
import importlib
import io
import shutil
import tempfile
from types import SimpleNamespace

# Django Imports
from django.apps import apps as django_apps
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import SimpleTestCase, TestCase, override_settings

# 3rd Party Libraries
from openpyxl import load_workbook

# Ghostwriter Libraries
from ghostwriter.factories import ProjectFactory
from ghostwriter.modules.custom_serializers import ProjectSerializer
from ghostwriter.modules.reportwriter import prepare_jinja2_env
from ghostwriter.reporting.supplemental_export import SupplementalDocumentBuilder
from ghostwriter.rolodex import option_cards
from ghostwriter.rolodex.ca_report_context import build_ca_report_context
from ghostwriter.rolodex.data_parsers import DEFAULT_GENERAL_CAP_MAP, build_workbook_ad_response
from ghostwriter.rolodex.models import GeneralCapMapping, Project, ProjectDataFile
from ghostwriter.rolodex.scoring import benchmarks, database, entra_identity, registry, typed_fields, wireless_extra
from ghostwriter.rolodex.scoring.apply import definitions_in_scope
from ghostwriter.rolodex.scoring.context import build_scoring_context, option_flag
from ghostwriter.rolodex.tests.test_scoring_registry import ca_project
from ghostwriter.rolodex.tests.test_section7_uploads import INVENTORY_HQ, context, database_artifacts
from ghostwriter.rolodex.workbook import (
    CLOUD_MANAGEMENT_REQUIREMENT_SLUG,
    IAM_MANAGEMENT_REQUIREMENT_SLUG,
    SYSTEM_CONFIGURATION_REQUIREMENT_SLUG,
)

never_expire = importlib.import_module("ghostwriter.rolodex.migrations.0112_never_expire_cap_text")


class ExportNameTests(SimpleTestCase):
    NAMES = {
        "cloud.m365": "Detailed Microsoft 365 Benchmark Assessment",
        "cloud.azure": "Detailed Microsoft Azure Benchmark Assessment",
        "cloud.aws": "Detailed Amazon Web Services Benchmark Assessment",
        "cloud.oci": "Detailed Oracle Cloud Infrastructure Benchmark Assessment",
        "cloud.gcp": "Detailed Google Cloud Platform Benchmark Assessment",
        "internal.system_configuration": "Detailed System Configuration Benchmark Assessment",
        "internal.db_benchmark": "Detailed Database Benchmark Assessment",
    }

    def test_the_benchmark_workbooks_are_named_as_the_appendix_names_them(self):
        for option_id, name in self.NAMES.items():
            with self.subTest(option=option_id):
                definition = registry.definition_by_id(option_id)
                self.assertEqual(definition.export_label, name)
                # The card keeps its own, shorter label.
                self.assertNotEqual(definition.label, name)

    def test_every_other_workbook_keeps_the_label_of_its_card(self):
        for definition in registry.all_definitions():
            if definition.option_id not in self.NAMES:
                with self.subTest(option=definition.option_id):
                    self.assertEqual(definition.export_label, definition.label)


class LegacyBenchmarkWorkbookTests(TestCase):
    """The three workbooks an analyst uploads whole, through the real builder on saved projects."""

    SLUGS = (
        CLOUD_MANAGEMENT_REQUIREMENT_SLUG,
        IAM_MANAGEMENT_REQUIREMENT_SLUG,
        SYSTEM_CONFIGURATION_REQUIREMENT_SLUG,
    )
    CLOUD = "Detailed Cloud Management Benchmark Assessment.xlsx"
    IAM = "Detailed IAM Management Benchmark Assessment.xlsx"
    SYSTEM = "Detailed System Configuration Benchmark Assessment.xlsx"

    def setUp(self):
        self.media = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.media, ignore_errors=True)
        override = override_settings(MEDIA_ROOT=self.media)
        override.enable()
        self.addCleanup(override.disable)

    def names(self, project):
        for slug in self.SLUGS:
            ProjectDataFile.objects.create(
                project=project,
                requirement_slug=slug,
                requirement_label=slug,
                file=SimpleUploadedFile(f"{slug}.xlsx", b"workbook"),
            )
        project = Project.objects.get(pk=project.pk)
        client = project.client.name
        built = [name for name, _content in SupplementalDocumentBuilder(project).build()]
        return [name[len(client) + 1 :] for name in built if "Benchmark Assessment" in name]

    def in_scope(self, project):
        return {definition.option_id for definition in definitions_in_scope(project)}

    def test_a_tier_project_still_gets_all_three(self):
        self.assertEqual(self.names(ProjectFactory()), [self.CLOUD, self.IAM, self.SYSTEM])

    def test_a_new_model_project_gets_only_the_one_its_scope_names(self):
        project = ca_project()
        self.assertIn("internal.system_configuration", self.in_scope(project))
        self.assertEqual(self.names(project), [self.SYSTEM])

    def test_a_file_kept_for_an_option_no_longer_in_scope_is_not_delivered(self):
        project = ca_project(depth="express")
        self.assertNotIn("internal.system_configuration", self.in_scope(project))
        self.assertEqual(self.names(project), [])


class ConfidenceColumnTests(SimpleTestCase):
    RISKS = [
        {"Domain": "corp.example.test", "Account": "CORP\\svc-veeam", "Source": "Name", "Flags": "DomainAdmin"},
        {"Domain": "corp.example.test", "Account": "svc-other", "Source": "Name", "Flags": ""},
    ]
    INVENTORY = [
        {"Domain": "corp.example.test", "Object": "SVC-VEEAM", "ObjectType": "User", "Confidence": "Low"},
        {"Domain": "corp.example.test", "Object": "VEEAM01", "ObjectType": "Computer", "Confidence": "High"},
    ]

    def sheet(self, inventory):
        entries = {"backup_account_risks": self.RISKS}
        if inventory is not None:
            entries["virt_backup_inventory"] = inventory
        project = SimpleNamespace(
            data_artifacts={"ad_attack_paths": {"corp.example.test": entries}},
            client=SimpleNamespace(name="Example"),
            data_files=None,
        )
        files = []
        SupplementalDocumentBuilder(project)._append_attack_paths_reports(files)
        content = dict(files)["Example AAP - Backup Account Risks.xlsx"]
        return [list(row) for row in load_workbook(io.BytesIO(content)).worksheets[0].iter_rows(values_only=True)]

    def test_each_account_shows_the_confidence_the_inventory_gives_it(self):
        rows = self.sheet(self.INVENTORY)
        header = rows[0]
        self.assertEqual(header[-1], "Confidence")
        by_account = {row[header.index("Account")]: row[-1] for row in rows[1:]}
        self.assertEqual(by_account["CORP\\svc-veeam"], "Low")
        self.assertIn(by_account["svc-other"], ("", None))

    def test_without_the_inventory_there_is_no_column(self):
        self.assertNotIn("Confidence", self.sheet(None)[0])


class BlankForNoneTests(SimpleTestCase):
    def test_a_null_prints_as_nothing_and_is_still_a_null_to_a_test(self):
        template = prepare_jinja2_env().from_string(
            "[{{ missing }}][{{ zero }}][{{ no }}][{{ missing|default('n/a') }}]"
            "{% if missing is none %}none{% endif %}[{{ row.count }}]"
        )
        self.assertEqual(
            template.render(missing=None, zero=0, no=False, row={"count": None}),
            "[][0][False][n/a]none[]",
        )


class BenchmarkNameTests(SimpleTestCase):
    CONTEXT = {"scoping": {"cloud": {"selected": True, "m365": True, "azure": True}}, "option_flags": {}}

    def test_the_typed_name_is_kept_on_one_line_beside_the_counts(self):
        area = {"platforms": {"m365": {"benchmark": "  CIS Microsoft 365\n Foundations Benchmark  v7.0.0 "}}}
        values = benchmarks.derive_cloud_benchmarks(area, {}, self.CONTEXT)
        name = "CIS Microsoft 365 Foundations Benchmark v7.0.0"
        self.assertEqual(values["platforms"]["m365"]["benchmark"], name)
        self.assertEqual(values["benchmarks"][0]["benchmark"], name)
        self.assertIsNone(values["platforms"]["azure"]["benchmark"])

    def test_something_that_is_not_text_is_no_name(self):
        for typed in (None, "", "   ", 7, ["CIS"]):
            with self.subTest(typed=typed):
                self.assertIsNone(benchmarks.benchmark_name(typed))


PSK_FLAGS = {"is_ca_model": True, "option_flags": {"wireless.walkthru": {"psk_crack": True}}}


def psk_row(ssid, method="listen", result="Resisted", tier="2"):
    return {"SSID": ssid, "Capture": "handshake", "Method": method, "Result": result, "Tier": tier}


class PskReportValueTests(SimpleTestCase):
    def networks(self, capture=None):
        artifacts = {wireless_extra.PSK_CRACK.artifact_key: [psk_row("Clinic-Staff"), psk_row("Clinic-Lab")]}
        if capture is not None:
            artifacts[wireless_extra.PSK_CAPTURE.artifact_key] = capture
        values = wireless_extra.derive_wireless_extra({}, artifacts, PSK_FLAGS)
        return {network["ssid"]: network for network in values["psk_networks"]}

    def test_each_tier_is_put_in_words(self):
        for tier, words in wireless_extra.PSK_TIER_LABELS.items():
            for written in (tier, f"Tier {tier}", f" {tier} "):
                with self.subTest(written=written):
                    self.assertEqual(wireless_extra.psk_tier_label(written), words)
        self.assertEqual(wireless_extra.psk_tier_label("Common"), wireless_extra.PSK_TIER_LABELS["2"])
        for unknown in (None, "", "5", "fast", "22"):
            with self.subTest(unknown=unknown):
                self.assertIsNone(wireless_extra.psk_tier_label(unknown))

    def test_without_the_capture_log_nothing_is_said_about_exclusion(self):
        for network in self.networks().values():
            self.assertIsNone(network["psk_disconnect_excluded"])
            self.assertEqual(network["psk_tier_label"], wireless_extra.PSK_TIER_LABELS["2"])

    def test_a_network_the_client_excluded_is_marked_and_the_others_are_not(self):
        capture = [
            {"SSID": "Clinic-Staff", "Capture": "none", "Method": "listen", "Note": "Client  Excluded; no device seen"},
            {"SSID": "Clinic-Lab", "Capture": "handshake", "Method": "disconnect", "Note": "protected management frames"},
        ]
        networks = self.networks(capture)
        self.assertIs(networks["Clinic-Staff"]["psk_disconnect_excluded"], True)
        # A space at either end is part of a network's name: " Clinic-Staff " is another network.
        capture[0]["SSID"] = " Clinic-Staff "
        self.assertIsNone(self.networks(capture)["Clinic-Staff"]["psk_disconnect_excluded"])
        self.assertIs(networks["Clinic-Lab"]["psk_disconnect_excluded"], False)

    def test_the_capture_log_keeps_no_column_that_could_hold_a_key(self):
        spec = wireless_extra.PSK_CAPTURE
        self.assertEqual((spec.flag, spec.free_text_headers), ("psk_crack", ("Note",)))
        for header in spec.required_headers + spec.optional_headers:
            for word in ("key", "psk", "pass", "hash", "pmk", "secret"):
                self.assertNotIn(word, header.lower())


class UnsupportedVersionTests(SimpleTestCase):
    ctx = context(internal_sql__user_access=True)

    def test_the_inventory_names_each_version_past_its_end_of_support_once(self):
        artifacts = database_artifacts(inventory={"HQ": INVENTORY_HQ, "Branch": INVENTORY_HQ})
        versions = database.derive({}, artifacts, self.ctx)["unsupported_versions"]
        self.assertEqual(len(versions), 2, versions)
        self.assertTrue(versions[0].startswith("MSSQL"), versions)
        self.assertTrue(versions[1].startswith("MongoDB"), versions)

    def test_what_the_assessor_typed_is_used_in_its_place(self):
        artifacts = database_artifacts(inventory={"HQ": INVENTORY_HQ})
        area = {"unsupported_versions_typed": "MySQL 5.5\n\n mysql 5.5 \nOracle 11g; MSSQL 2008 R2"}
        values = database.derive(area, artifacts, self.ctx)
        self.assertEqual(values["unsupported_versions"], ["MySQL 5.5", "Oracle 11g", "MSSQL 2008 R2"])

    def test_the_list_never_changes_the_typed_answer_or_its_count(self):
        typed = {"confirm": "Yes", "count": 9}
        values = database.derive({"unsupported_dbs": dict(typed)}, database_artifacts(inventory={"HQ": INVENTORY_HQ}), self.ctx)
        self.assertNotIn("unsupported_dbs", values)
        self.assertEqual(database.derive({}, {}, self.ctx)["unsupported_versions"], [])


def entra_context(hygiene):
    return {
        "is_ca_model": True,
        "option_flags": {"iam.entra_identity": {"account_hygiene": hygiene}},
        "facts": {},
    }


class EntraTenantTableTests(SimpleTestCase):
    AREA = {
        "hygiene_typed": [
            {"metric": " Inactive   accounts ", "count": 4, "risk": "Low"},
            {"metric": "Guests", "count": "many", "risk": "Severe"},
            {"metric": "", "count": 9, "risk": "High"},
            "not a row",
        ],
        "password_policy_typed": [
            {"setting": "Password expiry", "best_practice": "Never", "current": "90 days"},
            {"setting": None, "best_practice": "x", "current": "y"},
        ],
    }

    def test_the_tables_are_handed_over_only_with_no_active_directory_audit(self):
        values = entra_identity.derive(dict(self.AREA), {}, entra_context(True))
        self.assertEqual(
            values["hygiene"],
            [
                {"metric": "Inactive accounts", "count": 4, "risk": "Low"},
                {"metric": "Guests", "count": None, "risk": None},
            ],
        )
        self.assertEqual(
            values["password_policy"],
            [{"setting": "Password expiry", "best_practice": "Never", "current": "90 days"}],
        )
        hidden = entra_identity.derive(dict(self.AREA), {}, entra_context(False))
        self.assertEqual((hidden["hygiene"], hidden["password_policy"]), ([], []))
        # What was typed is not derived, so it is still there when the scope changes back.
        self.assertNotIn("hygiene_typed", hidden)

    def test_the_card_offers_the_two_lists_under_the_flag(self):
        sections = {
            section.get("path"): section
            for section in entra_identity.CARD["sections"]
            if section.get("type") == "list"
        }
        self.assertEqual(set(sections), {"hygiene_typed", "password_policy_typed"})
        for section in sections.values():
            self.assertEqual(section["flag"], "account_hygiene")

    def test_a_synchronized_domain_with_no_baseline_is_warned_about(self):
        synced = dict(entra_context(False), facts={"entra_connect_found": True})
        self.assertEqual(
            entra_identity.derive({}, {}, synced)["warnings"], [entra_identity.HYBRID_NO_BASELINE_WARNING]
        )
        self.assertEqual(entra_identity.derive({}, {}, entra_context(False))["warnings"], [])


class EntraHygieneFlagTests(TestCase):
    def flag(self, project):
        scoring_context = build_scoring_context(project, project.workbook_data, project.data_artifacts)
        return option_flag(scoring_context, "iam.entra_identity", "account_hygiene")

    def test_the_flag_follows_the_scoping_as_it_stands(self):
        cloud_only = ca_project("Cloud-Native")
        self.assertTrue(cloud_only.scoping["iam"]["entra_identity"])
        self.assertFalse(cloud_only.scoping["iam"]["ad"])
        self.assertIs(self.flag(cloud_only), True)
        hybrid = ca_project("Hybrid")
        self.assertTrue(hybrid.scoping["iam"]["ad"])
        self.assertIs(self.flag(hybrid), False)
        self.assertIs(self.flag(ProjectFactory()), False)


class FunctionalLevelListTests(SimpleTestCase):
    def response(self, *levels):
        domains = [
            {"domain": f"d{index}.example.test", "functionality_level": level} for index, level in enumerate(levels)
        ]
        return build_workbook_ad_response({"ad": {"domains": domains}})

    def test_domains_below_2016_are_listed_and_the_rest_are_not(self):
        response = self.response("Windows2012R2Domain", "Windows2016Domain", "Windows Server 2008", "something else")
        self.assertEqual(response["functionality_level_below_2016_count"], 2)
        self.assertEqual(
            response["functionality_level_below_2016_string"], "'d0.example.test' and 'd2.example.test'"
        )

    def test_with_none_below_there_is_no_list(self):
        response = self.response("Windows2016Domain", "Windows2025Domain")
        self.assertEqual(response["functionality_level_below_2016_count"], 0)
        self.assertIsNone(response["functionality_level_below_2016_string"])


class SampleBucketTests(SimpleTestCase):
    def test_the_bucket_is_copied_to_the_scan_metric_rows_by_host(self):
        stored = {"top_hosts": [{"host": "10.1.1.5", "high": 2}, {"host": "10.1.1.9", "high": 1}], "summary": {}}
        data = {
            "data_artifacts": {"internal_nexpose_metrics": stored, "other": 1},
            "workbook_data": {
                "internal_nexpose": {
                    "top_hosts": [{"host": "10.1.1.5", "bucket": "required"}],
                    "host_counts": [{"host": "10.1.1.9", "bucket": "random"}],
                }
            },
        }
        ProjectSerializer._apply_sample_buckets(data)
        rows = data["data_artifacts"]["internal_nexpose_metrics"]["top_hosts"]
        self.assertEqual([row["bucket"] for row in rows], ["required", "random"])
        self.assertEqual(data["data_artifacts"]["other"], 1)
        # The project's own rows are left as they were.
        self.assertNotIn("bucket", stored["top_hosts"][0])

    def test_with_no_bucket_recorded_the_rows_are_left_alone(self):
        stored = {"top_hosts": [{"host": "10.1.1.5", "high": 2}]}
        data = {
            "data_artifacts": {"internal_nexpose_metrics": stored},
            "workbook_data": {"internal_nexpose": {"top_hosts": [{"host": "10.1.1.5"}]}},
        }
        ProjectSerializer._apply_sample_buckets(data)
        self.assertIs(data["data_artifacts"]["internal_nexpose_metrics"], stored)


class EndpointCloudModeTests(SimpleTestCase):
    def strings(self, mode):
        workbook = {
            "endpoint": {
                "endpoint_mode": mode,
                "domains": [{"domain": "corp.example.test", "systems_ood": 3, "open_wifi": None}],
            }
        }
        raw = {"endpoint_corp-example-test_av_gap": "high", "endpoint_corp-example-test_open_wifi": "low"}
        return ProjectSerializer._collect_endpoint_responses(raw, workbook)

    def test_cloud_mode_reports_no_open_wireless_count_or_risk(self):
        cloud = self.strings("cloud")
        self.assertEqual((cloud["wifi_count_str"], cloud["wifi_risk_string"]), ("", ""))
        self.assertEqual(cloud["ood_count_str"], "3")

    def test_active_directory_mode_reports_them_as_before(self):
        ad = self.strings("ad")
        self.assertEqual((ad["wifi_count_str"], ad["wifi_risk_string"]), ("0", "Low"))


class HashCrackingScopeTests(SimpleTestCase):
    def test_the_scope_flag_is_carried_to_the_password_area_of_a_new_model_project(self):
        for bought in (True, False):
            with self.subTest(bought=bought):
                scoped = {"is_ca_model": True, "option_flags": {"iam.password": {"hashes_cracked": bought}}}
                self.assertIs(typed_fields.derive_password_counts({}, {}, scoped)["hashes_cracked"], bought)
        self.assertNotIn("hashes_cracked", typed_fields.derive_password_counts({}, {}, {}))


class FullScanCoverageTests(TestCase):
    def coverage(self, **area):
        project = ca_project(depth="comprehensive")
        project.workbook_data = {"internal_nexpose": area}
        return build_ca_report_context(project)["internal_coverage"]

    def test_a_full_scan_reports_the_hosts_the_access_report_covers(self):
        coverage = self.coverage(access_full=40, access_limited=6, access_failed=4, hosts_scanned=999)
        self.assertEqual((coverage["selection"], coverage["hosts_scanned"]), ("full", 50))

    def test_without_all_three_access_counts_the_typed_number_is_used(self):
        self.assertEqual(self.coverage(access_full=40, hosts_scanned=120)["hosts_scanned"], 120)

    def test_with_neither_there_is_no_figure(self):
        self.assertIsNone(self.coverage()["hosts_scanned"])
        self.assertIsNone(self.coverage(access_full=0, access_limited=0, access_failed=0)["hosts_scanned"])


class MissingEvidenceTests(TestCase):
    def test_virtualization_and_backup_in_scope_with_no_block_filled_is_named(self):
        project = ca_project()
        self.assertTrue(project.scoping["internal"]["virt_backup"])
        self.assertIn(option_cards.VIRT_BACKUP_EVIDENCE_LINE, option_cards.missing_option_evidence(project))
        project.workbook_data = {"virt_backup": {"blocks_with_data": ["Backup"]}}
        self.assertNotIn(option_cards.VIRT_BACKUP_EVIDENCE_LINE, option_cards.missing_option_evidence(project))

    def test_a_synchronized_domain_with_no_entra_option_is_named(self):
        project = ca_project("On-Premises")
        self.assertFalse(project.scoping["iam"]["entra_identity"])
        self.assertNotIn(option_cards.ENTRA_BASELINE_LINE, option_cards.missing_option_evidence(project))
        project.workbook_data = {"ad_attack_paths": {"domains": [{"domain": "corp", "entra_connect_rows": 2}]}}
        self.assertIn(option_cards.ENTRA_BASELINE_LINE, option_cards.missing_option_evidence(project))

    def test_a_tier_project_is_asked_for_neither(self):
        self.assertEqual(option_cards.missing_option_evidence(ProjectFactory()), [])


class NeverExpireRecommendationTests(TestCase):
    def test_the_default_no_longer_names_ninety_days(self):
        text = DEFAULT_GENERAL_CAP_MAP[never_expire.ISSUE][0]
        self.assertEqual(text, never_expire.NEW_TEXT)
        self.assertNotIn("90 days", text)
        self.assertIn("fine-grained password policy", text)
        self.assertTrue(text.endswith("(Account Management policy & procedures)"))

    def run_migration(self, stored):
        GeneralCapMapping.objects.update_or_create(
            issue_text=never_expire.ISSUE, defaults={"recommendation_text": stored, "score": 5}
        )
        never_expire.replace_never_expire_text(django_apps, None)
        return GeneralCapMapping.objects.get(issue_text=never_expire.ISSUE).recommendation_text

    def test_the_seeded_row_is_replaced(self):
        self.assertEqual(self.run_migration(never_expire.OLD_TEXT), never_expire.NEW_TEXT)

    def test_a_row_an_administrator_reworded_is_left_alone(self):
        self.assertEqual(self.run_migration("Our own wording."), "Our own wording.")


class OpenDatabaseFindingTests(TestCase):
    ISSUE = "Databases allowing open access"

    def cap_issues(self, sql):
        project = ProjectFactory()
        project.workbook_data = {"sql": sql}
        project.rebuild_data_artifacts()
        project.save()
        cap = Project.objects.get(pk=project.pk).cap or {}
        return list((cap.get("sql") or {}).get("sql_cap_map") or {})

    def test_the_count_from_the_review_files_raises_the_finding(self):
        self.assertIn(self.ISSUE, self.cap_issues({"open_data_stores": 2}))
        self.assertIn(self.ISSUE, self.cap_issues({"total_open": 1}))

    def test_with_neither_count_there_is_no_finding(self):
        self.assertNotIn(self.ISSUE, self.cap_issues({"open_data_stores": 0, "total_open": None}))
