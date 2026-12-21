"""Tests for how the new metrics are wired into uploads, the rebuild and the report context.

The scorers have their own test modules. These cover the pieces between them
and the rest of the application.
"""

# Standard Libraries
import io
import json
import zipfile

# Django Imports
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client, SimpleTestCase, TestCase
from django.urls import reverse

# 3rd Party Libraries
from openpyxl import load_workbook

# Ghostwriter Libraries
from ghostwriter.factories import MgrFactory, ProjectFactory, UserFactory
from ghostwriter.modules.custom_serializers import ProjectSerializer
from ghostwriter.reporting.supplemental_export import SupplementalDocumentBuilder
from ghostwriter.rolodex import dns_groups
from ghostwriter.rolodex.ad_attack_paths_scoring import (
    ATTACK_PATHS_METRIC_KEYS,
    ATTACK_PATHS_NEW_CAP_ENTRIES,
    ATTACK_PATHS_NEW_METRIC_LABELS,
)
from ghostwriter.rolodex.ca_report_context import build_ca_report_context
from ghostwriter.rolodex.data_parsers import ATTACK_PATHS_CAP_ISSUES, DEFAULT_GENERAL_CAP_MAP
from ghostwriter.rolodex.models import GeneralCapMapping, Project, ShareFindingsExportLog
from ghostwriter.rolodex.option_cards import build_option_cards, missing_required_uploads
from ghostwriter.rolodex.scoring import registry
from ghostwriter.rolodex.share_paths import EXPORT_NOTICE
from ghostwriter.rolodex.tests.test_scoring_registry import answers_for, apply_scope, ca_project

PASSWORD = "SuperNaturalReporting!"
DOMAIN = "corp.example.com"
DOMAIN_DN = "DC=corp,DC=example,DC=com"


def csv_upload(text, name="rows.csv"):
    return SimpleUploadedFile(name, text.encode("utf-8"), content_type="text/csv")


class AttackPathsNewMetricUploadTests(TestCase):
    """The eight new attack-path files and the context file, through the project page."""

    @classmethod
    def setUpTestData(cls):
        cls.user = MgrFactory(password=PASSWORD)

    def setUp(self):
        self.client_auth = Client()
        self.assertTrue(self.client_auth.login(username=self.user.username, password=PASSWORD))
        self.project = ProjectFactory()
        self.url = reverse("rolodex:project_workbook_data_update", kwargs={"pk": self.project.pk})

    def upload(self, metric, text, domain=DOMAIN):
        return self.client_auth.post(
            self.url,
            {"attack_paths_csv": csv_upload(text, f"{metric}.csv"), "domain": domain, "attack_paths_metric": metric},
        )

    def domain_entry(self):
        self.project.refresh_from_db()
        return self.project.workbook_data["ad_attack_paths"]["domains"][0]

    def grade(self):
        self.project.refresh_from_db()
        return self.project.workbook_data["external_internal_grades"]["iam"]["ad_attack_paths"]

    def test_every_new_metric_is_listed_everywhere(self):
        for metric in ATTACK_PATHS_NEW_METRIC_LABELS:
            self.assertIn(metric, ATTACK_PATHS_METRIC_KEYS)
            self.assertIn(metric, ATTACK_PATHS_CAP_ISSUES)
            issue = ATTACK_PATHS_NEW_CAP_ENTRIES[metric]["issue"]
            self.assertEqual(
                DEFAULT_GENERAL_CAP_MAP[issue],
                (ATTACK_PATHS_NEW_CAP_ENTRIES[metric]["recommendation"], ATTACK_PATHS_NEW_CAP_ENTRIES[metric]["score"]),
            )
            self.assertLessEqual(len(ATTACK_PATHS_NEW_CAP_ENTRIES[metric]["short_action"]), 140)

    def test_only_the_selected_domains_rows_are_kept_and_scored(self):
        rows = (
            "Domain,Principal,GetChanges,GetChangesAll,GetChangesFiltered,DCSyncCapable,Inherited,Note\n"
            f'"{DOMAIN_DN}",CORP\\helpdesk,Yes,Yes,No,Yes,No,Unexpected\n'
            '"DC=other,DC=example,DC=com",OTHER\\svc,Yes,Yes,No,Yes,No,Unexpected\n'
        )
        response = self.upload("dcsync_rights", rows)
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual(self.domain_entry()["dcsync_rights"], 1)
        self.assertEqual(len(self.project.data_artifacts["ad_attack_paths"][DOMAIN]["dcsync_rights"]), 1)
        grade = self.grade()
        self.assertEqual(grade["metric_scores"]["dcsync_rights"], 6)
        self.assertEqual(grade["score"], 6.0)
        issue = ATTACK_PATHS_NEW_CAP_ENTRIES["dcsync_rights"]["issue"]
        self.assertIn(issue, self.project.cap["ad_attack_paths"]["ad_attack_paths_cap_map"][DOMAIN])
        self.assertEqual(self.project.data_responses["ad_attack_paths"]["dcsync_rights_risk_string"], "High")

    def test_file_for_another_domain_is_refused_and_names_what_it_holds(self):
        rows = (
            "Domain,Principal,GetChanges,GetChangesAll,GetChangesFiltered,DCSyncCapable,Inherited,Note\n"
            '"DC=other,DC=example,DC=com",OTHER\\svc,Yes,Yes,No,Yes,No,Unexpected\n'
        )
        response = self.upload("dcsync_rights", rows)
        self.assertEqual(response.status_code, 400)
        self.assertIn("other.example.com", response.json()["error"])
        self.project.refresh_from_db()
        self.assertFalse((self.project.data_artifacts or {}).get("ad_attack_paths"))

    def test_file_with_no_rows_is_accepted_as_nothing_found(self):
        response = self.upload(
            "dcsync_rights",
            "Domain,Principal,GetChanges,GetChangesAll,GetChangesFiltered,DCSyncCapable,Inherited,Note\n",
        )
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual(self.domain_entry()["dcsync_rights"], 0)
        self.assertEqual(self.grade()["metric_scores"]["dcsync_rights"], 1)

    def test_missing_column_is_refused(self):
        response = self.upload("trusts", "Domain,Partner\nx,y\n")
        self.assertEqual(response.status_code, 400)

    def test_context_file_gives_counts_and_no_score(self):
        rows = (
            "Domain,Object,ObjectType,Role,Signals,Confidence,OperatingSystem,Enabled,PasswordLastSet,LastLogonDate\n"
            f'"{DOMAIN_DN}",VCENTER01,Computer,VirtMgmt,SPN,High,Windows Server 2022,True,2026-01-01,2026-12-01\n'
            f'"{DOMAIN_DN}",ESX01,Computer,Hypervisor,OS,Medium,VMware ESXi 8.0,True,2026-01-01,2026-12-01\n'
            f'"{DOMAIN_DN}",BKP-OLD,Computer,Backup,Name,Low,Windows Server 2016,True,2026-01-01,2026-12-01\n'
        )
        response = self.upload("virt_backup_inventory", rows)
        self.assertEqual(response.status_code, 200, response.content)
        entry = self.domain_entry()
        self.assertEqual(entry["virt_backup_computers"], 2)
        self.assertEqual(entry["virt_backup_hypervisors"], 1)
        self.assertEqual(entry["virt_backup_low_confidence"], 1)
        self.assertEqual(entry["virt_backup_esxi_joined"], "Yes")
        self.assertNotIn("virt_backup_inventory", entry)
        self.assertNotIn("virt_backup_inventory", self.grade()["metric_scores"])

        # The counts are not posted by the page; a save must not lose them.
        self.client_auth.post(
            self.url,
            json.dumps({"areas": {"ad_attack_paths": {"domains": [{"domain": DOMAIN, "kerberoastable": 0}]}}}),
            content_type="application/json",
        )
        self.assertEqual(self.domain_entry()["virt_backup_computers"], 2)

        removed = self.client_auth.post(
            self.url,
            json.dumps({"remove_attack_paths_metric": {"domain": DOMAIN, "metric": "virt_backup_inventory"}}),
            content_type="application/json",
        )
        self.assertEqual(removed.status_code, 200, removed.content)
        self.assertIsNone(self.domain_entry()["virt_backup_computers"])

    def test_rows_the_script_could_not_read_are_counted_apart(self):
        rows = (
            "DC,Setting,Value,Finding,Detail,ReadMethod\n"
            "DC01,LmCompatibilityLevel,2,Yes,Accepts LM and NTLMv1,Registry\n"
            "DC02,LmCompatibilityLevel,,Unknown,Could not read,Failed\n"
        )
        response = self.upload("dc_legacy_protocols", rows)
        self.assertEqual(response.status_code, 200, response.content)
        entry = self.domain_entry()
        self.assertEqual(entry["dc_legacy_protocols"], 1)
        self.assertEqual(entry["dc_legacy_protocols_unknown"], 1)
        self.assertEqual(self.grade()["metric_scores"]["dc_legacy_protocols"], 5)

    def test_metric_with_no_file_is_not_assessed_where_the_spec_says_so(self):
        self.upload(
            "kerberoastable",
            "Account,SPN,PasswordLastSet,LastLogonDate,DaysSincePwdSet,Privileged\n"
            "svc-web,HTTP/web01,2023-06-01,2024-01-01,200,No\n",
        )
        grade = self.grade()
        self.assertIsNone(grade["metric_scores"]["dc_legacy_protocols"])
        self.assertEqual(grade["metric_scores"]["dcsync_rights"], 1)
        self.assertEqual(self.project.data_responses["ad_attack_paths"]["dc_legacy_protocols_risk_string"], "")

    def test_page_lists_the_new_upload_rows_and_rubric(self):
        response = self.client_auth.get(reverse("rolodex:project_detail", kwargs={"pk": self.project.pk}))
        self.assertEqual(response.status_code, 200)
        extra = response.context["attack_paths_extra_json"]
        self.assertEqual([metric["key"] for metric in extra["metrics"]], list(ATTACK_PATHS_NEW_METRIC_LABELS))
        self.assertEqual(
            [entry["key"] for entry in extra["context"]], ["virt_backup_inventory", "acl_principal_members"]
        )
        self.assertContains(response, "DCSync Rights")
        self.assertEqual(len(response.context["attack_paths_new_rubric"]), 12)
        for row in response.context["attack_paths_new_rubric"]:
            self.assertEqual(len(row["cells"]), 6)

    def test_new_files_are_added_to_the_supplemental_documents(self):
        response = self.upload(
            "trusts",
            "Domain,TrustPartner,Direction,TrustType,TrustAttributes,IntraForest,SIDFiltering,SelectiveAuth,Findings\n"
            f'"{DOMAIN_DN}",partner.example.net,Bidirectional,External,0,False,Disabled,False,SIDFilteringDisabled\n',
        )
        self.assertEqual(response.status_code, 200, response.content)
        self.project.refresh_from_db()
        names = [name for name, _content in SupplementalDocumentBuilder(self.project).build()]
        self.assertTrue(any("Domain Trusts" in name for name in names), names)


class DnsGroupTests(SimpleTestCase):
    ISSUES = [
        {
            "domain": "example.com",
            "issues": [
                {"issue": "The domain does not have an SPF record", "finding": "f1", "impact": "i1", "recommendation": "r1"},
                {"issue": "Some nameservers return version numbers", "finding": "f2", "impact": "i2", "recommendation": "r2"},
                {"issue": "Some mailservers appear to be open relays", "finding": "f3", "impact": "i3", "recommendation": "r3"},
            ],
        },
        {
            "domain": "example.org",
            "issues": [
                {"issue": "Some nameservers return version numbers", "finding": "f2", "impact": "i2", "recommendation": "r2"},
                {"issue": "The SPF record contains the overly permissive modifier '+all'"},
                {"issue": "The DMARC policy is p=none"},
            ],
        },
        {"domain": "example.net", "issues": []},
    ]

    def test_email_findings_are_grouped_apart_from_dns_findings(self):
        groups = dns_groups.build_dns_issue_groups(self.ISSUES)
        self.assertEqual(groups["dns_issues"]["count"], 1)
        self.assertEqual(
            groups["dns_issues"]["rows"],
            [
                {
                    "issue": "Some nameservers return version numbers",
                    "finding": "f2",
                    "impact": "i2",
                    "recommendation": "r2",
                    "domains": ["example.com", "example.org"],
                }
            ],
        )
        self.assertEqual(groups["email_issues"]["count"], 4)
        self.assertEqual(
            [row["issue"] for row in groups["email_issues"]["rows"]][:2],
            ["The domain does not have an SPF record", "Some mailservers appear to be open relays"],
        )

    def test_each_listed_dns_check_lands_in_one_group(self):
        from ghostwriter.rolodex.data_parsers import DEFAULT_DNS_FINDING_MAP

        email = {issue for issue in DEFAULT_DNS_FINDING_MAP if dns_groups.is_email_issue(issue)}
        self.assertEqual(
            email,
            {issue for issue, finding in DEFAULT_DNS_FINDING_MAP.items() if finding == "email delivery for the domain"},
        )

    def test_email_records_say_only_what_the_stored_findings_show(self):
        records = {row["domain"]: row for row in dns_groups.build_email_records(self.ISSUES)}
        self.assertEqual(records["example.com"]["spf"], "Not found")
        self.assertEqual(records["example.org"]["spf"], "Fail")
        self.assertEqual(records["example.net"]["spf"], "Pass")
        self.assertEqual(records["example.org"]["dmarc"], "Fail")
        self.assertEqual(records["example.org"]["dmarc_policy"], "none")
        # No finding names DKIM, and the DNS report is not known to test it.
        self.assertEqual(records["example.net"]["dkim"], "")
        self.assertEqual(
            list(records["example.net"]),
            ["domain", "spf", "dkim", "dmarc", "dmarc_policy", "mta_sts", "tls_rpt", "bimi"],
        )

    def test_nothing_stored_gives_empty_groups(self):
        values = dns_groups.build_dns_report_values(None)
        self.assertEqual(values["dns_issues"], {"count": 0, "rows": []})
        self.assertEqual(values["email_issues"], {"count": 0, "rows": []})
        self.assertEqual(values["email_records"], [])


class ShareFindingsExportTests(TestCase):
    """The full-path export, and that nothing else carries a full path."""

    @classmethod
    def setUpTestData(cls):
        cls.manager = MgrFactory(password=PASSWORD)
        cls.outsider = UserFactory(password=PASSWORD)

    def setUp(self):
        self.client_auth = Client()
        self.assertTrue(self.client_auth.login(username=self.manager.username, password=PASSWORD))
        self.project = ca_project()
        self.update_url = reverse("rolodex:project_workbook_data_update", kwargs={"pk": self.project.pk})
        self.export_url = reverse("rolodex:project_share_findings_export", kwargs={"pk": self.project.pk})
        self.definition = registry.get_definition("internal", "shares")
        self.findings_spec = registry.upload_spec(self.definition, "findings")
        self.shares_spec = registry.upload_spec(self.definition, "shares")

    def header_row(self, spec, extra=()):
        return ",".join(list(spec.required_headers) + list(spec.optional_headers or ()) + list(extra))

    def finding_rows(self):
        """Two findings built from the upload's own columns, with a path that must never leak."""

        headers = list(self.findings_spec.required_headers) + list(self.findings_spec.optional_headers or ())
        samples = {
            "Host": "fs01",
            "Share": "Finance",
            "Stage": "content",
            "RuleID": "C-PASSASSIGN",
            "Category": "Credential",
            "MatchCount": "3",
            "SizeBytes": "2048",
            "Modified": "2026-01-02",
        }
        rows = []
        for path in (self.RAW_PATHS[0], self.RAW_PATHS[1]):
            values = [path if header == "Path" else samples.get(header, "x") for header in headers]
            rows.append(",".join(values + ["123-45-6789"]))
        return ",".join(headers + ["Snippet"]) + "\n" + "\n".join(rows) + "\n"

    RAW_PATHS = (
        "\\\\fs01\\Finance\\Payroll\\Smith_John_W2_2024.pdf",
        "\\\\fs01\\Finance\\IT\\Jones_Mary_passwords.txt",
    )

    def upload_findings(self):
        response = self.client_auth.post(
            self.update_url,
            {
                "option_upload": csv_upload(self.finding_rows(), "findings.csv"),
                "option": "internal.shares",
                "upload_key": "findings",
            },
        )
        self.assertEqual(response.status_code, 200, response.content)
        self.project.refresh_from_db()
        return response

    def test_page_and_report_context_hold_no_full_path_or_snippet(self):
        response = self.upload_findings()
        page_text = response.content.decode()
        stored = self.project.data_artifacts["shares_findings"]
        self.assertEqual(len(stored), 2)
        self.assertNotIn("Snippet", stored[0])
        self.assertNotIn("123-45-6789", json.dumps(self.project.data_artifacts))

        context = json.dumps(ProjectSerializer(self.project).data, default=str)
        workbook = json.dumps(self.project.workbook_data, default=str)
        cap = json.dumps(self.project.cap, default=str)
        for path in self.RAW_PATHS:
            for text in (page_text, context, workbook, cap):
                self.assertNotIn(path, text)
                self.assertNotIn(path.replace("\\", "\\\\"), text)
            self.assertNotIn(path.rsplit("\\", 1)[1], context)
        data = ProjectSerializer(self.project).data
        self.assertNotIn("shares_findings", data["data_artifacts"])
        rows = data["workbook_data"]["shares"]["report_rows"]
        self.assertTrue(rows)
        self.assertTrue(all(str(row.get("reference", "")).startswith("FS-") for row in rows if row.get("reference")))

    def test_export_holds_the_full_paths_the_notice_and_is_logged(self):
        self.upload_findings()
        response = self.client_auth.post(self.export_url)
        self.assertEqual(response.status_code, 200)
        self.assertIn("_FileShare-Findings_", response["Content-Disposition"])
        self.assertEqual(response["Cache-Control"], "no-store")

        sheet = load_workbook(io.BytesIO(response.content)).active
        rows = list(sheet.iter_rows(values_only=True))
        self.assertEqual(rows[0][0], EXPORT_NOTICE)
        self.assertEqual(rows[1][:4], ("Reference", "Host", "Share", "Path"))
        self.assertNotIn("Snippet", rows[1])
        body = rows[2:]
        self.assertEqual(len(body), 2)
        self.assertEqual(sorted(row[3] for row in body), sorted(self.RAW_PATHS))
        self.assertEqual(sorted(row[0] for row in body), ["FS-0001", "FS-0002"])
        for row in body:
            self.assertNotIn(row[3], row[8])

        log = ShareFindingsExportLog.objects.get()
        self.assertEqual((log.project_id, log.user_id, log.username, log.row_count), (
            self.project.pk, self.manager.pk, self.manager.username, 2,
        ))

        # The references printed in the report are the export's.
        report_rows = ProjectSerializer(self.project).data["workbook_data"]["shares"]["report_rows"]
        self.assertTrue({row["reference"] for row in report_rows if row.get("reference")} <= {"FS-0001", "FS-0002"})
        # A report made after the export still holds no full path.
        context = json.dumps(ProjectSerializer(self.project).data, default=str)
        for path in self.RAW_PATHS:
            self.assertNotIn(path.replace("\\", "\\\\"), context)

    def test_formula_like_path_is_written_as_text(self):
        project = Project.objects.get(pk=self.project.pk)
        artifacts = dict(project.data_artifacts or {})
        artifacts["shares_findings"] = [
            {"Host": "fs01", "Share": "Finance", "Path": "=HYPERLINK(\"http://x\")", "Category": "PII", "RuleID": "P-SSN"}
        ]
        Project.objects.filter(pk=project.pk).update(data_artifacts=artifacts)
        response = self.client_auth.post(self.export_url)
        sheet = load_workbook(io.BytesIO(response.content)).active
        cell = sheet.cell(row=3, column=4)
        self.assertEqual(cell.data_type, "s")
        self.assertEqual(cell.value, "=HYPERLINK(\"http://x\")")

    def test_export_is_refused_without_findings_without_edit_rights_and_by_get(self):
        self.assertEqual(self.client_auth.post(self.export_url).status_code, 404)
        self.assertEqual(ShareFindingsExportLog.objects.count(), 0)
        self.upload_findings()
        self.assertEqual(self.client_auth.get(self.export_url).status_code, 405)
        other = Client()
        self.assertTrue(other.login(username=self.outsider.username, password=PASSWORD))
        self.assertEqual(other.post(self.export_url).status_code, 403)
        self.assertEqual(Client().post(self.export_url).status_code, 302)
        self.assertEqual(ShareFindingsExportLog.objects.count(), 0)

    def test_findings_are_never_in_the_supplemental_documents(self):
        self.upload_findings()
        files = SupplementalDocumentBuilder(self.project).build()
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w") as bundle:
            for name, content in files:
                bundle.writestr(name, content)
                self.assertNotIn("FileShare-Findings", name)
        for name, content in files:
            if not name.endswith(".xlsx"):
                continue
            for sheet in load_workbook(io.BytesIO(content)).worksheets:
                for row in sheet.iter_rows(values_only=True):
                    for value in row:
                        for path in self.RAW_PATHS:
                            self.assertNotIn(path, str(value))

    def test_card_offers_the_export(self):
        card = build_option_cards(self.project)["internal.shares"]
        self.assertEqual(card["actions"], {"share_findings_export": self.export_url})
        self.assertTrue(any(section["type"] == "download" for section in card["sections"]))


class ReportContextTests(TestCase):
    def test_internal_coverage_comes_from_the_sample_selection(self):
        project = ca_project(depth="express")
        workbook = dict(project.workbook_data or {})
        workbook["internal_nexpose"] = {
            "sample": {
                "sites": [
                    {"site": "HQ", "hosts_discovered": 300, "hosts_selected": 40, "exclusions": [
                        {"host": "10.0.0.9", "reason": "Fragile device"}
                    ]},
                    {"site": "Clinic", "hosts_discovered": 112, "hosts_selected": 24, "exclusions": []},
                ],
                "hosts_discovered": 412,
                "hosts_selected": 64,
            }
        }
        Project.objects.filter(pk=project.pk).update(workbook_data=workbook)
        coverage = build_ca_report_context(Project.objects.get(pk=project.pk))["internal_coverage"]
        self.assertEqual(coverage["selection"], "sample")
        self.assertEqual(coverage["hosts_discovered"], 412)
        self.assertEqual(coverage["hosts_scanned"], 64)
        self.assertEqual(coverage["exclusions"], [{"host": "10.0.0.9", "reason": "Fragile device"}])

    def test_coverage_is_empty_until_a_sample_is_uploaded(self):
        coverage = build_ca_report_context(ca_project(depth="express"))["internal_coverage"]
        self.assertIsNone(coverage["hosts_discovered"])
        self.assertIsNone(coverage["hosts_scanned"])

    def test_required_files_of_in_scope_options_are_listed_as_missing(self):
        project = ca_project()
        missing = missing_required_uploads(project)
        self.assertTrue(any("File Shares" in line for line in missing), missing)
        self.assertTrue(any("Entra identity baseline" in line for line in missing), missing)
        self.assertEqual(missing_required_uploads(ProjectFactory()), [])

    def test_dns_groups_and_ad_risk_words_reach_the_report_context(self):
        project = ProjectFactory()
        Project.objects.filter(pk=project.pk).update(
            data_artifacts={"dns_issues": DnsGroupTests.ISSUES},
            workbook_data={"dns": {"records": [{"domain": "example.com"}]}},
        )
        data = ProjectSerializer(Project.objects.get(pk=project.pk)).data
        dns = data["workbook_data"]["dns"]
        self.assertEqual(dns["dns_issues"]["count"], 1)
        self.assertEqual(dns["email_issues"]["count"], 4)
        self.assertEqual(len(dns["email_records"]), 3)
        self.assertEqual(dns["records"], [{"domain": "example.com"}])

    def test_cap_seed_rows_carry_a_short_action(self):
        # The seed migration is not run under the test settings, so this
        # checks the rows it writes against what the scorers raise.
        from ghostwriter.rolodex.migrations import _ca_part_b_cap_rows as seed

        issues = {row["issue_text"] for row in seed.ROWS}
        self.assertEqual(len(issues), len(seed.ROWS))
        for definition in registry.all_definitions():
            for issue, entry in definition.cap_defaults.items():
                self.assertIn(issue, issues, definition.option_id)
                row = next(row for row in seed.ROWS if row["issue_text"] == issue)
                self.assertEqual(row["recommendation_text"], entry["recommendation"])
                self.assertEqual(row["score"], entry["score"])
        # The deferred AD checks seed theirs in a later migration (0119).
        from ghostwriter.rolodex.migrations import _ad_deferred_cap_rows as deferred_seed

        seeded = issues | {row["issue_text"] for row in deferred_seed.ROWS}
        for entry in ATTACK_PATHS_NEW_CAP_ENTRIES.values():
            self.assertIn(entry["issue"], seeded)
        for row in seed.ROWS:
            self.assertTrue(row["short_action"])
            self.assertLessEqual(len(row["short_action"]), 140, row["issue_text"])
        self.assertEqual(GeneralCapMapping._meta.get_field("short_action").max_length >= 140, True)


class VirtBackupIntegrationTests(TestCase):
    """Virtualization & Backup as registered, with the real backup questionnaire."""

    @classmethod
    def setUpTestData(cls):
        cls.manager = MgrFactory(password=PASSWORD)

    def setUp(self):
        self.client_auth = Client()
        self.assertTrue(self.client_auth.login(username=self.manager.username, password=PASSWORD))

    def save(self, project, values):
        url = reverse("rolodex:project_workbook_data_update", kwargs={"pk": project.pk})
        response = self.client_auth.post(
            url, json.dumps({"areas": {"virt_backup": values}}), content_type="application/json"
        )
        self.assertEqual(response.status_code, 200, response.content)
        return Project.objects.get(pk=project.pk)

    def test_option_is_registered_before_the_options_that_read_it(self):
        self.assertIsNotNone(registry.get_definition("internal", "virt_backup"))
        order = [definition.option_id for definition in registry.all_definitions()]
        self.assertLess(order.index("internal.virt_backup"), order.index("iam.entra_identity"))

    def test_typed_outcome_scores_raises_a_cap_entry_and_moves_the_area_total(self):
        project = self.save(
            ca_project(), {"backup": {"product_family": "Veeam", "bk_02_outcome": "Does not meet"}}
        )
        grades = project.workbook_data["external_internal_grades"]["internal"]
        self.assertEqual(grades["virt_backup"]["metric_scores"]["bk_02"], 5)
        self.assertEqual(grades["virt_backup"]["score"], 5.0)
        self.assertEqual(grades["virt_backup"]["score_source"], "computed")
        self.assertEqual(grades["total"], 5.0)
        cap_map = project.cap["virt_backup"]["virt_backup_cap_map"]
        self.assertEqual(list(cap_map), ["Backups Are Not Protected Against Deletion or Loss of the Primary Site"])
        backup = project.workbook_data["virt_backup"]["backup"]
        by_id = {row["id"]: row["outcome"] for row in backup["controls"]}
        # Veeam leaves BK-13 out: it reads N/A and is not listed as missing.
        self.assertEqual(by_id["BK-13"], "N/A")
        missing = next(text for text in backup["warnings"] if "no outcome yet" in text)
        self.assertNotIn("BK-13", missing)
        self.assertIn("BK-01", missing)

    def test_package_answers_prefill_the_client_outcomes(self):
        project = ProjectFactory()
        apply_scope(
            project,
            {
                "form": answers_for("Hybrid", "express"),
                "adjustments": {},
                "package_answers": {"BKQ-04": {"has": "no"}},
            },
        )
        project.save()
        self.assertIn("BKQ-04", project.ca_scope["package_answers"])
        project = self.save(Project.objects.get(pk=project.pk), {"backup": {"product_family": "Veeam"}})
        backup = project.workbook_data["virt_backup"]["backup"]
        self.assertEqual(backup["questionnaire"]["source"], "package")
        self.assertEqual(backup["questionnaire"]["client_outcomes"].get("bk_02"), "Does not meet")
        self.assertEqual(backup["bk_02_outcome"], "Does not meet")
        grade = project.workbook_data["external_internal_grades"]["internal"]["virt_backup"]
        self.assertEqual(grade["metric_scores"]["bk_02"], 5)

    def test_report_context_carries_the_blocks_and_no_uploaded_host_rows(self):
        project = self.save(ca_project(), {"backup": {"product_family": "Veeam", "bk_02_outcome": "Meets"}})
        data = ProjectSerializer(project).data
        area = data["workbook_data"]["virt_backup"]
        for block in ("mgmt_plane", "vsphere", "hyperv", "backup", "coverage"):
            self.assertIn(block, area)
        self.assertIn("coverage_flags", area)
        self.assertIn("virt_backup_rt", data["risks"])
