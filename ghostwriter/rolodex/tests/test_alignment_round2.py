"""The second review of the template alignment work (2026-12-19), on commit ``c4a90f49``.

Four findings of the first review were closed only for the path it named:
CW-TA-02 (open wireless history in cloud endpoint mode), CW-TA-03 (cracking
results with hash cracking out of scope), CW-TA-04 (a network's name) and
CW-TA-05 (a management system's address). The same held value still reached
a report, an AI request or the supplemental documents another way. These
tests seed real stored evidence, change the scope or mode without deleting
it, and read the serialized report data, the bundle and the AI request.

Synthetic data only: the hashes and passwords below are placeholders.
"""

# Standard Libraries
import base64
import copy
import io
import json

# Django Imports
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import SimpleTestCase, TestCase

# 3rd Party Libraries
from openpyxl import load_workbook

# Ghostwriter Libraries
from ghostwriter.factories import ProjectFactory
from ghostwriter.modules.custom_serializers import ProjectSerializer
from ghostwriter.reporting.supplemental_export import SupplementalDocumentBuilder
from ghostwriter.rolodex import password_scope
from ghostwriter.rolodex import views as rolodex_views
from ghostwriter.rolodex.models import Project
from ghostwriter.rolodex.scoring import endpoint_cloud, wireless_extra
from ghostwriter.rolodex.scoring import virt_backup as vb
from ghostwriter.rolodex.tests.ca_helpers import apply_scope
from ghostwriter.rolodex.tests.test_alignment_review import (
    CAPTURE_HEADER,
    CRACK_HEADER,
    NO_HASH,
    OOD_ISSUE,
    OPEN_WIFI_ISSUE,
    PSK_FLAGS,
    exposure_rows,
    password_workbook,
    rebuilt,
    scoped_project,
)
from ghostwriter.rolodex.tests.test_ca_remediation import answers_for
from ghostwriter.rolodex.tests.test_section7_uploads import put
from ghostwriter.rolodex.tests.test_virt_backup_scoring import asset, inventory, rebuild, signed, store

ENDPOINT_FILE = "Detailed Endpoint Findings.xlsx"
PASSWORD_FILE = "Detailed Password Strength Findings.xlsx"
PROMPTS = {"endpoint_rt": {"instruction": "Write about the endpoints.", "footer": ""}}


def bundle(project):
    return dict(SupplementalDocumentBuilder(Project.objects.get(pk=project.pk)).build())


def names_with(files, tail):
    return [name for name in files if name.endswith(tail)]


# --- CW-TA-02 ---------------------------------------------------------------


def endpoint_evidence():
    """What an Active Directory endpoint file leaves behind: figures, the workbook and an action."""

    content = rolodex_views.ProjectWorkbookDataUpdate._render_endpoint_metrics_workbook(
        "corp.test",
        [["Online", "PC-01", "user1", "Defender", "4.18", "Enabled", "2026-11-30", "Yes", "Yes", "Cafe-Free", "WMI"]],
        [["PC-01", "Cafe-Free"]],
        [["PC-02"]],
    )
    return {
        "endpoint": {
            "domains": ["corp.test"],
            "metrics": {
                "corp.test": {
                    "domain": "corp.test",
                    "summary": {"total_computers": 40, "online_count": 38, "systems_ood": 2, "wifi_count": 13},
                    "xlsx_filename": "endpoint_data_corp-test.xlsx",
                    "xlsx_base64": base64.b64encode(content).decode("ascii"),
                    # As an upload stores it now: written by the current renderer (review CW-EP-01).
                    "xlsx_renderer": rolodex_views.ENDPOINT_WORKBOOK_RENDERER,
                }
            },
        }
    }


def endpoint_area(mode=None):
    area = {
        "domains": [
            {"domain": "corp.test", "total_computers": 40, "audited_computers": 38, "systems_ood": 2, "open_wifi": 13}
        ]
    }
    if mode:
        area["endpoint_mode"] = mode
    return area


OLD_ENDPOINT_CAP = {
    "endpoint": {"endpoint_cap_map": {"corp.test": {OOD_ISSUE: {"score": 3}, OPEN_WIFI_ISSUE: {"score": 2}}}}
}


class EndpointWifiDeriveTests(SimpleTestCase):
    def totals(self, mode):
        context = {"is_ca_model": True, "option_flags": {"internal.endpoint": {"endpoint_mode": mode}}}
        return endpoint_cloud.derive(endpoint_area(), {}, context)["endpoint_totals"]

    def test_the_total_of_a_figure_nobody_collected_is_not_a_total(self):
        self.assertEqual(self.totals("ad")["open_wifi"], 13)
        cloud = self.totals("cloud")
        # Blank, never 0: no computer was looked at for it.
        self.assertIsNone(cloud["open_wifi"])
        self.assertEqual((cloud["systems_ood"], cloud["total_computers"]), (2, 40))

    def test_the_projections_are_copies_that_keep_the_other_evidence(self):
        workbook = {"endpoint": dict(endpoint_area("ad"), endpoint_totals={"open_wifi": 13, "systems_ood": 2})}
        scoped = endpoint_cloud.scope_endpoint_workbook(workbook, False)
        self.assertEqual(workbook["endpoint"]["domains"][0]["open_wifi"], 13)
        area = scoped["endpoint"]
        self.assertEqual((area["domains"][0]["open_wifi"], area["domains"][0]["systems_ood"]), (None, 2))
        self.assertEqual(area["endpoint_totals"], {"open_wifi": None, "systems_ood": 2})
        self.assertIs(endpoint_cloud.scope_endpoint_workbook(workbook, True), workbook)

        artifacts = endpoint_evidence()
        kept = endpoint_cloud.scope_endpoint_artifacts(artifacts, False)["endpoint"]["metrics"]["corp.test"]
        self.assertEqual(kept["summary"], {"total_computers": 40, "online_count": 38, "systems_ood": 2})
        self.assertFalse({"xlsx_base64", "xlsx_filename", "xlsx"} & set(kept))
        self.assertIn("xlsx_base64", artifacts["endpoint"]["metrics"]["corp.test"])

        cap = endpoint_cloud.scope_endpoint_cap(OLD_ENDPOINT_CAP, False)
        self.assertEqual(set(cap["endpoint"]["endpoint_cap_map"]["corp.test"]), {OOD_ISSUE})
        only_wifi = {"endpoint": {"endpoint_cap_map": {"corp.test": {OPEN_WIFI_ISSUE: {"score": 2}}}}}
        self.assertNotIn("endpoint", endpoint_cloud.scope_endpoint_cap(only_wifi, False))


class EndpointWifiHeldEvidenceTests(TestCase):
    """Real Active Directory evidence is held, the mode becomes cloud, and nothing is deleted."""

    def seeded(self, mode="ad"):
        project = scoped_project()
        project.workbook_data = {"endpoint": endpoint_area(mode)}
        project.data_artifacts = endpoint_evidence()
        project.cap = copy.deepcopy(OLD_ENDPOINT_CAP)
        project.save()
        return Project.objects.get(pk=project.pk)

    def to_cloud(self, project):
        workbook = copy.deepcopy(project.workbook_data)
        workbook["endpoint"]["endpoint_mode"] = "cloud"
        project.workbook_data = workbook
        project.save()
        return Project.objects.get(pk=project.pk)

    def assert_no_wifi(self, data):
        area = data["workbook_data"]["endpoint"]
        self.assertIsNone(area["domains"][0]["open_wifi"])
        self.assertEqual(area["domains"][0]["systems_ood"], 2)
        self.assertIsNone((area.get("endpoint_totals") or {}).get("open_wifi"))
        metrics = data["data_artifacts"]["endpoint"]["metrics"]["corp.test"]
        self.assertNotIn("wifi_count", metrics["summary"])
        self.assertEqual(metrics["summary"]["systems_ood"], 2)
        self.assertFalse({"xlsx_base64", "xlsx_filename", "xlsx"} & set(metrics))
        issues = set(data["cap"]["endpoint"]["endpoint_cap_map"]["corp.test"])
        self.assertEqual(issues, {OOD_ISSUE})
        text = json.dumps([data["workbook_data"]["endpoint"], data["data_artifacts"]["endpoint"], data["cap"]])
        self.assertNotIn("Cafe-Free", text)
        self.assertNotIn(OPEN_WIFI_ISSUE, text)
        self.assertNotIn('"open_wifi": 13', text)

    def test_serialized_before_any_rebuild_the_held_wireless_evidence_is_in_nothing(self):
        project = self.to_cloud(self.seeded())
        # Nothing was rebuilt: the old action and the workbook are still stored.
        self.assertIn(OPEN_WIFI_ISSUE, json.dumps(project.cap))
        self.assert_no_wifi(ProjectSerializer(project).data)
        # ...and stay stored after the report data was built.
        stored = Project.objects.get(pk=project.pk)
        self.assertEqual(stored.workbook_data["endpoint"]["domains"][0]["open_wifi"], 13)
        self.assertIn("xlsx_base64", stored.data_artifacts["endpoint"]["metrics"]["corp.test"])

    def test_after_a_rebuild_too_and_the_stored_total_is_blank(self):
        project = rebuilt(self.to_cloud(self.seeded()))
        self.assertIsNone(project.workbook_data["endpoint"]["endpoint_totals"]["open_wifi"])
        self.assertEqual(project.workbook_data["endpoint"]["endpoint_totals"]["systems_ood"], 2)
        self.assert_no_wifi(ProjectSerializer(project).data)
        self.assertEqual(project.workbook_data["endpoint"]["domains"][0]["open_wifi"], 13)

    def test_the_bundle_leaves_out_the_workbook_that_lists_the_networks(self):
        project = self.seeded()
        in_ad = bundle(project)
        (name,) = names_with(in_ad, ENDPOINT_FILE)
        self.assertIn("WiFi", load_workbook(io.BytesIO(in_ad[name])).sheetnames)
        for cloud in (self.to_cloud(project), rebuilt(self.to_cloud(project))):
            self.assertEqual(names_with(bundle(cloud), ENDPOINT_FILE), [])
        # Back in Active Directory mode the same held file is delivered again.
        back = Project.objects.get(pk=project.pk)
        workbook = copy.deepcopy(back.workbook_data)
        workbook["endpoint"]["endpoint_mode"] = "ad"
        back.workbook_data = workbook
        back.save()
        again = bundle(rebuilt(back))
        self.assertEqual(again[names_with(again, ENDPOINT_FILE)[0]], in_ad[name])
        self.assertEqual(ProjectSerializer(back).data["workbook_data"]["endpoint"]["domains"][0]["open_wifi"], 13)

    def prompt(self, project):
        return rolodex_views._build_ai_review_prompt(
            "endpoint", project, project.workbook_data, project.data_artifacts, prompt_texts=PROMPTS
        )

    def test_the_ai_request_carries_no_wireless_count_and_says_none_was_collected(self):
        project = self.seeded()
        in_ad = self.prompt(project)
        self.assertIn('"wifi_count": 13', in_ad)
        self.assertNotIn("xlsx_base64", in_ad)
        cloud = self.prompt(self.to_cloud(project))
        self.assertNotIn("wifi_count", cloud)
        self.assertNotIn("xlsx", cloud)
        self.assertIn('"systems_ood": 2', cloud)
        self.assertIn("was not collected", cloud)

    def test_a_cloud_scope_with_no_mode_typed_is_cloud_and_a_tier_project_is_not(self):
        native = scoped_project("Cloud-Native")
        native.workbook_data = {"endpoint": endpoint_area()}
        native.data_artifacts = endpoint_evidence()
        native.save()
        native = Project.objects.get(pk=native.pk)
        # Never rebuilt, and no mode in the workbook: the scope's own mode decides.
        self.assertFalse(endpoint_cloud.project_wifi_assessed(native))
        data = ProjectSerializer(native).data
        self.assertIsNone(data["workbook_data"]["endpoint"]["domains"][0]["open_wifi"])
        self.assertEqual(names_with(bundle(native), ENDPOINT_FILE), [])

        tier = ProjectFactory()
        tier.workbook_data = {"endpoint": endpoint_area()}
        tier.data_artifacts = endpoint_evidence()
        tier.save()
        tier = Project.objects.get(pk=tier.pk)
        self.assertTrue(endpoint_cloud.project_wifi_assessed(tier))
        self.assertEqual(ProjectSerializer(tier).data["workbook_data"]["endpoint"]["domains"][0]["open_wifi"], 13)
        self.assertEqual(len(names_with(bundle(tier), ENDPOINT_FILE)), 1)

    def test_with_nothing_held_nothing_is_made_up(self):
        project = scoped_project()
        project.workbook_data = {"endpoint": {"endpoint_mode": "cloud"}}
        project.save()
        data = ProjectSerializer(Project.objects.get(pk=project.pk)).data
        self.assertNotIn("domains", data["workbook_data"]["endpoint"])
        self.assertNotIn("endpoint", data.get("data_artifacts") or {})


# --- CW-TA-03 ---------------------------------------------------------------

PASSWORD_CSV = (
    "Domain,Username,LM Hash,NTLM Hash,NTLM Password,NTLM State,User Info,Last Changed Time,Lockout,Disabled,"
    "Expired,No Expire\n"
    "corp.test,alice,PLACEHOLDER-LM-1,PLACEHOLDER-NT-1,Synthetic-Pass-1,Cracked,,2026-01-01,N,N,N,N\n"
    "corp.test,bob,,PLACEHOLDER-NT-2,Synthetic-Pass-2,Cracked,,2026-01-01,N,N,N,N\n"
)
SECRETS = ("PLACEHOLDER-NT-1", "PLACEHOLDER-LM-1", "Synthetic-Pass-1", "Synthetic-Pass-2")


def password_evidence():
    """The artifact the real password upload leaves: every row of the file, and the lists made from it."""

    view = rolodex_views.ProjectWorkbookDataUpdate
    rows, error = view._parse_password_csv(SimpleUploadedFile("hashes.csv", PASSWORD_CSV.encode("utf-8")))
    assert error is None, error
    return {"password": view._process_password_csv(rows, {"corp.test": {"alice"}})}


class CrackingHeldEvidenceTests(TestCase):
    def seeded(self, adjustments=None, project=None):
        project = scoped_project(adjustments=adjustments, project=project)
        project.workbook_data = password_workbook()
        project.data_artifacts = password_evidence()
        project.save()
        return Project.objects.get(pk=project.pk)

    def held(self, project):
        return json.dumps(Project.objects.get(pk=project.pk).data_artifacts.get("password"))

    def test_the_real_upload_holds_hashes_and_passwords(self):
        held = self.held(self.seeded())
        for secret in SECRETS:
            self.assertIn(secret, held)

    def test_out_of_scope_the_bundle_has_no_password_workbook_and_the_report_no_rows(self):
        for step in ("not rebuilt", "rebuilt"):
            with self.subTest(step=step):
                project = self.seeded(NO_HASH)
                if step == "rebuilt":
                    project = rebuilt(project)
                self.assertFalse(password_scope.password_cracking_in_scope(project))
                self.assertEqual(names_with(bundle(project), PASSWORD_FILE), [])
                data = ProjectSerializer(project).data
                self.assertNotIn("password", data["data_artifacts"])
                serialized = json.dumps(data, default=str)
                for secret in SECRETS:
                    self.assertNotIn(secret, serialized)
                # The policy the client set is still reported.
                self.assertEqual(data["workbook_data"]["password"]["policies"][0]["domain_name"], "corp.test")
                # Held, not wiped: the scope can take cracking back.
                self.assertIn("PLACEHOLDER-NT-1", self.held(project))

    def test_in_scope_and_on_a_tier_project_the_workbook_is_delivered_as_before(self):
        project = rebuilt(self.seeded())
        files = bundle(project)
        (name,) = names_with(files, PASSWORD_FILE)
        sheets = load_workbook(io.BytesIO(files[name]))
        cells = {str(cell) for sheet in sheets for row in sheet.iter_rows(values_only=True) for cell in row}
        self.assertIn("Synthetic-Pass-1", cells)
        self.assertIn("password", ProjectSerializer(project).data["data_artifacts"])

        tier = ProjectFactory()
        tier.workbook_data = password_workbook()
        tier.data_artifacts = password_evidence()
        tier.save()
        self.assertEqual(len(names_with(bundle(tier), PASSWORD_FILE)), 1)
        self.assertIn("password", ProjectSerializer(Project.objects.get(pk=tier.pk)).data["data_artifacts"])

    def test_taken_back_into_scope_the_held_evidence_is_delivered_again(self):
        project = rebuilt(self.seeded(NO_HASH))
        self.assertEqual(names_with(bundle(project), PASSWORD_FILE), [])
        apply_scope(project, {"form": answers_for("Hybrid", "comprehensive"), "adjustments": {}})
        project.save()
        project = rebuilt(project)
        self.assertEqual(len(names_with(bundle(project), PASSWORD_FILE)), 1)

    def test_the_scope_marker_a_report_reads_is_the_scope_not_what_is_stored(self):
        project = self.seeded(NO_HASH)
        workbook = copy.deepcopy(project.workbook_data)
        # A marker left by an earlier scope, or posted by a page.
        workbook["password"]["hashes_cracked"] = True
        project.workbook_data = workbook
        project.save()
        data = ProjectSerializer(Project.objects.get(pk=project.pk)).data
        self.assertIs(data["workbook_data"]["password"]["hashes_cracked"], False)
        self.assertIs(Project.objects.get(pk=project.pk).workbook_data["password"]["hashes_cracked"], True)
        in_scope = self.seeded()
        self.assertIs(ProjectSerializer(in_scope).data["workbook_data"]["password"]["hashes_cracked"], True)

    def test_the_projection_is_a_copy(self):
        artifacts = password_evidence()
        artifacts["dns_records"] = ["kept"]
        scoped = password_scope.scope_password_artifacts(artifacts, False)
        self.assertEqual(set(scoped), {"dns_records"})
        self.assertIn("password", artifacts)
        self.assertIs(password_scope.scope_password_artifacts(artifacts, True), artifacts)


# --- CW-TA-04 ---------------------------------------------------------------


class NetworkNameIdentityTests(SimpleTestCase):
    """Through the real upload reader: a network's name is kept, and matched, exactly as written."""

    def excluded(self, crack_cells, capture_text):
        artifacts = {}
        crack = CRACK_HEADER + "".join(f"{cell},handshake,listen,Resisted,2\n" for cell in crack_cells)
        # Kept for the one facility listed (CA collection additions spec D.3).
        put(artifacts, wireless_extra.OPTION_ID, wireless_extra.PSK_CRACK, crack, scope="HQ")
        put(artifacts, wireless_extra.OPTION_ID, wireless_extra.PSK_CAPTURE, capture_text, scope="HQ")
        values = wireless_extra.derive_wireless_extra({"facilities": [{"name": "HQ"}]}, artifacts, PSK_FLAGS)
        return (
            [(network["ssid"], network["psk_disconnect_excluded"]) for network in values["psk_networks"]],
            values["warnings"],
        )

    def test_a_space_at_either_end_is_part_of_the_name(self):
        capture = CAPTURE_HEADER + "Clinic,aa:bb:cc:00:00:01,none,listen,0,,Client excluded\n"
        rows, warnings = self.excluded(["Clinic", " Clinic ", "Clinic ", " Clinic"], capture)
        self.assertEqual(rows, [("Clinic", True), (" Clinic ", None), ("Clinic ", None), (" Clinic", None)])
        self.assertTrue(
            any("3 network name(s)" in warning and "begin or end with a space" in warning for warning in warnings)
        )
        self.assertTrue(any("3 network(s)" in warning and "capture log" in warning for warning in warnings))

    def test_quoted_and_unquoted_cells_are_the_same_name(self):
        capture = CAPTURE_HEADER + '" Clinic ",aa:bb:cc:00:00:01,none,listen,0,,client excluded\n'
        rows, _warnings = self.excluded(['" Clinic "', " Clinic ", "Clinic"], capture)
        self.assertEqual(rows, [(" Clinic ", True), (" Clinic ", True), ("Clinic", None)])

    def test_case_and_inner_spaces_still_tell_networks_apart(self):
        capture = CAPTURE_HEADER + "Clinic Staff,aa:bb:cc:00:00:01,none,listen,0,,client excluded\n"
        rows, _warnings = self.excluded(["Clinic Staff", "clinic staff", "Clinic  Staff"], capture)
        self.assertEqual([excluded for _name, excluded in rows], [True, None, None])

    def test_a_name_of_spaces_is_a_name_and_an_empty_one_is_none(self):
        capture = (
            CAPTURE_HEADER
            + "   ,aa:bb:cc:00:00:01,none,listen,0,,client excluded\n"
            + ",aa:bb:cc:00:00:02,none,listen,0,,client excluded\n"
        )
        rows, _warnings = self.excluded(["   ", "  ", "Clinic"], capture)
        self.assertEqual(rows, [("   ", True), ("  ", None), ("Clinic", None)])
        self.assertEqual(wireless_extra._network_name(None), "")

    def test_one_access_point_with_the_note_still_marks_its_network_and_no_note_is_no(self):
        capture = (
            CAPTURE_HEADER
            + "Clinic,aa:bb:cc:00:00:01,handshake,listen,0,,\n"
            + "Clinic,aa:bb:cc:00:00:02,none,listen,0,,no device seen; client excluded\n"
            + "Lab,aa:bb:cc:00:00:03,handshake,disconnect,2,,\n"
        )
        self.assertEqual(self.excluded(["Clinic", "Lab"], capture)[0], [("Clinic", True), ("Lab", False)])

    def test_only_the_name_is_kept_as_written_and_no_key_column_is_kept(self):
        artifacts = {}
        text = (
            "SSID,Capture,Method,Result,Tier,KeyLength,KeyClasses\n Clinic , handshake , listen ,Resisted,2,12,upper\n"
        )
        put(artifacts, wireless_extra.OPTION_ID, wireless_extra.PSK_CRACK, text, scope="HQ")
        stored = json.dumps(artifacts)
        self.assertIn('" Clinic "', stored)
        self.assertIn('"handshake"', stored)
        self.assertNotIn("KeyLength", stored)
        self.assertNotIn("upper", stored)
        self.assertEqual(wireless_extra.PSK_CRACK.exact_headers, ("SSID",))
        self.assertEqual(wireless_extra.PSK_CAPTURE.exact_headers, ("SSID",))


# --- CW-TA-05 ---------------------------------------------------------------


class ManagementAddressTests(SimpleTestCase):
    """Through the uploaded files and the signed-off derive: the join is on a canonical address."""

    def block(self, rows, exposure_text=None):
        artifacts = {}
        store(artifacts, vb.INVENTORY, inventory(*rows))
        if exposure_text is not None:
            store(artifacts, vb.EXPOSURE, exposure_text)
        area, _result = rebuild(artifacts, signed())
        return area["mgmt_plane"]

    def exposed(self, addresses, exposure_text):
        rows = [asset(address, Hostname=f"host{index}") for index, address in enumerate(addresses)]
        return [row["exposed"] for row in self.block(rows, exposure_text)["rows"]]

    def test_two_ways_of_writing_one_address_are_one_address(self):
        cases = (
            ("2001:db8:0:0:0:0:0:1", "2001:db8::1"),
            ("2001:DB8::1", "2001:db8:0000:0000:0000:0000:0000:0001"),
            ("::ffff:10.20.0.5", "10.20.0.5"),
            ("10.20.0.5", "::FFFF:10.20.0.5"),
            ("FE80::1%eth0", "fe80:0:0:0:0:0:0:1%eth0"),
        )
        for inventory_address, exposure_address in cases:
            with self.subTest(inventory=inventory_address):
                self.assertEqual(self.exposed([inventory_address], exposure_rows(exposure_address)), ["Yes"])

    def test_the_review_case_is_yes_and_unknown_not_no_and_no(self):
        answers = self.exposed(["2001:db8:0:0:0:0:0:1", "not-an-address"], exposure_rows("2001:db8::1"))
        self.assertEqual(answers, ["Yes", None])

    def test_no_is_said_only_for_a_valid_address_against_complete_evidence(self):
        self.assertEqual(self.exposed(["10.20.0.9", "2001:db8::9"], exposure_rows("10.20.0.5")), ["No", "No"])
        # The same link-local address on another link is another system.
        self.assertEqual(self.exposed(["fe80::1%eth1"], exposure_rows("fe80::1%eth0")), ["No"])
        for unreadable in ("", "10.20.0.300", "10.20.0.5/24", "mgmt01.corp.test", "010.020.000.005"):
            with self.subTest(inventory=unreadable):
                self.assertEqual(self.exposed([unreadable], exposure_rows("10.20.0.5")), [None])

    def test_an_exposure_row_that_cannot_be_read_supports_no_negative(self):
        for unreadable in ("", "not-an-address", "10.20.0.0/24"):
            with self.subTest(exposure=unreadable):
                answers = self.exposed(["10.20.0.5", "10.20.0.9"], exposure_rows("10.20.0.5", unreadable))
                self.assertEqual(answers, ["Yes", None])

    def test_no_exposure_file_says_nothing_and_a_host_name_is_never_matched(self):
        self.assertEqual(self.exposed(["10.20.0.5"], None), [None])
        rows = [asset("", Hostname="mgmt01")]
        text = exposure_rows("10.20.0.5").replace("10.20.0.5,", "10.20.0.5,mgmt01", 1)
        self.assertEqual([row["exposed"] for row in self.block(rows, text)["rows"]], [None])

    def test_the_same_address_twice_gets_one_answer_and_is_counted_once(self):
        block = self.block(
            [asset("2001:db8::1", Hostname="a"), asset("2001:DB8:0:0:0:0:0:1", Hostname="b")],
            exposure_rows("2001:db8::1", "2001:0db8::0001", "not-an-address"),
        )
        self.assertEqual([row["exposed"] for row in block["rows"]], ["Yes", "Yes"])
        # One address written two ways, and one row nobody can place: two systems, not three.
        self.assertEqual((block["exposure_rows"], block["exposed_assets"]), (3, 2))
        self.assertTrue(any("cannot be read as an address" in warning for warning in block["warnings"]))

    def test_the_cap_on_the_table_and_its_totals_are_unchanged(self):
        rows = [asset(f"10.20.{index // 250}.{index % 250 + 1}", Hostname=f"h{index}") for index in range(201)]
        block = self.block(rows, exposure_rows("10.20.0.1"))
        self.assertEqual((len(block["rows"]), block["rows_total"], block["rows_omitted"]), (200, 201, 1))
        self.assertEqual((block["rows"][0]["exposed"], block["rows"][1]["exposed"]), ("Yes", "No"))

    def test_the_canonical_form(self):
        self.assertEqual(vb.canonical_address(" 2001:DB8:0:0:0:0:0:1 "), "2001:db8::1")
        self.assertEqual(vb.canonical_address("::ffff:192.0.2.7"), "192.0.2.7")
        for nothing in (None, "", "  ", "host", "1.2.3", "1.2.3.4.5", "2001:db8::/32"):
            self.assertIsNone(vb.canonical_address(nothing), nothing)
