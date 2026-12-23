"""The review of the report-template alignment commit (2026-12-19), CW-TA-02 to CW-TA-06.

Each finding was a value held from an earlier scope, or a value nobody
collected, reaching the report as a result: open wireless history in cloud
endpoint mode, cracking results with hash cracking out of scope, "not
excluded" for a network the capture log never names, "not exposed" for a
system with no address. And a list built in quadratic time.
"""

# Standard Libraries
import copy
from unittest import mock

# Django Imports
from django.test import SimpleTestCase, TestCase

# Ghostwriter Libraries
from ghostwriter.factories import ProjectFactory
from ghostwriter.modules.custom_serializers import ProjectSerializer
from ghostwriter.rolodex import password_scope
from ghostwriter.rolodex.models import Project
from ghostwriter.rolodex.scoring import database, typed_fields, wireless_extra
from ghostwriter.rolodex.scoring import virt_backup as vb
from ghostwriter.rolodex.scoring.endpoint_cloud import endpoint_wifi_assessed, scope_endpoint_summary
from ghostwriter.rolodex.tests.ca_helpers import apply_scope
from ghostwriter.rolodex.tests.test_ca_remediation import answers_for
from ghostwriter.rolodex.tests.test_section7_uploads import put
from ghostwriter.rolodex.tests.test_virt_backup_scoring import (
    EXPOSURE_COLUMNS,
    asset,
    delimited,
    exposure,
    inventory,
    rebuild,
    signed,
    store,
)
from ghostwriter.rolodex.views import _merge_endpoint_summary
from ghostwriter.rolodex.workbook import build_data_configuration

OPEN_WIFI_ISSUE = "Systems connecting to Open WiFi networks"
OOD_ISSUE = "Systems without active up-to-date security software"
WEAK_ISSUE = "Weak passwords in use"
LANMAN_ISSUE = "LANMAN password hashing enabled"


def scoped_project(preset="Hybrid", depth="comprehensive", adjustments=None, project=None):
    project = project or ProjectFactory()
    apply_scope(project, {"form": answers_for(preset, depth), "adjustments": adjustments or {}})
    project.save()
    return Project.objects.get(pk=project.pk)


def rebuilt(project):
    project.rebuild_data_artifacts()
    project.save()
    return Project.objects.get(pk=project.pk)


# --- CW-TA-02 ---------------------------------------------------------------

STORED_ENDPOINT = {
    "endpoint": {
        "entries": [{"domain": "corp.test", "av_gap": "Low", "open_wifi": "High"}],
        "domains_str": "corp.test",
        "wifi_count_str": "13",
        "wifi_risk_string": "High",
        "ood_count_str": "2",
        "ood_risk_string": "Low",
    }
}


def endpoint_workbook(mode, *domains):
    rows = [{"domain": name, "systems_ood": 2, "open_wifi": wifi} for name, wifi in (domains or (("corp.test", 13),))]
    return {"endpoint": {"endpoint_mode": mode, "domains": rows}}


class EndpointWifiScopeTests(SimpleTestCase):
    def collect(self, raw, workbook):
        return ProjectSerializer._collect_endpoint_responses(raw, workbook)

    def test_a_stored_summary_loses_its_open_wireless_values_in_cloud_mode(self):
        raw = copy.deepcopy(STORED_ENDPOINT)
        summary = self.collect(raw, endpoint_workbook("cloud"))
        self.assertEqual((summary["wifi_count_str"], summary["wifi_risk_string"]), ("", ""))
        self.assertEqual(summary["entries"], [{"domain": "corp.test", "av_gap": "Low"}])
        self.assertEqual((summary["ood_count_str"], summary["ood_risk_string"]), ("2", "Low"))
        # What is stored is read, not rewritten.
        self.assertEqual(raw, STORED_ENDPOINT)

    def test_the_same_summary_is_handed_over_whole_in_active_directory_mode(self):
        for mode in ("ad", None):
            with self.subTest(mode=mode):
                summary = self.collect(copy.deepcopy(STORED_ENDPOINT), endpoint_workbook(mode))
                self.assertEqual(summary, STORED_ENDPOINT["endpoint"])

    def test_answers_kept_as_flat_keys_are_scoped_the_same_way(self):
        raw = {
            "endpoint_corp-test_av_gap": "medium",
            "endpoint_corp-test_open_wifi": "high",
            "endpoint_lab-test_av_gap": "low",
            "endpoint_lab-test_open_wifi": "low",
        }
        workbook = endpoint_workbook("cloud", ("corp.test", 13), ("lab.test", 0))
        summary = self.collect(dict(raw), workbook)
        self.assertEqual((summary["wifi_count_str"], summary["wifi_risk_string"]), ("", ""))
        self.assertEqual(summary["ood_risk_string"], "Medium/Low")
        self.assertTrue(summary["entries"])
        for entry in summary["entries"]:
            self.assertNotIn("open_wifi", entry)
        workbook["endpoint"]["endpoint_mode"] = "ad"
        summary = self.collect(dict(raw), workbook)
        self.assertEqual((summary["wifi_count_str"], summary["wifi_risk_string"]), ("13/0", "High/Low"))

    def test_with_nothing_recorded_nothing_is_made_up(self):
        self.assertEqual(self.collect({}, endpoint_workbook("cloud")), {})
        self.assertEqual(self.collect({"endpoint": {"entries": []}}, endpoint_workbook("cloud")), {})

    def test_the_stored_summary_is_written_blank_and_keeps_each_answer(self):
        section = {"entries": [{"domain": "corp.test", "av_gap": "low", "open_wifi": "high"}]}
        _merge_endpoint_summary(section, endpoint_workbook("cloud"))
        self.assertEqual((section["wifi_count_str"], section["wifi_risk_string"]), ("", ""))
        self.assertEqual(section["ood_count_str"], "2")
        self.assertEqual(section["entries"][0]["open_wifi"], "high")
        _merge_endpoint_summary(section, endpoint_workbook("ad"))
        self.assertEqual((section["wifi_count_str"], section["wifi_risk_string"]), ("13", "High"))

    def test_the_projection_is_a_copy(self):
        summary = STORED_ENDPOINT["endpoint"]
        scoped = scope_endpoint_summary(summary, endpoint_workbook("cloud"))
        self.assertIsNot(scoped, summary)
        self.assertIs(scope_endpoint_summary(summary, endpoint_workbook("ad")), summary)
        self.assertFalse(endpoint_wifi_assessed(endpoint_workbook("Cloud")))
        self.assertTrue(endpoint_wifi_assessed({}))


class EndpointWifiProjectTests(TestCase):
    def project(self, mode):
        project = scoped_project()
        project.workbook_data = endpoint_workbook(mode)
        project.data_responses = copy.deepcopy(STORED_ENDPOINT)
        return rebuilt(project)

    def cap_issues(self, project):
        cap = (project.cap or {}).get("endpoint") or {}
        return set((cap.get("endpoint_cap_map") or {}).get("corp.test") or {})

    def test_cloud_mode_raises_no_open_wireless_action_and_reports_none(self):
        project = self.project("cloud")
        self.assertEqual(project.workbook_data["endpoint"]["endpoint_mode"], "cloud")
        self.assertEqual(self.cap_issues(project), {OOD_ISSUE})
        stored = copy.deepcopy(project.data_responses)
        workbook = copy.deepcopy(project.workbook_data)
        endpoint = ProjectSerializer(project).data["data_responses"]["endpoint"]
        self.assertEqual((endpoint["wifi_count_str"], endpoint["wifi_risk_string"]), ("", ""))
        self.assertNotIn("wifi_risk_string_rt", endpoint)
        for entry in endpoint["entries"]:
            self.assertNotIn("open_wifi", entry)
        self.assertEqual(endpoint["ood_count_str"], "2")
        # Serializing wrote nothing, and the count the analyst recorded is still held.
        project.refresh_from_db()
        self.assertEqual(project.data_responses, stored)
        self.assertEqual(project.workbook_data, workbook)
        self.assertEqual(project.workbook_data["endpoint"]["domains"][0]["open_wifi"], 13)

    def test_back_in_active_directory_mode_the_held_values_are_results_again(self):
        project = self.project("cloud")
        project.workbook_data["endpoint"]["endpoint_mode"] = "ad"
        project = rebuilt(project)
        self.assertEqual(self.cap_issues(project), {OOD_ISSUE, OPEN_WIFI_ISSUE})
        endpoint = ProjectSerializer(project).data["data_responses"]["endpoint"]
        self.assertEqual(endpoint["wifi_count_str"], "13")
        self.assertEqual(endpoint["entries"][0]["open_wifi"], "High")


# --- CW-TA-03 ---------------------------------------------------------------

POLICY = {
    "domain_name": "corp.test",
    "passwords_cracked": 7,
    "enabled_accounts": 100,
    "strong_passwords": 3,
    "admin_cracked": {"confirm": "Yes", "count": 2},
    "lanman_stored": "Yes",
    "password_pattern": {"confirm": "Yes", "passwords": [{"password": "Season+Year", "count": 4}]},
    "fgpp": {"count": 0},
}
NO_HASH = {"iam-hash": {"state": "removed", "reason": "Client asked"}}
PASSWORD_RESPONSES = {"password": {"entries": [{"domain": "corp.test", "risk": "high"}]}}


def password_workbook():
    return {"password": {"policies": [copy.deepcopy(POLICY)]}, "ad": {"domains": [{"domain": "corp.test"}]}}


def badpass(project, domain="corp.test"):
    cap = (project.cap or {}).get("password") or {}
    return set((cap.get("badpass_cap_map") or {}).get(domain) or {})


class CrackingScopeProjectTests(TestCase):
    def project(self, adjustments=None, depth="comprehensive"):
        project = scoped_project(depth=depth, adjustments=adjustments)
        project.workbook_data = password_workbook()
        project.data_responses = copy.deepcopy(PASSWORD_RESPONSES)
        return rebuilt(project)

    def test_in_scope_the_results_are_reported_and_raise_their_actions(self):
        project = self.project()
        self.assertTrue(password_scope.password_cracking_in_scope(project))
        self.assertTrue({WEAK_ISSUE, LANMAN_ISSUE} <= badpass(project))
        section = project.data_responses["password"]
        self.assertEqual((section["total_cracked"], section["cracked_count_str"]), (7, "7"))
        self.assertEqual(section["admin_cracked_string"], "2")
        self.assertIn("corp.test", section["lanman_list_string"])
        self.assertEqual(project.workbook_data["password"]["admin_cracked_count"], 1)

    def assert_no_cracking_result(self, section):
        self.assertIsNone(section["total_cracked"])
        for key in ("cracked_count_str", "cracked_finding_string", "admin_cracked_string", "lanman_list_string"):
            self.assertEqual(section[key], "", key)

    def test_out_of_scope_the_held_results_reach_nothing(self):
        project = self.project(NO_HASH)
        self.assertFalse(password_scope.password_cracking_in_scope(project))
        actions = badpass(project)
        self.assertFalse({WEAK_ISSUE, LANMAN_ISSUE} & actions)
        # The check that does not come from cracking is still raised.
        self.assertIn("Fine-grained Password Policies not defined", actions)
        self.assert_no_cracking_result(project.data_responses["password"])
        area = project.workbook_data["password"]
        self.assertIs(area["hashes_cracked"], False)
        self.assertIsNone(area["admin_cracked_count"])
        self.assertIsNone(area["lanman_count"])
        # Blank, never "none cracked": nothing was tested.
        self.assertNotEqual(project.data_responses["password"]["cracked_count_str"], "0")
        # What the analyst recorded is held as it was.
        self.assertEqual(area["policies"][0]["passwords_cracked"], 7)
        self.assertEqual(area["policies"][0]["lanman_stored"], "Yes")
        self.assertEqual(project.data_responses["password"]["entries"][0]["risk"], "high")

        data = ProjectSerializer(project).data
        self.assert_no_cracking_result(data["data_responses"]["password"])
        policy = data["workbook_data"]["password"]["policies"][0]
        self.assertIsNone(policy["passwords_cracked"])
        self.assertIsNone(policy["lanman_stored"])
        self.assertEqual(policy["admin_cracked"], {"confirm": None, "count": None})
        self.assertEqual(policy["domain_name"], "corp.test")
        for entry in data["data_responses"]["password"]["entries"]:
            self.assertNotIn("risk", entry)

    def test_a_project_not_rebuilt_since_the_scope_changed_is_serialized_the_same(self):
        project = self.project()
        stored_cap = copy.deepcopy(project.cap)
        stored_responses = copy.deepcopy(project.data_responses)
        project = scoped_project(adjustments=NO_HASH, project=project)
        # Nothing was rebuilt: the stored summary and actions are the old ones.
        self.assertEqual(project.cap, stored_cap)
        self.assertEqual(project.data_responses["password"]["cracked_count_str"], "7")
        data = ProjectSerializer(project).data
        self.assert_no_cracking_result(data["data_responses"]["password"])
        held = data["cap"]["password"]["badpass_cap_map"].get("corp.test", {})
        self.assertFalse({WEAK_ISSUE, LANMAN_ISSUE} & set(held))
        project.refresh_from_db()
        self.assertEqual(project.cap, stored_cap)
        self.assertEqual(project.data_responses, stored_responses)

    def test_back_in_scope_the_held_results_are_used_again(self):
        project = self.project(NO_HASH)
        project = rebuilt(scoped_project(project=project))
        self.assertTrue({WEAK_ISSUE, LANMAN_ISSUE} <= badpass(project))
        self.assertEqual(project.data_responses["password"]["cracked_count_str"], "7")
        policy = ProjectSerializer(project).data["workbook_data"]["password"]["policies"][0]
        self.assertEqual(policy["passwords_cracked"], 7)

    def test_a_marker_in_the_workbook_does_not_put_cracking_in_scope(self):
        project = scoped_project(adjustments=NO_HASH)
        workbook = password_workbook()
        workbook["password"]["hashes_cracked"] = True
        project.workbook_data = workbook
        project = rebuilt(project)
        self.assertIs(project.workbook_data["password"]["hashes_cracked"], False)
        self.assertFalse({WEAK_ISSUE, LANMAN_ISSUE} & badpass(project))

    def test_a_tier_project_reports_cracking_as_it_always_has(self):
        project = ProjectFactory()
        project.workbook_data = password_workbook()
        project = rebuilt(project)
        self.assertTrue(password_scope.password_cracking_in_scope(project))
        self.assertTrue({WEAK_ISSUE, LANMAN_ISSUE} <= badpass(project))
        self.assertEqual(project.data_responses["password"]["cracked_count_str"], "7")
        policy = ProjectSerializer(project).data["workbook_data"]["password"]["policies"][0]
        self.assertEqual(policy["passwords_cracked"], 7)

    def test_a_tested_domain_with_nothing_cracked_says_zero(self):
        project = scoped_project()
        workbook = password_workbook()
        workbook["password"]["policies"][0].update(
            {"passwords_cracked": 0, "admin_cracked": {"confirm": "No", "count": 0}, "lanman_stored": "No"}
        )
        project.workbook_data = workbook
        project = rebuilt(project)
        section = project.data_responses["password"]
        self.assertEqual((section["total_cracked"], section["cracked_count_str"]), (0, "0"))
        self.assertEqual(project.workbook_data["password"]["admin_cracked_count"], 0)
        self.assertFalse({WEAK_ISSUE, LANMAN_ISSUE} & badpass(project))


class CrackingScopeUnitTests(SimpleTestCase):
    def test_the_counts_are_blank_when_cracking_is_out_of_scope(self):
        area = {"policies": [copy.deepcopy(POLICY)]}
        for bought, expected in ((True, (1, 1)), (False, (None, None))):
            with self.subTest(bought=bought):
                flags = {"is_ca_model": True, "option_flags": {"iam.password": {"hashes_cracked": bought}}}
                values = typed_fields.derive_password_counts(area, {}, flags)
                self.assertEqual((values["admin_cracked_count"], values["lanman_count"]), expected)
        self.assertEqual(typed_fields.derive_password_counts(area, {}, {})["admin_cracked_count"], 1)

    def test_the_risk_question_is_not_asked_when_cracking_is_out_of_scope(self):
        def risk_keys(marker):
            workbook = password_workbook()
            if marker is not None:
                workbook["password"]["hashes_cracked"] = marker
            questions, _files = build_data_configuration(workbook)
            return [q["key"] for q in questions if q["key"].startswith("password_") and q["key"].endswith("_risk")]

        self.assertEqual(len(risk_keys(None)), 1)
        self.assertEqual(len(risk_keys(True)), 1)
        self.assertEqual(risk_keys(False), [])

    def test_the_action_plan_projection_drops_only_the_cracking_findings(self):
        cap = {
            "password": {
                "badpass_cap_map": {
                    "corp.test": {WEAK_ISSUE: {"score": 5}, "Other": {"score": 2}},
                    "lab.test": {LANMAN_ISSUE: {"score": 4}},
                    "global": {"MFA not enforced for all accounts": {"score": 5}},
                },
                "policy_cap_map": {"corp.test": {"policy": {"max_age": "x"}}},
            },
            "endpoint": {"kept": True},
        }
        scoped = password_scope.scope_password_cap(cap, False)
        self.assertEqual(
            scoped["password"]["badpass_cap_map"],
            {"corp.test": {"Other": {"score": 2}}, "global": {"MFA not enforced for all accounts": {"score": 5}}},
        )
        self.assertEqual(scoped["password"]["policy_cap_map"], cap["password"]["policy_cap_map"])
        self.assertIn(WEAK_ISSUE, cap["password"]["badpass_cap_map"]["corp.test"])
        self.assertIs(password_scope.scope_password_cap(cap, True), cap)


# --- CW-TA-04 ---------------------------------------------------------------

PSK_FLAGS = {"is_ca_model": True, "option_flags": {"wireless.walkthru": {"psk_crack": True}}}
CRACK_HEADER = "SSID,Capture,Method,Result,Tier\n"
CAPTURE_HEADER = "SSID,BSSID,Capture,Method,DisconnectsSent,CapturedAt,Note\n"


# The files are kept per facility (CA collection additions spec D.3): both for the one facility listed.
FACILITY_AREA = {"facilities": [{"name": "HQ"}]}


def psk_artifacts(crack_names, capture_text=None):
    artifacts = {}
    crack = CRACK_HEADER + "".join(f"{name},handshake,listen,Resisted,2\n" for name in crack_names)
    put(artifacts, wireless_extra.OPTION_ID, wireless_extra.PSK_CRACK, crack, scope="HQ")
    if capture_text is not None:
        put(artifacts, wireless_extra.OPTION_ID, wireless_extra.PSK_CAPTURE, capture_text, scope="HQ")
    return artifacts


class PskExclusionTests(SimpleTestCase):
    def excluded(self, crack_names, capture_text=None, context=None):
        artifacts = psk_artifacts(crack_names, capture_text)
        values = wireless_extra.derive_wireless_extra(dict(FACILITY_AREA), artifacts, context or PSK_FLAGS)
        return (
            [(network["ssid"], network["psk_disconnect_excluded"]) for network in values["psk_networks"]],
            values["warnings"],
        )

    def test_a_network_the_log_does_not_name_is_not_called_not_excluded(self):
        capture = CAPTURE_HEADER + "Clinic,aa:bb:cc:00:00:01,none,listen,0,,Client excluded\n"
        rows, warnings = self.excluded(["Clinic", "clinic", "Unknown"], capture)
        self.assertEqual(rows, [("Clinic", True), ("clinic", None), ("Unknown", None)])
        self.assertTrue(any("2 network(s)" in warning and "capture log" in warning for warning in warnings))

    def test_a_named_network_with_no_note_is_not_excluded(self):
        capture = CAPTURE_HEADER + "Clinic,aa:bb:cc:00:00:01,handshake,disconnect,3,,protected management frames\n"
        rows, warnings = self.excluded(["Clinic"], capture)
        self.assertEqual(rows, [("Clinic", False)])
        self.assertFalse(any("capture log" in warning for warning in warnings))

    def test_one_access_point_with_the_note_marks_its_network(self):
        capture = (
            CAPTURE_HEADER
            + "Clinic,aa:bb:cc:00:00:01,handshake,listen,0,,\n"
            + "Clinic,aa:bb:cc:00:00:02,none,listen,0,,no device seen; CLIENT   excluded\n"
        )
        self.assertEqual(self.excluded(["Clinic"], capture)[0], [("Clinic", True)])

    def test_no_log_and_an_empty_log_say_nothing_about_any_network(self):
        self.assertEqual(self.excluded(["Clinic"])[0], [("Clinic", None)])
        other = CAPTURE_HEADER + "Other,aa:bb:cc:00:00:09,none,listen,0,,client excluded\n"
        rows, warnings = self.excluded(["Clinic"], other)
        self.assertEqual(rows, [("Clinic", None)])
        self.assertTrue(any("1 network(s)" in warning for warning in warnings))

    def test_a_row_with_no_name_answers_for_no_network(self):
        capture = CAPTURE_HEADER + ",aa:bb:cc:00:00:01,none,listen,0,,client excluded\n"
        exclusions = wireless_extra.psk_capture_exclusions(psk_artifacts(["Clinic"], capture))
        self.assertEqual(exclusions, {})

    def test_names_are_matched_as_written(self):
        capture = CAPTURE_HEADER + "Clinic Staff,aa:bb:cc:00:00:01,none,listen,0,,client excluded\n"
        names = ["Clinic Staff", "Clinic  Staff", "CLINIC STAFF", "ClinicStaff"]
        rows, _warnings = self.excluded(names, capture)
        self.assertEqual([excluded for _name, excluded in rows], [True, None, None, None])

    def test_replacing_the_log_replaces_the_answers(self):
        first = CAPTURE_HEADER + "Clinic,aa:bb:cc:00:00:01,none,listen,0,,client excluded\n"
        artifacts = psk_artifacts(["Clinic"], first)
        put(
            artifacts,
            wireless_extra.OPTION_ID,
            wireless_extra.PSK_CAPTURE,
            CAPTURE_HEADER + "Clinic,aa:bb:cc:00:00:01,handshake,listen,0,,\n",
            scope="HQ",
        )
        values = wireless_extra.derive_wireless_extra(dict(FACILITY_AREA), artifacts, PSK_FLAGS)
        self.assertIs(values["psk_networks"][0]["psk_disconnect_excluded"], False)

    def test_out_of_scope_no_network_is_listed(self):
        capture = CAPTURE_HEADER + "Clinic,aa:bb:cc:00:00:01,none,listen,0,,client excluded\n"
        off = {"is_ca_model": True, "option_flags": {"wireless.walkthru": {"psk_crack": False}}}
        self.assertEqual(self.excluded(["Clinic"], capture, off)[0], [])


# --- CW-TA-05 ---------------------------------------------------------------


def exposure_rows(*addresses):
    rows = [{"IP": address, "Reason": "Management over cleartext", "Port": "443"} for address in addresses]
    return delimited(EXPOSURE_COLUMNS, rows)


class ManagementExposureTests(SimpleTestCase):
    def block(self, rows, exposure_text=None):
        artifacts = {}
        store(artifacts, vb.INVENTORY, inventory(*rows))
        if exposure_text is not None:
            store(artifacts, vb.EXPOSURE, exposure_text)
        area, _result = rebuild(artifacts, signed())
        return area["mgmt_plane"], area

    def exposed(self, rows, exposure_text=None):
        return [row["exposed"] for row in self.block(rows, exposure_text)[0]["rows"]]

    NO_ADDRESS = asset("", roles="Backup", Hostname="mgmt01", DomainJoined="No", KEVCount="0")

    def test_a_system_with_no_address_is_never_called_not_exposed(self):
        block, _area = self.block([self.NO_ADDRESS, asset("10.20.0.12")], exposure_rows("10.20.0.99"))
        self.assertEqual(
            block["rows"][0], {"system": "mgmt01", "roles": "Backup server", "exposed": None, "kev_count": 0}
        )
        self.assertEqual(block["rows"][1]["exposed"], "No")
        self.assertTrue(
            any("1 management system" in warning and "no IP address" in warning for warning in block["warnings"])
        )

    def test_a_match_is_yes_and_no_match_on_complete_evidence_is_no(self):
        rows = [asset("10.20.0.11"), asset("10.20.0.12")]
        self.assertEqual(self.exposed(rows, exposure("Management over cleartext")), ["Yes", "No"])
        # Addresses are compared without regard to case.
        mixed = [asset("FE80::1"), asset("10.20.0.12")]
        self.assertEqual(self.exposed(mixed, exposure_rows("fe80::1")), ["Yes", "No"])

    def test_with_no_exposure_file_nothing_is_said(self):
        self.assertEqual(self.exposed([asset("10.20.0.11"), self.NO_ADDRESS]), [None, None])

    def test_an_exposure_file_with_an_unnamed_row_supports_no_negative(self):
        rows = [asset("10.20.0.11"), asset("10.20.0.12")]
        block, _area = self.block(rows, exposure_rows("10.20.0.11", ""))
        self.assertEqual([row["exposed"] for row in block["rows"]], ["Yes", None])
        self.assertTrue(any("rows with no IP address" in warning for warning in block["warnings"]))

    def test_the_helper_does_not_join_on_the_name(self):
        confident = [{"system": "mgmt01", "address": "", "roles": {"Backup"}, "kev": None}]
        self.assertIsNone(vb._mgmt_report_rows(confident, {"mgmt01"}, True)[0]["exposed"])
        self.assertIsNone(vb._mgmt_exposure("10.0.0.1", None, True))
        self.assertEqual(vb._mgmt_exposure("10.0.0.1", set(), True), "No")
        self.assertIsNone(vb._mgmt_exposure("10.0.0.1", set(), False))

    def test_low_confidence_and_unrecognised_rows_stay_out_and_an_unchecked_count_stays_blank(self):
        rows = [
            asset("10.20.0.11", KEVCount="Not Checked"),
            asset("10.20.0.12", Confidence="low"),
            asset("10.20.0.13", roles="Mainframe"),
        ]
        block, _area = self.block(rows, exposure_rows("10.20.0.12"))
        self.assertEqual(
            block["rows"], [{"system": "10.20.0.11", "roles": "Hypervisor", "exposed": "No", "kev_count": None}]
        )
        self.assertEqual((block["rows_total"], block["rows_omitted"]), (1, 0))

    def test_the_table_is_capped_and_says_how_many_it_leaves_out(self):
        count = vb.MGMT_ROWS_MAX + 1
        rows = [asset(f"10.21.{index // 250}.{index % 250 + 1}", KEVCount="1") for index in range(count)]
        block, _area = self.block(rows)
        self.assertEqual(len(block["rows"]), vb.MGMT_ROWS_MAX)
        self.assertEqual((block["rows_total"], block["rows_omitted"]), (vb.MGMT_ROWS_MAX + 1, 1))
        # The counts behind the scores cover every system.
        self.assertEqual(block["kev_assets"], vb.MGMT_ROWS_MAX + 1)
        self.assertTrue(any("first 200 management systems of 201" in warning for warning in block["warnings"]))

    def test_changing_a_file_withdraws_the_sign_off_and_the_rows(self):
        artifacts = {}
        store(artifacts, vb.INVENTORY, inventory(asset("10.20.0.11")))
        area, _result = rebuild(artifacts, signed())
        self.assertEqual(len(area["mgmt_plane"]["rows"]), 1)
        store(artifacts, vb.EXPOSURE, exposure_rows("10.20.0.11"))
        area, _result = rebuild(artifacts, area)
        self.assertEqual(area["mgmt_plane"]["rows"], [])
        self.assertEqual((area["mgmt_plane"]["rows_total"], area["mgmt_plane"]["rows_omitted"]), (0, 0))


# --- CW-TA-06 ---------------------------------------------------------------


class VersionListTests(SimpleTestCase):
    def test_first_occurrence_order_and_case_blind_duplicates(self):
        labels = ["MySQL 5.5", "  mysql   5.5 ", "", None, "Oracle 11g", "MYSQL 5.5", "MSSQL 2008"]
        kept, more = database._unique(labels)
        self.assertEqual((kept, more), (["MySQL 5.5", "Oracle 11g", "MSSQL 2008"], False))

    def test_the_list_holds_fifty_and_says_when_there_are_more(self):
        for count, expected, more in ((0, 0, False), (49, 49, False), (50, 50, False), (51, 50, True)):
            with self.subTest(count=count):
                kept, cut = database._unique(f"Engine {index}" for index in range(count))
                self.assertEqual((len(kept), cut), (expected, more))
        # A repeat of a kept label after the fiftieth is not "more".
        labels = [f"Engine {index}" for index in range(50)] + ["engine 3"] * 20
        self.assertEqual(database._unique(labels)[1], False)

    def test_a_large_inventory_is_read_only_as_far_as_the_list_needs(self):
        read = []

        def rows():
            for index in range(100000):
                read.append(index)
                yield {"Engine": "mssql", "Version": f"build {index}", "EndOfSupport": "Yes"}

        with mock.patch.object(database, "upload_present", return_value=True), mock.patch.object(
            database, "upload_rows", side_effect=lambda *args, **kwargs: rows()
        ):
            versions, more = database.unsupported_version_list({}, {})
        self.assertEqual((len(versions), more), (database.VERSIONS_MAX, True))
        self.assertEqual(versions[0], "MSSQL build 0")
        self.assertEqual(len(read), database.VERSIONS_MAX + 1)

    def test_many_repeats_before_a_new_version_cost_one_pass(self):
        labels = ["MSSQL 2008"] * 50000 + ["MSSQL 2012"]
        self.assertEqual(database._unique(iter(labels)), (["MSSQL 2008", "MSSQL 2012"], False))

    def test_what_was_typed_still_wins_and_is_cut_the_same_way(self):
        typed = "\n".join(f"Typed {index}" for index in range(60))
        with mock.patch.object(database, "upload_rows") as rows:
            versions, more = database.unsupported_version_list({"unsupported_versions_typed": typed}, {})
        rows.assert_not_called()
        self.assertEqual((versions[0], len(versions), more), ("Typed 0", 50, True))
        self.assertEqual(database.unsupported_versions({"unsupported_versions_typed": "MySQL 5.5"}, {}), ["MySQL 5.5"])
