"""The third review of the template alignment work (2026-12-19), on commit ``efea37ca``.

Two of the findings outside the benchmark results were closed only for the
shape the second review named:

* CW-TA-02: the endpoint figures of an older project are held as one flat
  block, not one block per domain, and a wireless count at its top level was
  copied into the report data and the AI request in cloud mode.
* CW-TA-05: an IPv6 zone was lowercased with the address, so two links whose
  names differ only by case were one system.

Synthetic data only.
"""

# Standard Libraries
import copy
import json
from unittest import mock

# Django Imports
from django.test import SimpleTestCase, TestCase

# Ghostwriter Libraries
from ghostwriter.factories import ProjectFactory
from ghostwriter.modules.custom_serializers import ProjectSerializer
from ghostwriter.rolodex import views as rolodex_views
from ghostwriter.rolodex.models import Project
from ghostwriter.rolodex.scoring import endpoint_cloud
from ghostwriter.rolodex.scoring import virt_backup as vb
from ghostwriter.rolodex.tests.test_alignment_review import exposure_rows, scoped_project
from ghostwriter.rolodex.tests.test_alignment_round2 import (
    ENDPOINT_FILE,
    PROMPTS,
    bundle,
    endpoint_area,
    endpoint_evidence,
    names_with,
)
from ghostwriter.rolodex.tests.test_virt_backup_scoring import asset, inventory, rebuild, signed, store

# --- CW-TA-02 ---------------------------------------------------------------

# The figures as an older project holds them: one block, with the count at
# the top, in the summary and beside the workbook made from the file.
FLAT_METRICS = {
    "domain": "corp.test",
    "wifi_count": 13,
    "systems_ood": 2,
    "summary": {"wifi_count": 13, "systems_ood": 2, "total_computers": 40},
    "xlsx_base64": "c3ludGhldGlj",
    "xlsx_filename": "endpoint_data_corp-test.xlsx",
}


def flat_evidence():
    return {
        "endpoint": {
            "domains": [{"domain": "corp.test", "computers": [{"Computer": "PC-01", "ssids": ["Cafe-Free"]}]}],
            "metrics": copy.deepcopy(FLAT_METRICS),
        }
    }


def wifi_text(value):
    return json.dumps(value, default=str)


class FlatEndpointMetricsTests(SimpleTestCase):
    def test_the_review_case_leaves_no_count_at_any_level(self):
        metrics = {"wifi_count": 13, "summary": {"wifi_count": 13, "systems_ood": 2}, "xlsx_base64": "synthetic"}
        self.assertEqual(endpoint_cloud.scope_endpoint_metrics(metrics, False), {"summary": {"systems_ood": 2}})
        # Where the history was collected nothing is taken out, and the stored block is never changed.
        self.assertIs(endpoint_cloud.scope_endpoint_metrics(metrics, True), metrics)
        self.assertEqual(metrics["wifi_count"], 13)

    def test_the_flat_block_keeps_every_figure_that_is_not_a_wireless_one(self):
        scoped = endpoint_cloud.scope_endpoint_metrics(FLAT_METRICS, False)
        self.assertEqual(
            scoped, {"domain": "corp.test", "systems_ood": 2, "summary": {"systems_ood": 2, "total_computers": 40}}
        )

    def test_a_domain_is_a_block_whatever_it_is_called_and_is_never_dropped_for_its_name(self):
        entry = {"domain": "wifi.corp.test", "summary": {"wifi_count": 4, "systems_ood": 1}, "xlsx": "x"}
        metrics = {"wifi.corp.test": entry, "summary": dict(entry, domain="summary"), "ssid-lab": dict(entry)}
        scoped = endpoint_cloud.scope_endpoint_metrics(metrics, False)
        self.assertEqual(set(scoped), {"wifi.corp.test", "summary", "ssid-lab"})
        for block in scoped.values():
            self.assertEqual(block["summary"], {"systems_ood": 1})
            self.assertNotIn("xlsx", block)

    def test_every_name_a_wireless_figure_is_held_under_is_taken_out(self):
        block = {
            "open_wifi": 3,
            "wifi_risk_string": "High",
            "WiFi_Count": 2,
            "ssids": ["Cafe-Free"],
            "wifi_rows": [["PC-01", "Cafe-Free"]],
            "online_count": 38,
        }
        self.assertEqual(
            endpoint_cloud.scope_endpoint_metrics({"corp.test": block}, False), {"corp.test": {"online_count": 38}}
        )
        self.assertEqual(endpoint_cloud.scope_endpoint_metrics(block, False), {"online_count": 38})

    def test_the_networks_kept_with_each_computer_are_not_in_the_artifacts(self):
        scoped = endpoint_cloud.scope_endpoint_artifacts(flat_evidence(), False)
        self.assertEqual(
            scoped["endpoint"]["domains"], [{"domain": "corp.test", "computers": [{"Computer": "PC-01"}]}]
        )
        self.assertNotIn("Cafe-Free", wifi_text(scoped))
        self.assertNotIn("wifi_count", wifi_text(scoped))


class FlatEndpointHeldEvidenceTests(TestCase):
    """A saved project holding the older, flat figures, read the three ways a report reads them."""

    def seeded(self, mode="ad", evidence=None, project=None):
        project = project or scoped_project()
        project.workbook_data = {"endpoint": endpoint_area(mode)}
        project.data_artifacts = evidence if evidence is not None else flat_evidence()
        project.save()
        return Project.objects.get(pk=project.pk)

    def to_mode(self, project, mode):
        workbook = copy.deepcopy(project.workbook_data)
        workbook["endpoint"]["endpoint_mode"] = mode
        project.workbook_data = workbook
        project.save()
        return Project.objects.get(pk=project.pk)

    def prompt(self, project):
        return rolodex_views._build_ai_review_prompt(
            "endpoint", project, project.workbook_data, project.data_artifacts, prompt_texts=PROMPTS
        )

    def assert_nothing_wireless(self, project):
        data = ProjectSerializer(project).data
        held = data["data_artifacts"]["endpoint"]
        for text in (wifi_text(held), self.prompt(project)):
            self.assertNotIn("wifi_count", text)
            self.assertNotIn("Cafe-Free", text)
            self.assertNotIn("xlsx", text)
        self.assertEqual(held["metrics"]["summary"], {"systems_ood": 2, "total_computers": 40})
        self.assertIn('"systems_ood": 2', self.prompt(project))
        self.assertIn("was not collected", self.prompt(project))
        self.assertEqual(names_with(bundle(project), ENDPOINT_FILE), [])

    def test_flat_figures_in_cloud_mode_reach_no_report_no_request_and_no_bundle(self):
        project = self.to_mode(self.seeded(), "cloud")
        self.assert_nothing_wireless(project)
        # Nothing stored was changed by reading it.
        self.assertEqual(Project.objects.get(pk=project.pk).data_artifacts["endpoint"]["metrics"], FLAT_METRICS)

    def test_the_same_after_a_rebuild(self):
        project = self.to_mode(self.seeded(), "cloud")
        project.rebuild_data_artifacts()
        project.save()
        project = Project.objects.get(pk=project.pk)
        held = ProjectSerializer(project).data["data_artifacts"].get("endpoint") or {}
        self.assertNotIn("wifi_count", wifi_text(held))
        self.assertNotIn("Cafe-Free", wifi_text(held))
        self.assertNotIn("wifi_count", self.prompt(project))

    def test_back_in_active_directory_mode_the_same_held_figures_are_reported_again(self):
        project = self.seeded()
        self.assertIn('"wifi_count": 13', self.prompt(project))
        cloud = self.to_mode(project, "cloud")
        self.assertNotIn("wifi_count", self.prompt(cloud))
        back = self.to_mode(cloud, "ad")
        self.assertIn('"wifi_count": 13', self.prompt(back))
        held = ProjectSerializer(back).data["data_artifacts"]["endpoint"]
        self.assertEqual(held["metrics"]["wifi_count"], 13)
        self.assertEqual(held["domains"][0]["computers"][0]["ssids"], ["Cafe-Free"])

    def test_the_figures_held_per_domain_are_handled_as_before(self):
        project = self.to_mode(self.seeded(evidence=endpoint_evidence()), "cloud")
        metrics = ProjectSerializer(project).data["data_artifacts"]["endpoint"]["metrics"]["corp.test"]
        self.assertEqual(metrics["summary"], {"total_computers": 40, "online_count": 38, "systems_ood": 2})
        self.assertNotIn("xlsx_base64", metrics)

    def test_a_tier_project_reports_the_flat_figures(self):
        tier = self.seeded(mode=None, project=ProjectFactory())
        self.assertTrue(endpoint_cloud.project_wifi_assessed(tier))
        self.assertEqual(ProjectSerializer(tier).data["data_artifacts"]["endpoint"]["metrics"]["wifi_count"], 13)

    def test_no_mode_stored_takes_the_mode_of_the_scope(self):
        native = self.seeded(mode=None, project=scoped_project("Cloud-Native"))
        self.assertFalse(endpoint_cloud.project_wifi_assessed(native))
        self.assert_nothing_wireless(native)
        hybrid = self.seeded(mode=None)
        self.assertTrue(endpoint_cloud.project_wifi_assessed(hybrid))

    def test_a_scope_that_cannot_be_read_holds_the_figures_back_and_says_so_in_the_log(self):
        project = self.seeded(mode=None)
        with mock.patch.object(Project, "_ca_resolved", side_effect=RuntimeError("scope")), mock.patch.object(
            endpoint_cloud.logger, "warning"
        ) as warned:
            self.assertFalse(endpoint_cloud.project_wifi_assessed(project))
            scoped = endpoint_cloud.scope_endpoint_artifacts(project.data_artifacts, False)
        self.assertNotIn("wifi_count", wifi_text(scoped))
        self.assertTrue(warned.called)
        # The kind of failure only: nothing of the project's data is in the log line.
        self.assertNotIn("corp.test", wifi_text(warned.call_args.args))
        # A mode that is stored decides without the scope being read at all.
        stored = self.to_mode(project, "ad")
        with mock.patch.object(Project, "_ca_resolved", side_effect=RuntimeError("scope")):
            self.assertTrue(endpoint_cloud.project_wifi_assessed(stored))


# --- CW-TA-05 ---------------------------------------------------------------


class ZoneIdentityTests(SimpleTestCase):
    """Through the uploaded files and the signed-off derive, as the second review's tests are."""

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

    def test_two_links_whose_names_differ_by_case_are_two_systems(self):
        self.assertNotEqual(vb.canonical_address("fe80::1%ethA"), vb.canonical_address("fe80::1%etha"))
        self.assertEqual(self.exposed(["fe80::1%ethA", "fe80::1%etha"], exposure_rows("fe80::1%etha")), ["No", "Yes"])
        self.assertEqual(self.exposed(["fe80::1%ethA"], exposure_rows("fe80::1%etha")), ["No"])

    def test_one_address_written_two_ways_on_the_same_link_is_one_system(self):
        cases = (
            ("FE80::1%ethA", "fe80:0:0:0:0:0:0:1%ethA"),
            ("fe80:0000::0001%3", "FE80::1%3"),
            ("fe80::ABCD%Ethernet_2", "fe80::abcd%Ethernet_2"),
        )
        for inventory_address, exposure_address in cases:
            with self.subTest(inventory=inventory_address):
                self.assertEqual(self.exposed([inventory_address], exposure_rows(exposure_address)), ["Yes"])
        self.assertEqual(vb.canonical_address("FE80::1%ethA"), "fe80::1%ethA")

    def test_another_zone_and_no_zone_are_other_systems(self):
        answers = self.exposed(["fe80::1%eth1", "fe80::1", "fe80::1%eth0"], exposure_rows("fe80::1%eth0"))
        self.assertEqual(answers, ["No", "No", "Yes"])

    def test_a_zone_that_cannot_be_relied_on_is_matched_to_nothing(self):
        for unreadable in ("fe80::1%", "fe80::1%eth 0", "fe80::1%eth0%1", "fe80::1%é", "fe80::1%" + "a" * 65):
            with self.subTest(address=unreadable):
                self.assertIsNone(vb.canonical_address(unreadable))
                # Not "No": nothing could have matched it.
                self.assertEqual(self.exposed([unreadable], exposure_rows("fe80::1%eth0")), [None])

    def test_a_zone_on_an_address_that_names_an_ipv4_host_is_not_dropped_to_match(self):
        self.assertIsNone(vb.canonical_address("::ffff:10.20.0.5%eth0"))
        self.assertEqual(self.exposed(["::ffff:10.20.0.5%eth0"], exposure_rows("10.20.0.5")), [None])
        # Without a zone the two are still one host.
        self.assertEqual(self.exposed(["::ffff:10.20.0.5"], exposure_rows("10.20.0.5")), ["Yes"])

    def test_an_exposure_row_with_an_unreadable_zone_supports_no_negative(self):
        answers = self.exposed(["fe80::1%eth0", "fe80::2%eth0"], exposure_rows("fe80::1%eth0", "fe80::9%eth 9"))
        self.assertEqual(answers, ["Yes", None])
        complete = self.exposed(["fe80::1%eth0", "fe80::2%eth0"], exposure_rows("fe80::1%eth0"))
        self.assertEqual(complete, ["Yes", "No"])

    def test_the_count_of_exposed_systems_keeps_case_distinct_links_apart(self):
        block = self.block(
            [asset("fe80::1%ethA", Hostname="a"), asset("fe80::1%etha", Hostname="b")],
            exposure_rows("fe80::1%ethA", "fe80::1%etha", "FE80:0::1%ethA"),
        )
        self.assertEqual([row["exposed"] for row in block["rows"]], ["Yes", "Yes"])
        # Three rows, two systems: the same address on the same link written two ways is one.
        self.assertEqual((block["exposure_rows"], block["exposed_assets"]), (3, 2))
