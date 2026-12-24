"""Tests for one wireless survey per facility (CA collection additions spec, Part D).

Each facility on the Wireless card has its own survey workbook, whose four
counts stand in for what was typed on its row; the project's counts are the
sums over the facilities. Every value here is made up.
"""

# Standard Libraries
import io
import json

# Django Imports
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client, SimpleTestCase, TestCase
from django.urls import reverse

# 3rd Party Libraries
from openpyxl import Workbook

# Ghostwriter Libraries
from ghostwriter.factories import MgrFactory, ProjectFactory
from ghostwriter.reporting.supplemental_export import SupplementalDocumentBuilder
from ghostwriter.rolodex import ca_scope, option_cards, views
from ghostwriter.rolodex.models import Project, ProjectDataFile
from ghostwriter.rolodex.scoring import rule_inputs, wireless_extra
from ghostwriter.rolodex.scoring.context import build_scoring_context, option_flag
from ghostwriter.rolodex.scoring.facilities import (
    adopt_unscoped,
    facility_index,
    facility_key,
    legacy_scope,
    resolve_facility,
)
from ghostwriter.rolodex.tests.ca_helpers import apply_scope
from ghostwriter.rolodex.tests.test_ca_remediation import answers_for
from ghostwriter.rolodex.workbook import WIRELESS_DATA_REQUIREMENT_SLUG, scoping_option_selected

PASSWORD = "SuperNaturalReporting!"
COUNT_KEYS = ("open_count", "psk_count", "hidden_count", "rogue_count")


def survey_bytes(open_rows=1, psk_rows=2, hidden_rows=0, rogue_rows=3):
    """A survey workbook as process-wireless writes it, with that many access points per sheet."""

    workbook = Workbook()
    workbook.remove(workbook.active)
    rows = {"Client": 1, "Rogue": rogue_rows, "Open": open_rows, "PSKs": psk_rows, "Hidden": hidden_rows, "802.1x": 0}
    for name, count in rows.items():
        sheet = workbook.create_sheet(name)
        sheet.append(["SSID", "BSSID"])
        for index in range(count):
            sheet.append([f"Net-{name}-{index}", f"AA:BB:CC:00:00:{index:02X}"])
    output = io.BytesIO()
    workbook.save(output)
    return output.getvalue()


def context(answers=None, flags=None):
    return {
        "is_ca_model": True,
        "depth": "comprehensive",
        "is_express": False,
        "package_answers": answers or {},
        "option_flags": {"wireless.walkthru": dict({"rogue_validation": True}, **(flags or {}))},
    }


def derive(area, artifacts=None, answers=None):
    return wireless_extra.derive_wireless_extra(dict(area), artifacts or {}, context(answers))


def page_rows(project, rows):
    """Facility rows as the page posts them now (review CW-CC-04-R2).

    A row naming a facility the page drew carries that row's identity, as the
    page keeps it; any other posts null, as a row added on the page does. A
    row that sets ``row_id`` itself keeps it.
    """

    project.refresh_from_db()
    area = (project.workbook_data or {}).get("wireless")
    drawn = {
        facility_key(row.get("name")): row.get("row_id")
        for row in wireless_extra.adapt_stored_area(area).get("facilities") or []
    }
    posted = []
    for row in rows:
        known = drawn.get(facility_key(row.get("name")))
        posted.append(dict(row, row_id=row["row_id"] if "row_id" in row else known))
    return posted


def ca_project(facilities=1, wifi_sites=1):
    project = ProjectFactory()
    form = answers_for("Hybrid", "comprehensive", facilities=facilities, wifiSites=wifi_sites)
    apply_scope(project, {"form": form, "adjustments": {}})
    project.save()
    return Project.objects.get(pk=project.pk)


class FacilityKeyTests(SimpleTestCase):
    def test_names_that_give_one_storage_key_are_one_facility(self):
        self.assertEqual(facility_key("Main/Campus"), facility_key(" maincampus "))
        self.assertNotEqual(facility_key("Main Campus"), facility_key("MainCampus"))
        area = {"facilities": [{"name": "Main Campus"}, {"name": "North Clinic"}, "junk"]}
        self.assertEqual(facility_index(area), {"main campus": "Main Campus", "north clinic": "North Clinic"})
        self.assertEqual(resolve_facility(area, "  MAIN campus"), "Main Campus")
        self.assertIsNone(resolve_facility(area, "South"))

    def test_a_file_from_before_belongs_to_the_only_facility(self):
        self.assertEqual(legacy_scope({"facilities": [{"name": "HQ"}]}), "HQ")
        self.assertEqual(legacy_scope({"facilities": [{"name": "HQ"}, {"name": "Annex"}]}), "not stated")
        self.assertEqual(legacy_scope({}), "not stated")


class UniqueFacilityTests(SimpleTestCase):
    def normalize(self, rows):
        return option_cards.normalize_card_payload(
            wireless_extra.WIRELESS_WALKTHRU, {"facilities": rows}, {}, context()
        )

    def test_two_rows_of_one_facility_are_refused(self):
        for second in ("hq", " HQ ", "H/Q"):
            with self.subTest(second=second), self.assertRaises(option_cards.CardValueError) as raised:
                self.normalize([{"name": "HQ"}, {"name": second}])
            self.assertEqual(raised.exception.field, "facilities.name")
            self.assertEqual(raised.exception.status, 400)

    def test_a_row_needs_a_name_that_can_be_a_key(self):
        for name in ("", "!!!"):
            with self.subTest(name=name), self.assertRaises(option_cards.CardValueError):
                self.normalize([{"name": name, "address": "1 Example Way"}])

    def test_distinct_names_and_blank_rows_are_kept(self):
        values = self.normalize([{"name": "HQ", "open_count_typed": 2}, {}, {"name": "Annex"}])
        self.assertEqual([row["name"] for row in values["facilities"]], ["HQ", "Annex"])
        self.assertEqual(values["facilities"][0]["open_count_typed"], 2)


class FacilityValueTests(SimpleTestCase):
    def test_a_survey_stands_in_for_the_typed_counts_and_the_project_sums(self):
        area = {
            "open_count": 9,
            "facilities": [
                {"name": "HQ", "open_count_typed": 5, "psk_count_typed": 5, "hidden_count_typed": 5},
                {
                    "name": "Annex",
                    "open_count_typed": 1,
                    "psk_count_typed": 0,
                    "hidden_count_typed": 2,
                    "rogue_count_typed": 4,
                },
            ],
        }
        artifacts = {
            "wireless_survey": {
                "hq": {
                    "facility": "HQ",
                    "file_name": "hq.xlsx",
                    "open_count": 3,
                    "psk_count": 2,
                    "hidden_count": 0,
                    "rogue_count": 7,
                },
            }
        }
        values = derive(area, artifacts)
        hq, annex = values["facilities"]
        self.assertEqual([hq[key] for key in COUNT_KEYS], [3, 2, 0, 7])
        self.assertEqual(hq["open_count_typed"], 5)
        self.assertEqual(hq["survey_file"], "hq.xlsx")
        self.assertEqual([annex[key] for key in COUNT_KEYS], [1, 0, 2, 4])
        self.assertEqual(annex["survey_file"], "")
        self.assertEqual([values[key] for key in COUNT_KEYS], [4, 2, 2, 11])
        self.assertEqual(values["facility_counts_source"], "facilities")
        # What was typed for the project is kept, to come back when the workbooks go.
        self.assertEqual(values["open_count_typed"], 9)

    def test_a_sum_is_not_known_while_a_facility_lacks_its_count(self):
        area = {"facilities": [{"name": "HQ"}, {"name": "Annex", "open_count_typed": 1}]}
        artifacts = {
            "wireless_survey": {
                "hq": {"facility": "HQ", "open_count": 3, "psk_count": 2, "hidden_count": 0, "rogue_count": 1}
            }
        }
        values = derive(area, artifacts)
        self.assertEqual(values["open_count"], 4)
        self.assertIsNone(values["psk_count"])
        self.assertIsNone(values["rogue_count"])

    def test_the_typed_counts_come_back_when_the_last_workbook_goes(self):
        area = {
            "facility_counts_source": "facilities",
            "open_count": 4,
            "open_count_typed": 9,
            "psk_count_typed": None,
            "hidden_count_typed": 1,
            "rogue_count_typed": 2,
            "facilities": [{"name": "HQ"}],
        }
        values = derive(area)
        self.assertEqual([values[key] for key in COUNT_KEYS], [9, None, 1, 2])
        self.assertEqual(values["facility_counts_source"], "typed")

    def test_a_project_without_surveys_keeps_its_counts_as_they_are(self):
        values = derive({"open_count": 4, "facilities": [{"name": "HQ", "open_count": 2}]})
        for key in (*COUNT_KEYS, "facility_counts_source", "open_count_typed"):
            self.assertNotIn(key, values)
        self.assertEqual(values["facilities"][0]["open_count"], 2)

    def test_a_workbook_held_for_no_listed_facility_is_warned_about_and_not_counted(self):
        artifacts = {
            "wireless_survey": {
                "old name": {
                    "facility": "Old Name",
                    "open_count": 3,
                    "psk_count": 0,
                    "hidden_count": 0,
                    "rogue_count": 0,
                }
            }
        }
        values = derive({"facilities": [{"name": "HQ", "open_count_typed": 1}]}, artifacts)
        self.assertTrue(any("Old Name" in warning for warning in values["warnings"]))
        self.assertEqual(values["facilities"][0]["open_count"], 1)

    def test_the_addresses_answer_from_before_goes_to_every_facility_once(self):
        values = derive({"rogue_not_windows_dhcp": True, "facilities": [{"name": "HQ"}, {"name": "Annex"}]})
        self.assertEqual([row["rogue_not_windows_dhcp"] for row in values["facilities"]], [True, True])
        self.assertIs(values["rogue_not_windows_dhcp"], True)
        area = {
            "rogue_not_windows_dhcp": True,
            "facilities": [{"name": "HQ", "rogue_not_windows_dhcp": True}, {"name": "Annex"}],
        }
        values = derive(area)
        self.assertEqual([row["rogue_not_windows_dhcp"] for row in values["facilities"]], [True, False])
        self.assertIs(values["rogue_not_windows_dhcp"], False)


class PackageFacilityTests(SimpleTestCase):
    def test_the_package_fills_an_empty_list(self):
        answers = {"WLS-01": [{"name": "HQ", "address": "1 Example Way"}, {"name": "Annex", "address": ""}]}
        values = derive({}, answers=answers)
        self.assertEqual(
            [(row["name"], row["address"]) for row in values["facilities"]], [("HQ", "1 Example Way"), ("Annex", "")]
        )

    def test_the_package_leaves_a_typed_list_alone(self):
        values = derive({"facilities": [{"name": "Typed"}]}, answers={"WLS-01": [{"name": "HQ"}]})
        self.assertEqual([row["name"] for row in values["facilities"]], ["Typed"])

    def test_the_package_answer_is_kept_as_names_and_addresses_only(self):
        kept, left_out = ca_scope.clean_package_answers(
            {
                "WLS-01": [
                    "HQ",
                    {"facility": "Annex", "street_address": "2 Example Way", "secret": "x"},
                    {"name": "hq"},
                    {"name": "!!!"},
                    42,
                    {"name": "N" * 300},
                ],
                "XYZ-99": "dropped",
            }
        )
        self.assertEqual(left_out, 1)
        self.assertEqual(
            kept["WLS-01"],
            [
                {"name": "HQ", "address": ""},
                {"name": "Annex", "address": "2 Example Way"},
                {"name": "N" * ca_scope.FACILITY_NAME_MAX, "address": ""},
            ],
        )
        self.assertEqual(ca_scope.clean_package_answers({"WLS-01": "HQ"}), ({}, 1))


class MissingSurveyTests(SimpleTestCase):
    def test_each_facility_without_a_workbook_is_named(self):
        area = {"facilities": [{"name": "HQ"}, {"name": "Annex"}]}
        artifacts = {"wireless_survey": {"hq": {"facility": "HQ"}}}
        self.assertEqual(
            wireless_extra.facilities_without_survey(area, artifacts, True), ["Wireless Data file for Annex"]
        )
        self.assertEqual(
            wireless_extra.facilities_without_survey(area, {}, False),
            ["Wireless Data file for HQ", "Wireless Data file for Annex"],
        )

    def test_a_project_without_facilities_or_with_a_survey_from_before_needs_one_file(self):
        self.assertEqual(wireless_extra.facilities_without_survey({}, {}, False), ["Wireless Data file"])
        self.assertEqual(wireless_extra.facilities_without_survey({}, {}, True), [])
        self.assertEqual(wireless_extra.facilities_without_survey({"facilities": [{"name": "HQ"}]}, {}, True), [])

    def test_the_view_and_the_scoring_name_the_same_keys(self):
        self.assertEqual(views.WIRELESS_SURVEY_KEY, wireless_extra.SURVEY_KEY)
        self.assertEqual(views.WIRELESS_SURVEY_FILES_KEY, wireless_extra.SURVEY_FILES_KEY)
        self.assertEqual(
            set(views.WIRELESS_COUNTS_KEPT_FOR_SURVEYS),
            {f"{key}_typed" for key in COUNT_KEYS} | {wireless_extra.COUNTS_SOURCE_KEY},
        )


class FacilitySurveyViewTests(TestCase):
    """The survey workbooks on a real project: stored per facility, summed, replaced, removed and delivered."""

    @classmethod
    def setUpTestData(cls):
        cls.user = MgrFactory(password=PASSWORD)

    def setUp(self):
        self.client_auth = Client()
        self.assertTrue(self.client_auth.login(username=self.user.username, password=PASSWORD))
        self.project = ca_project(facilities=2, wifi_sites=2)
        self.url = reverse("rolodex:project_workbook_data_update", kwargs={"pk": self.project.pk})

    def post_json(self, payload):
        return self.client_auth.post(self.url, json.dumps(payload), content_type="application/json")

    def name_facilities(self, *rows):
        response = self.post_json({"areas": {"wireless": {"facilities": list(rows)}}})
        self.assertEqual(response.status_code, 200, response.content)

    def upload(self, facility, name="survey.xlsx", **counts):
        data = {"wireless_xlsx": SimpleUploadedFile(name, survey_bytes(**counts))}
        if facility is not None:
            data["facility"] = facility
        return self.client_auth.post(self.url, data)

    def wireless(self):
        self.project.refresh_from_db()
        return self.project.workbook_data.get("wireless") or {}

    def survey_files(self):
        return list(
            ProjectDataFile.objects.filter(project=self.project, requirement_slug=WIRELESS_DATA_REQUIREMENT_SLUG)
        )

    def test_the_wifi_sites_the_scope_names_reach_the_card(self):
        flag = option_flag(build_scoring_context(self.project, {}, {}), "wireless.walkthru", "wifi_sites")
        self.assertEqual(flag, 2)

    def test_two_facilities_keep_two_workbooks_and_the_project_sums_them(self):
        self.name_facilities({"name": "HQ"}, {"name": "Annex"})
        response = self.upload("hq", name="hq.xlsx", open_rows=1, psk_rows=2, hidden_rows=0, rogue_rows=3)
        self.assertEqual(response.status_code, 200, response.content)
        response = self.upload("Annex", name="annex.xlsx", open_rows=2, psk_rows=0, hidden_rows=1, rogue_rows=0)
        self.assertEqual(response.status_code, 200, response.content)
        self.assertIn("wireless_survey", response.json()["data_artifacts"])

        area = self.wireless()
        self.assertEqual([area[key] for key in COUNT_KEYS], [3, 2, 1, 3])
        self.assertEqual(area["facility_counts_source"], "facilities")
        self.assertEqual([row["survey_file"] for row in area["facilities"]], ["hq.xlsx", "annex.xlsx"])
        self.assertEqual(len(self.survey_files()), 2)
        self.assertEqual(self.project.data_artifacts["wireless_data_files"], {"HQ": "hq.xlsx", "Annex": "annex.xlsx"})
        self.assertEqual(self.project.data_artifacts["wireless_data_file_name"], "hq.xlsx")

        builder = SupplementalDocumentBuilder(self.project)
        names = [name for name, _content in builder.build() if "Wireless Findings" in name]
        client = builder.client_name
        self.assertEqual(
            names,
            [f"{client} Detailed Wireless Findings - HQ.xlsx", f"{client} Detailed Wireless Findings - Annex.xlsx"],
        )

        # A new workbook for one facility replaces that facility's only.
        annex_file = next(
            data_file for data_file in self.survey_files() if data_file.requirement_context.endswith("Annex")
        )
        response = self.upload("HQ", name="hq-2.xlsx", open_rows=0, psk_rows=1, hidden_rows=0, rogue_rows=0)
        self.assertEqual(response.status_code, 200, response.content)
        files = self.survey_files()
        self.assertEqual(len(files), 2)
        self.assertIn(annex_file.pk, [data_file.pk for data_file in files])
        self.assertEqual([self.wireless()[key] for key in COUNT_KEYS], [2, 1, 1, 0])

        # Removing one facility's workbook leaves the other's. HQ had no typed counts, so the project's sum is
        # empty (review CW-CC-04: typed counts are kept, see test_collection_remediation).
        response = self.post_json({"remove_wireless_walkthru": True, "facility": "HQ"})
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual([data_file.pk for data_file in self.survey_files()], [annex_file.pk])
        area = self.wireless()
        self.assertEqual(list(self.project.data_artifacts["wireless_survey"]), ["annex"])
        self.assertIsNone(area["open_count"])
        self.assertEqual(area["facilities"][1]["open_count"], 2)

        # Removing the walkthru removes every workbook and the counts they gave.
        response = self.post_json({"remove_wireless_walkthru": True})
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual(self.survey_files(), [])
        self.project.refresh_from_db()
        self.assertNotIn("wireless_survey", self.project.data_artifacts)
        self.assertNotIn("wireless_data_file_name", self.project.data_artifacts)
        area = self.wireless()
        self.assertNotIn("open_count_typed", area)
        self.assertEqual([row["survey_file"] for row in area["facilities"]], ["", ""])

    def test_one_facility_is_delivered_under_the_name_it_always_had(self):
        self.name_facilities({"name": "HQ", "address": "1 Example Way"})
        self.assertEqual(self.upload("HQ", name="hq.xlsx").status_code, 200)
        self.assertEqual([self.wireless()[key] for key in COUNT_KEYS], [1, 2, 0, 3])
        builder = SupplementalDocumentBuilder(self.project)
        names = [name for name, _content in builder.build() if "Wireless Findings" in name]
        self.assertEqual(names, [f"{builder.client_name} Detailed Wireless Findings.xlsx"])

    def test_a_workbook_for_no_listed_facility_is_refused_with_nothing_changed(self):
        self.name_facilities({"name": "HQ"})
        self.assertEqual(self.upload("HQ", name="hq.xlsx").status_code, 200)
        before = self.wireless()
        for facility, message in (
            ("", "Choose the facility"),
            (None, "Choose the facility"),
            ("South", "Add the facility"),
        ):
            with self.subTest(facility=facility):
                response = self.upload(facility, name="other.xlsx")
                self.assertEqual(response.status_code, 400)
                self.assertIn(message, response.json()["error"])
        self.assertEqual(len(self.survey_files()), 1)
        self.assertEqual(self.wireless(), before)

    def test_a_workbook_missing_a_sheet_is_refused_before_anything_is_stored(self):
        self.name_facilities({"name": "HQ"})
        workbook = Workbook()
        workbook.active.title = "Open"
        output = io.BytesIO()
        workbook.save(output)
        response = self.client_auth.post(
            self.url, {"wireless_xlsx": SimpleUploadedFile("bad.xlsx", output.getvalue()), "facility": "HQ"}
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("missing required worksheets", response.json()["error"])
        self.assertEqual(self.survey_files(), [])

    def test_two_facilities_of_one_name_are_refused_with_nothing_saved(self):
        self.name_facilities({"name": "HQ"})
        posted = page_rows(self.project, [{"name": "HQ"}, {"name": "hq"}])
        response = self.post_json({"areas": {"wireless": {"facilities": posted}}})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["field"], "facilities.name")
        self.assertEqual([row["name"] for row in self.wireless()["facilities"]], ["HQ"])

    def test_a_workbook_deleted_from_the_data_files_drops_its_counts(self):
        self.name_facilities({"name": "HQ", "open_count_typed": 6})
        self.assertEqual(self.upload("HQ", name="hq.xlsx").status_code, 200)
        self.assertEqual(self.wireless()["open_count"], 1)
        for data_file in self.survey_files():
            data_file.file.delete(save=False)
            data_file.delete()
        self.project.refresh_from_db()
        self.project.rebuild_data_artifacts(changed_file_ids=set())
        self.project.refresh_from_db()
        self.assertNotIn("wireless_survey", self.project.data_artifacts)
        self.assertEqual(self.wireless()["facilities"][0]["open_count"], 6)

    def test_a_tier_project_keeps_one_survey_as_before(self):
        project = ProjectFactory()
        url = reverse("rolodex:project_workbook_data_update", kwargs={"pk": project.pk})
        response = self.client_auth.post(url, {"wireless_xlsx": SimpleUploadedFile("w.xlsx", survey_bytes())})
        self.assertEqual(response.status_code, 200, response.content)
        project.refresh_from_db()
        self.assertEqual([project.workbook_data["wireless"][key] for key in COUNT_KEYS], [1, 2, 0, 3])
        self.assertNotIn("wireless_survey", project.data_artifacts)
        self.assertEqual(project.data_artifacts["wireless_data_file_name"], "w.xlsx")
        files = ProjectDataFile.objects.filter(project=project, requirement_slug=WIRELESS_DATA_REQUIREMENT_SLUG)
        self.assertEqual([data_file.requirement_context for data_file in files], ["wireless data"])


# ---------------------------------------------------------------------------
# D.3: the follow-on files per facility
# ---------------------------------------------------------------------------


def rogue(bssid, result, ssid="Lobby", reason="Strong signal; not client gear"):
    return {"BSSID": bssid, "SSID": ssid, "Result": result, "RogueReason": reason}


def client_gear(ssid):
    return rogue("AA:BB:CC:00:09:01", "Client equipment", ssid=ssid, reason="Unapproved SSID on client gear")


def psk(ssid, result="Resisted"):
    return {"SSID": ssid, "Capture": "handshake", "Method": "listen", "Result": result}


def flags(**changes):
    return dict({"rogue_validation": True, "psk_crack": True}, **changes)


def derive_files(area, rogue_files=None, crack=None, capture=None):
    artifacts = {}
    for spec, stored in (
        (wireless_extra.ROGUE_VALIDATION, rogue_files),
        (wireless_extra.PSK_CRACK, crack),
        (wireless_extra.PSK_CAPTURE, capture),
    ):
        if stored is not None:
            artifacts[spec.artifact_key] = stored
    # Every facility surveyed, its workbook giving the counts typed, so only what a test is about is warned of.
    artifacts["wireless_survey"] = {
        facility_key(row["name"]): {"facility": row["name"], **{key: row.get(f"{key}_typed") for key in COUNT_KEYS}}
        for row in area.get("facilities", [])
    }
    ctx = context(flags=flags())
    return wireless_extra.derive_wireless_extra(dict(area), artifacts, ctx)


TWO = {"facilities": [{"name": "HQ", "rogue_count_typed": 2}, {"name": "Annex", "rogue_count_typed": 1}]}


class RogueByFacilityTests(SimpleTestCase):
    def test_the_specs_are_kept_per_facility(self):
        for spec in wireless_extra.FACILITY_UPLOADS:
            self.assertEqual(spec.scope, "facility")

    def test_each_facility_is_validated_on_its_own_and_the_project_sums_them(self):
        files = {
            "HQ": [rogue("AA:BB:CC:00:00:01", "Confirmed"), rogue("AA:BB:CC:00:00:02", "Not found")],
            "Annex": [rogue("AA:BB:CC:00:00:03", "Probable"), client_gear("Staff-Test")],
        }
        values = derive_files(TWO, rogue_files=files)
        self.assertEqual(values["rogue_validation"], "performed")
        self.assertEqual([row["rogue_validation"] for row in values["facilities"]], ["performed", "performed"])
        self.assertEqual((values["rogue_confirmed"], values["rogue_probable"], values["rogue_not_found"]), (1, 1, 1))
        self.assertEqual(values["rogue_confirmed_rows"][0]["facility"], "HQ")
        self.assertEqual(values["rogue_probable_rows"][0]["facility"], "Annex")
        # An undeclared network names the facility whose file found it.
        self.assertEqual(values["undeclared_networks"], [{"name": "Staff-Test", "facility": "Annex"}])
        self.assertEqual(values["warnings"], [])

    def test_where_addresses_come_from_is_answered_per_facility(self):
        area = {
            "facilities": [
                {"name": "HQ", "rogue_count_typed": 2, "rogue_not_windows_dhcp": True},
                {"name": "Annex", "rogue_count_typed": 1},
            ]
        }
        files = {"HQ": [rogue("AA:BB:CC:00:00:01", "Confirmed")], "Annex": [rogue("AA:BB:CC:00:00:03", "Confirmed")]}
        values = derive_files(area, rogue_files=files)
        self.assertEqual([row["rogue_validation"] for row in values["facilities"]], ["not_possible", "performed"])
        self.assertEqual(values["rogue_validation"], "performed")
        self.assertEqual(values["rogue_confirmed"], 1)
        self.assertIs(values["rogue_not_windows_dhcp"], False)
        self.assertTrue(
            any(warning.startswith("HQ: The validation file holds validated rows") for warning in values["warnings"])
        )
        only_hq = derive_files(area, rogue_files={"HQ": files["HQ"]})
        self.assertEqual(only_hq["rogue_validation"], "not_possible")

    def test_a_facility_with_rogues_and_no_file_is_named_and_one_with_none_is_not(self):
        area = {"facilities": [{"name": "HQ", "rogue_count_typed": 2}, {"name": "Annex", "rogue_count_typed": 0}]}
        values = derive_files(area, rogue_files={"Annex": []})
        self.assertEqual(len(values["warnings"]), 1)
        self.assertTrue(values["warnings"][0].startswith("HQ: Rogue access point validation is in scope"))
        values = derive_files(area, rogue_files={"HQ": [rogue("AA:BB:CC:00:00:01", "Confirmed")]})
        self.assertEqual(values["warnings"], [])
        self.assertEqual([row["rogue_validation"] for row in values["facilities"]], ["performed", "not_performed"])

    def test_a_file_from_before_belongs_to_the_only_facility(self):
        area = {"facilities": [{"name": "HQ", "rogue_count_typed": 1}]}
        values = derive_files(area, rogue_files=[rogue("AA:BB:CC:00:00:01", "Confirmed"), client_gear("Staff-Test")])
        self.assertEqual(values["rogue_confirmed"], 1)
        self.assertEqual(values["rogue_confirmed_rows"][0]["facility"], "HQ")
        self.assertEqual(values["undeclared_networks"], [{"name": "Staff-Test", "facility": "HQ"}])
        self.assertEqual(values["warnings"], [])

    def test_a_file_from_before_with_two_facilities_is_counted_and_asked_for_again(self):
        values = derive_files(TWO, rogue_files=[rogue("AA:BB:CC:00:00:01", "Confirmed")])
        self.assertEqual(values["rogue_confirmed"], 1)
        self.assertIsNone(values["rogue_confirmed_rows"][0]["facility"])
        self.assertTrue(
            any("uploaded before files were kept per facility" in warning for warning in values["warnings"])
        )

    def test_a_renamed_facility_s_file_is_still_counted_and_named(self):
        files = {"Old Name": [rogue("AA:BB:CC:00:00:01", "Confirmed")], "HQ": [], "Annex": []}
        values = derive_files(TWO, rogue_files=files)
        self.assertEqual(values["rogue_confirmed"], 1)
        self.assertTrue(any("held for Old Name" in warning for warning in values["warnings"]))

    def test_a_raised_entry_raises_the_probable_row_of_its_facility(self):
        files = {"HQ": [rogue("AA:BB:CC:00:00:05", "Probable")], "Annex": [rogue("AA:BB:CC:00:00:05", "Probable")]}
        area = dict(
            TWO, rogue_raised=[{"bssid": "aa:bb:cc:00:00:05", "facility": "annex", "note": "Seen on the switch"}]
        )
        values = derive_files(area, rogue_files=files)
        self.assertEqual((values["rogue_confirmed"], values["rogue_probable"]), (1, 1))
        self.assertEqual(values["rogue_confirmed_rows"][0]["facility"], "Annex")
        area["rogue_raised"] = [{"bssid": "aa:bb:cc:00:00:05", "note": "Seen on the switch"}]
        values = derive_files(area, rogue_files=files)
        self.assertEqual((values["rogue_confirmed"], values["rogue_probable"]), (2, 0))
        area["rogue_raised"] = [{"bssid": "aa:bb:cc:00:00:05", "facility": "South", "note": "x"}]
        values = derive_files(area, rogue_files=files)
        self.assertTrue(any("at South is not a Probable row" in warning for warning in values["warnings"]))

    def test_a_project_without_facilities_reads_its_one_file_as_before(self):
        values = derive_files({}, rogue_files=[rogue("AA:BB:CC:00:00:01", "Confirmed"), client_gear("Staff-Test")])
        self.assertEqual(values["rogue_confirmed"], 1)
        self.assertIsNone(values["rogue_confirmed_rows"][0]["facility"])
        self.assertEqual(values["undeclared_networks"], [{"name": "Staff-Test", "facility": None}])


class PskByFacilityTests(SimpleTestCase):
    def test_a_key_recovered_at_two_facilities_is_one_key(self):
        crack = {"HQ": [psk("Clinic", "Recovered"), psk("Lab")], "Annex": [psk("Clinic", "Recovered")]}
        values = derive_files(TWO, crack=crack)
        self.assertEqual(values["psk_recovered_count"], 1)
        self.assertEqual([network["facility"] for network in values["psk_networks"]], ["HQ", "HQ", "Annex"])

    def test_each_facility_s_results_are_matched_to_its_own_capture_log(self):
        crack = {"HQ": [psk("Clinic")], "Annex": [psk("Clinic")]}
        capture = {"HQ": [{"SSID": "Clinic", "Capture": "none", "Method": "listen", "Note": "Client excluded"}]}
        values = derive_files(TWO, crack=crack, capture=capture)
        self.assertEqual([network["psk_disconnect_excluded"] for network in values["psk_networks"]], [True, None])

    def test_a_crack_file_from_before_with_no_facilities_is_read_as_before(self):
        values = derive_files({}, crack=[psk("Clinic", "Recovered")], capture=[{"SSID": "Clinic", "Note": ""}])
        self.assertEqual(values["psk_recovered_count"], 1)
        self.assertIs(values["psk_networks"][0]["psk_disconnect_excluded"], False)
        self.assertIsNone(values["psk_networks"][0]["facility"])


class AdoptUnscopedTests(SimpleTestCase):
    spec = wireless_extra.ROGUE_VALIDATION

    def test_a_file_from_before_and_its_record_move_under_the_facility(self):
        record = {"file_name": "x_Rogue-Validation.csv", "rows": 1}
        artifacts = {
            self.spec.artifact_key: [rogue("AA:BB:CC:00:00:01", "Confirmed")],
            "option_upload_files": {"wireless.walkthru": {"rogue_validation": record}},
        }
        self.assertTrue(adopt_unscoped(artifacts, "wireless.walkthru", self.spec, "HQ"))
        self.assertEqual(list(artifacts[self.spec.artifact_key]), ["HQ"])
        self.assertEqual(artifacts["option_upload_files"]["wireless.walkthru"]["rogue_validation"], {"HQ": record})
        # Already kept per facility: nothing moves.
        self.assertFalse(adopt_unscoped(artifacts, "wireless.walkthru", self.spec, "Annex"))
        self.assertEqual(list(artifacts[self.spec.artifact_key]), ["HQ"])


class FacilityFileViewTests(TestCase):
    """The follow-on files on a real project, through the option upload path."""

    @classmethod
    def setUpTestData(cls):
        cls.user = MgrFactory(password=PASSWORD)

    def setUp(self):
        self.client_auth = Client()
        self.assertTrue(self.client_auth.login(username=self.user.username, password=PASSWORD))
        self.project = ca_project(facilities=2, wifi_sites=2)
        self.url = reverse("rolodex:project_workbook_data_update", kwargs={"pk": self.project.pk})
        self.spec = wireless_extra.ROGUE_VALIDATION

    def post_json(self, payload):
        return self.client_auth.post(self.url, json.dumps(payload), content_type="application/json")

    def upload(self, facility, text=None):
        text = text or "BSSID,SSID,Result\nAA:BB:CC:00:00:01,Lobby,Confirmed\n"
        data = {
            "option_upload": SimpleUploadedFile("x_Rogue-Validation.csv", text.encode(), content_type="text/csv"),
            "option": "wireless.walkthru",
            "upload_key": "rogue_validation",
            "scope": facility,
        }
        return self.client_auth.post(self.url, data)

    def stored(self):
        self.project.refresh_from_db()
        return self.project.data_artifacts.get(self.spec.artifact_key)

    def old_file(self):
        artifacts = dict(self.project.data_artifacts or {})
        artifacts[self.spec.artifact_key] = [{"BSSID": "AA:BB:CC:00:00:09", "SSID": "Old", "Result": "Confirmed"}]
        artifacts["option_upload_files"] = {
            "wireless.walkthru": {"rogue_validation": {"file_name": "old.csv", "rows": 1}}
        }
        Project.objects.filter(pk=self.project.pk).update(data_artifacts=artifacts)

    def flag_on(self):
        return option_flag(build_scoring_context(self.project, {}, {}), "wireless.walkthru", "rogue_validation")

    def test_a_file_is_kept_for_a_listed_facility_only(self):
        if not self.flag_on():
            self.skipTest("rogue validation is not in this scope")
        self.post_json({"areas": {"wireless": {"facilities": [{"name": "HQ"}, {"name": "Annex"}]}}})
        response = self.upload("South")
        self.assertEqual(response.status_code, 400)
        self.assertIn("Add the facility", response.json()["error"])
        self.assertIsNone(self.stored())
        self.assertEqual(self.upload("hq").status_code, 200)
        self.assertEqual(list(self.stored()), ["HQ"])

    def test_an_upload_for_the_only_facility_replaces_a_file_from_before(self):
        if not self.flag_on():
            self.skipTest("rogue validation is not in this scope")
        self.post_json({"areas": {"wireless": {"facilities": [{"name": "HQ"}]}}})
        self.old_file()
        response = self.upload("HQ")
        self.assertEqual(response.status_code, 200, response.content)
        stored = self.stored()
        self.assertEqual(list(stored), ["HQ"])
        self.assertEqual(stored["HQ"][0]["SSID"], "Lobby")
        record = self.project.data_artifacts["option_upload_files"]["wireless.walkthru"]["rogue_validation"]
        self.assertEqual(list(record), ["HQ"])

    def test_a_file_from_before_can_be_removed_with_two_facilities(self):
        if not self.flag_on():
            self.skipTest("rogue validation is not in this scope")
        self.post_json({"areas": {"wireless": {"facilities": [{"name": "HQ"}, {"name": "Annex"}]}}})
        self.old_file()
        response = self.post_json(
            {"remove_option_upload": {"option": "wireless.walkthru", "upload_key": "rogue_validation"}}
        )
        self.assertEqual(response.status_code, 200, response.content)
        self.assertIsNone(self.stored())
        record = (self.project.data_artifacts.get("option_upload_files") or {}).get("wireless.walkthru") or {}
        self.assertNotIn("rogue_validation", record)


# ---------------------------------------------------------------------------
# D.4 and D.5: segmentation per facility, and what the evidence still lacks
# ---------------------------------------------------------------------------


class SegmentationByFacilityTests(SimpleTestCase):
    def derive(self, area):
        return rule_inputs.derive_segmentation(dict(area), {}, context())

    def test_the_project_reach_is_the_most_severe_any_facility_records(self):
        area = {
            "segmentation_reach": "isolated",
            "facilities": [{"name": "HQ"}, {"name": "Annex"}],
            "segmentation_facilities": [
                {"facility": "HQ", "reach": "management", "reached": "Switch web page"},
                {"facility": "annex", "reach": "internal", "reached": "File server"},
                {"facility": "HQ", "reach": "not a reach"},
            ],
        }
        values = self.derive(area)
        self.assertEqual(values["segmentation_reach"], "internal")
        self.assertEqual(values["segmentation_reach_typed"], "isolated")
        self.assertEqual(values["segmentation_source"], "facilities")
        self.assertEqual(values["segmentation_warnings"], [])
        self.assertEqual(rule_inputs.wireless_segmentation_inputs(values, {}, context()), {"reach": "internal"})

    def test_what_was_typed_comes_back_when_the_list_is_emptied(self):
        area = {
            "segmentation_source": "facilities",
            "segmentation_reach": "internal",
            "segmentation_reach_typed": "isolated",
        }
        values = self.derive(area)
        self.assertEqual((values["segmentation_reach"], values["segmentation_source"]), ("isolated", "typed"))

    def test_a_result_for_an_unlisted_facility_is_warned_about_and_counted(self):
        area = {
            "facilities": [{"name": "HQ"}],
            "segmentation_facilities": [{"facility": "South", "reach": "dc_or_database"}],
        }
        values = self.derive(area)
        self.assertEqual(values["segmentation_reach"], "dc_or_database")
        self.assertIn("South", values["segmentation_warnings"][0])

    def test_the_card_lists_a_result_per_facility(self):
        listed = next(section for section in rule_inputs.SEGMENTATION_CARD["sections"] if section["type"] == "list")
        self.assertEqual([field["path"] for field in listed["fields"]], ["facility", "reach", "reached"])
        shown = [section for section in rule_inputs.SEGMENTATION_CARD["sections"] if section["type"] == "fields"]
        self.assertEqual(
            [(section["show_if"], section["fields"][0].get("readonly", False)) for section in shown],
            [
                ({"path": "segmentation_source", "equals": "facilities"}, True),
                ({"path": "segmentation_source", "not_equals": "facilities"}, False),
            ],
        )


class CompletenessWarningTests(SimpleTestCase):
    def derive(self, area, artifacts=None, depth="comprehensive", segmentation=False, **flag_values):
        ctx = context(flags=dict({"psk_crack": True}, **flag_values))
        ctx["is_express"] = depth == "express"
        ctx["scoping"] = {"wireless": {"selected": True, "walkthru": True, "segmentation": segmentation}}
        return wireless_extra.derive_wireless_extra(dict(area), artifacts or {}, ctx)["warnings"]

    def test_fewer_facilities_than_the_scope_names(self):
        warnings = self.derive({"facilities": [{"name": "HQ"}]}, wifi_sites=3)
        self.assertTrue(any("names 3 facilities" in warning and "holds 1" in warning for warning in warnings))
        self.assertIn(
            "The scope names 1 facility with wireless to survey, and the facility list holds 0. "
            "Add the missing facility.",
            self.derive({}, wifi_sites=1),
        )
        enough = self.derive({"facilities": [{"name": "HQ"}, {"name": "Annex"}]}, wifi_sites=2)
        self.assertFalse(any("facilities with wireless" in warning for warning in enough))

    def test_a_facility_without_a_survey_is_named(self):
        artifacts = {"wireless_survey": {"hq": {"facility": "HQ", "open_count": 0, "psk_count": 0}}}
        warnings = self.derive({"facilities": [{"name": "HQ"}, {"name": "Annex"}]}, artifacts)
        self.assertIn("No survey workbook is held for: Annex.", warnings)

    def test_pre_shared_key_networks_without_cracking_results(self):
        artifacts = {
            "wireless_survey": {
                "hq": {"facility": "HQ", "psk_count": 2, "open_count": 0},
                "annex": {"facility": "Annex", "psk_count": 1, "open_count": 0},
            },
            wireless_extra.PSK_CRACK.artifact_key: {"HQ": [psk("Clinic")]},
        }
        area = {"facilities": [{"name": "HQ"}, {"name": "Annex"}]}
        warnings = self.derive(area, artifacts)
        self.assertTrue(any(warning.endswith("no cracking results are held for: Annex.") for warning in warnings))
        self.assertFalse(
            any("cracking results are held" in warning for warning in self.derive(area, artifacts, depth="express"))
        )

    def test_open_networks_without_a_segmentation_result(self):
        artifacts = {"wireless_survey": {"hq": {"facility": "HQ", "open_count": 2, "psk_count": 0}}}
        area = {"facilities": [{"name": "HQ"}]}
        self.assertTrue(
            any("segmentation result" in warning for warning in self.derive(area, artifacts, segmentation=True))
        )
        self.assertFalse(any("segmentation result" in warning for warning in self.derive(area, artifacts)))
        area["segmentation_facilities"] = [{"facility": "hq", "reach": "isolated"}]
        self.assertFalse(
            any("segmentation result" in warning for warning in self.derive(area, artifacts, segmentation=True))
        )


class SegmentationViewTests(TestCase):
    """Segmentation results typed per facility on a real project, and the typed value kept for later."""

    @classmethod
    def setUpTestData(cls):
        cls.user = MgrFactory(password=PASSWORD)

    def setUp(self):
        self.client_auth = Client()
        self.assertTrue(self.client_auth.login(username=self.user.username, password=PASSWORD))
        self.project = ca_project(facilities=2, wifi_sites=2)
        self.url = reverse("rolodex:project_workbook_data_update", kwargs={"pk": self.project.pk})

    def post_json(self, payload):
        response = self.client_auth.post(self.url, json.dumps(payload), content_type="application/json")
        self.assertEqual(response.status_code, 200, response.content)
        return response.json()["workbook_data"]["wireless"]

    def test_the_worst_facility_decides_and_the_typed_value_comes_back(self):
        scoping = build_scoring_context(self.project, {}, {})["scoping"]
        if not scoping_option_selected(scoping, "wireless", "segmentation"):
            self.skipTest("guest network segmentation is not in this scope")
        facilities = [{"name": "HQ"}, {"name": "Annex"}]
        area = self.post_json({"areas": {"wireless": {"facilities": facilities, "segmentation_reach": "isolated"}}})
        self.assertEqual((area["segmentation_reach"], area["segmentation_source"]), ("isolated", "typed"))
        results = [
            {"facility": "HQ", "reach": "management", "reached": "Switch web page"},
            {"facility": "Annex", "reach": "dc_or_database", "reached": "A domain controller"},
        ]
        facilities = page_rows(self.project, facilities)
        area = self.post_json({"areas": {"wireless": {"facilities": facilities, "segmentation_facilities": results}}})
        self.assertEqual((area["segmentation_reach"], area["segmentation_source"]), ("dc_or_database", "facilities"))
        self.assertEqual(area["segmentation_reach_typed"], "isolated")
        self.assertEqual([row["facility"] for row in area["segmentation_facilities"]], ["HQ", "Annex"])
        area = self.post_json({"areas": {"wireless": {"facilities": facilities, "segmentation_facilities": []}}})
        self.assertEqual((area["segmentation_reach"], area["segmentation_source"]), ("isolated", "typed"))
