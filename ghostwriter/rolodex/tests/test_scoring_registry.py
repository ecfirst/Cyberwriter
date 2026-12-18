"""Tests for the option scorer registry, the option upload path and option cards.

They run against a stand-in definition so they do not depend on what any
real option's scorer does.
"""

# Standard Libraries
import json
from contextlib import contextmanager
from decimal import Decimal

# Django Imports
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client, SimpleTestCase, TestCase
from django.urls import reverse

# Ghostwriter Libraries
from ghostwriter.factories import MgrFactory, ProjectFactory
from ghostwriter.modules.reportwriter.cap_rows import collect_cap_rows
from ghostwriter.rolodex import option_cards, option_uploads
from ghostwriter.rolodex.models import Project
from ghostwriter.rolodex.scoring import registry
from ghostwriter.rolodex.scoring.common import finalize
from ghostwriter.rolodex.scoring.overrides import OverrideError, coerce_override, read_override_payload
from ghostwriter.rolodex.scoring.types import OptionDefinition, UploadSpec
from ghostwriter.rolodex.tests.ca_helpers import apply_scope
from ghostwriter.rolodex.tests.test_ca_remediation import answers_for

PASSWORD = "SuperNaturalReporting!"

INVENTORY = UploadSpec(
    key="inventory",
    label="Inventory",
    artifact_key="standin_rows",
    required_headers=("Host", "Share"),
    optional_headers=("Note",),
    required=True,
)
DEEP = UploadSpec(
    key="deep",
    label="Deep review",
    artifact_key="standin_findings",
    required_headers=("Host",),
    comprehensive_only=True,
)
PER_SITE = UploadSpec(
    key="per_site",
    label="Per site",
    artifact_key="standin_sites",
    artifact_subkey="selection",
    required_headers=("IP",),
    scope="site",
)


def _derive(area, artifacts, context):
    rows = option_uploads.upload_rows(artifacts, INVENTORY)
    return {
        "row_count": len(rows) if option_uploads.upload_present(artifacts, INVENTORY) else None,
        "open_count": sum(1 for row in rows if row.get("Note") == "open"),
    }


def _score(area, artifacts, context):
    if area.get("row_count") is None:
        return finalize({"open_shares": None, "extra": None}, area)
    open_count = area.get("open_count") or 0
    return finalize(
        {"open_shares": 5 if open_count else 1, "extra": None},
        area,
        {"open_shares": f"{open_count} open share(s)."},
    )


def _cap(area, result, artifacts, context):
    return ["Stand-in issue"] if (area.get("open_count") or 0) > 0 else []


CARD = {
    "sections": [
        {"type": "uploads", "title": "Files"},
        {"type": "metrics", "title": "Found", "items": [{"path": "row_count", "label": "Rows"}]},
        {
            "type": "fields",
            "title": "Typed",
            "fields": [
                {"path": "block.count", "label": "Count", "type": "number"},
                {"path": "block.note", "label": "Note", "type": "text"},
                {"path": "block.outcome", "label": "Outcome", "type": "select", "choices": ["Meets", "Not sure"]},
                {"path": "block.when", "label": "When", "type": "date"},
                {"path": "block.signed", "label": "Signed", "type": "checkbox"},
                {"path": "deep_note", "label": "Deep", "type": "text", "comprehensive_only": True},
            ],
        },
        {
            "type": "list",
            "title": "Instances",
            "path": "instances",
            "fields": [
                {"path": "engine", "label": "Engine", "type": "text"},
                {"path": "passed", "label": "Pass", "type": "number"},
            ],
        },
        {"type": "scores", "title": "Scores"},
    ]
}


def standin(area="internal", option="shares", **changes):
    values = dict(
        area=area,
        option=option,
        workbook_key="standin",
        label="Stand-in",
        uploads=(INVENTORY, DEEP, PER_SITE),
        card=CARD,
        metric_keys=("open_shares", "extra"),
        metric_labels={"open_shares": "Open shares", "extra": "Extra"},
        derive=_derive,
        score=_score,
        cap=_cap,
        cap_section="standin",
        cap_defaults={"Stand-in issue": {"recommendation": "Close it.", "score": 7}},
    )
    values.update(changes)
    return OptionDefinition(**values)


@contextmanager
def registered(*definitions):
    """Register ``definitions`` for the length of a test, then put back what was there."""

    saved_definitions = registry.OPTION_DEFINITIONS.copy()
    saved_scorers = dict(registry.OPTION_SCORERS)
    registry.OPTION_DEFINITIONS.clear()
    registry.OPTION_SCORERS.clear()
    for definition in definitions:
        registry.register(definition)
    try:
        yield
    finally:
        registry.OPTION_DEFINITIONS.clear()
        registry.OPTION_DEFINITIONS.update(saved_definitions)
        registry.OPTION_SCORERS.clear()
        registry.OPTION_SCORERS.update(saved_scorers)


def ca_project(preset="Hybrid", depth="comprehensive"):
    project = ProjectFactory()
    apply_scope(project, {"form": answers_for(preset, depth), "adjustments": {}})
    project.save()
    return Project.objects.get(pk=project.pk)


def csv_file(text, name="rows.csv", encoding="utf-8"):
    return SimpleUploadedFile(name, text.encode(encoding), content_type="text/csv")


class OptionUploadParsingTests(SimpleTestCase):
    def test_missing_required_column_is_named(self):
        with self.assertRaises(option_uploads.UploadError) as raised:
            option_uploads.read_upload(csv_file("Host,Other\na,b\n"), INVENTORY)
        self.assertIn("Share", str(raised.exception))
        self.assertNotIn("Host,", str(raised.exception))

    def test_headers_match_without_regard_to_case_and_unlisted_columns_are_dropped(self):
        parsed = option_uploads.read_upload(
            csv_file(" host ,SHARE,note,Secret\nfs1,Data,open,hunter2\n"), INVENTORY
        )
        self.assertEqual(parsed["rows"], [{"Host": "fs1", "Share": "Data", "Note": "open"}])

    def test_utf16_tab_separated_file_is_read(self):
        parsed = option_uploads.read_upload(
            csv_file("Host\tShare\nfs1\tData\n", encoding="utf-16"), INVENTORY
        )
        self.assertEqual(parsed["rows"], [{"Host": "fs1", "Share": "Data"}])

    def test_quoted_tsv_keeps_multi_line_cells_and_marks_short_rows(self):
        spec = UploadSpec(
            key="audit",
            label="Audit",
            artifact_key="a",
            required_headers=("ID", "Status"),
            optional_headers=("Details",),
            fmt="quoted-tsv",
        )
        text = 'ID\tStatus\tDetails\nA-1\tFail\t"line one\nline two"\nA-2\tPass\nA-3\tPass\tok\n'
        parsed = option_uploads.read_upload(csv_file(text), spec)
        self.assertEqual(parsed["rows"][0]["Details"], "line one\nline two")
        self.assertEqual(parsed["rows"][1], {"ID": "A-2", "Status": "Pass", "Details": "", "_unparsed": "1"})
        self.assertEqual(parsed["unparsed"], 1)
        self.assertEqual(len(parsed["rows"]), 3)

    def test_banner_lines_are_skipped(self):
        spec = UploadSpec(
            key="b", label="B", artifact_key="b", required_headers=("Host",), skip_line_prefixes=("#",)
        )
        parsed = option_uploads.read_upload(csv_file("# snapshot only\n\nHost\nesx1\n"), spec)
        self.assertEqual(parsed["rows"], [{"Host": "esx1"}])

    def test_scoped_rows_are_kept_per_scope_and_removed_one_at_a_time(self):
        artifacts = {}
        for site in ("HQ", "Clinic"):
            option_uploads.store_upload(
                artifacts, "internal.shares", PER_SITE, {"rows": [{"IP": site}]}, file_name=f"{site}.csv", scope=site
            )
        self.assertEqual(
            sorted(row["_scope"] for row in option_uploads.upload_rows(artifacts, PER_SITE)), ["Clinic", "HQ"]
        )
        self.assertTrue(option_uploads.remove_upload(artifacts, "internal.shares", PER_SITE, scope="HQ"))
        self.assertEqual(list(artifacts["standin_sites"]["selection"]), ["Clinic"])
        self.assertEqual(
            list(artifacts[option_uploads.OPTION_UPLOAD_FILES_KEY]["internal.shares"]["per_site"]), ["Clinic"]
        )
        self.assertTrue(option_uploads.remove_upload(artifacts, "internal.shares", PER_SITE, scope="Clinic"))
        self.assertEqual(artifacts, {})

    def test_scope_names_are_reduced_to_safe_characters(self):
        self.assertEqual(option_uploads.clean_scope(" HQ <script> "), "HQ script")


class OverrideTests(SimpleTestCase):
    def test_only_whole_scores_from_one_to_six_are_overrides(self):
        self.assertEqual(coerce_override("4"), 4)
        for value in (True, 0, 7, 2.5, "x", None, ""):
            self.assertIsNone(coerce_override(value))

    def test_override_wins_and_a_metric_not_assessed_is_left_out(self):
        result = finalize({"a": 2, "b": None, "c": 5}, {"a_score_override": 6})
        self.assertEqual(result.metric_scores, {"a": 6, "b": None, "c": 5})
        self.assertEqual(result.not_assessed, ["b"])
        self.assertEqual(result.aggregate, 6.0)

    def test_nothing_assessed_gives_no_score(self):
        self.assertIsNone(finalize({"a": None}, {}).aggregate)

    def test_override_is_stamped_when_it_changes_and_cleared_with_its_note(self):
        user = type("U", (), {"get_username": lambda self: "analyst"})()
        first = read_override_payload(
            ("a",), {"a_score_override": 4, "a_score_override_note": "seen on site"}, {}, user
        )
        self.assertEqual(first["a_score_override"], 4)
        self.assertEqual(first["a_score_override_by"], "analyst")
        self.assertTrue(first["a_score_override_at"])
        again = read_override_payload(
            ("a",), {"a_score_override": 4, "a_score_override_note": "seen on site"}, first, None
        )
        self.assertEqual(again["a_score_override_by"], "analyst")
        self.assertEqual(again["a_score_override_at"], first["a_score_override_at"])
        self.assertNotIn("score_override_history", again, "an unchanged override adds nothing to the history")
        cleared = read_override_payload(("a",), {"a_score_override": None}, first, user)
        history = cleared.pop("score_override_history")
        self.assertEqual(
            cleared,
            {
                "a_score_override": None,
                "a_score_override_note": None,
                "a_score_override_by": None,
                "a_score_override_at": None,
            },
        )
        self.assertEqual([(entry["action"], entry["from"], entry["to"]) for entry in history], [
            ("set", None, 4),
            ("reset", 4, None),
        ])


class OptionCardTests(TestCase):
    def test_tier_project_has_no_option_cards(self):
        with registered(standin()):
            self.assertEqual(option_cards.build_option_cards(ProjectFactory()), {})

    def test_card_leaves_out_what_the_depth_does_not_include(self):
        with registered(standin()):
            express = option_cards.build_option_cards(ca_project(depth="express"))["internal.shares"]
            full = option_cards.build_option_cards(ca_project())["internal.shares"]
        self.assertEqual([upload["key"] for upload in express["uploads"]], ["inventory", "per_site"])
        self.assertEqual([upload["key"] for upload in full["uploads"]], ["inventory", "deep", "per_site"])
        express_paths = [field["path"] for field in express["sections"][2]["fields"]]
        self.assertNotIn("deep_note", express_paths)
        self.assertIn("deep_note", [field["path"] for field in full["sections"][2]["fields"]])
        self.assertTrue(full["scored"])

    def test_posted_values_are_checked_against_the_card(self):
        project = ca_project(depth="express")
        payload = {
            "block": {
                "count": "12",
                "note": "  two  ",
                "outcome": "Invented",
                "when": "2026-13-40",
                "signed": True,
                "unknown": "x",
            },
            "deep_note": "not on an Express",
            "row_count": 99,
            "instances": [{"engine": "PostgreSQL", "passed": 40, "junk": 1}, {"engine": "", "passed": None}, "x"],
            "open_shares_score_override": 3,
            "open_shares_score_override_note": "confirmed",
            "extra_score_override": None,
        }
        with registered(standin()):
            values = option_cards.normalize_option_area_payload(project, "standin", payload, {}, None)
            # A score outside 1 to 6 is refused, not read as "no override".
            with self.assertRaises(OverrideError):
                option_cards.normalize_option_area_payload(
                    project, "standin", {"extra_score_override": 9, "extra_score_override_note": "x"}, {}, None
                )
        self.assertEqual(
            values["block"], {"count": 12, "note": "two", "outcome": None, "when": None, "signed": True}
        )
        self.assertNotIn("deep_note", values)
        self.assertNotIn("row_count", values)
        self.assertEqual(values["instances"], [{"engine": "PostgreSQL", "passed": 40}])
        self.assertEqual(values["open_shares_score_override"], 3)
        self.assertEqual(values["open_shares_score_override_note"], "confirmed")
        self.assertIsNone(values["extra_score_override"])


class OptionUploadViewTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = MgrFactory(password=PASSWORD)

    def setUp(self):
        self.client_auth = Client()
        self.assertTrue(self.client_auth.login(username=self.user.username, password=PASSWORD))
        self.project = ca_project()
        self.url = reverse("rolodex:project_workbook_data_update", kwargs={"pk": self.project.pk})

    def upload(self, text, key="inventory", option="internal.shares", url=None, **extra):
        data = {"option_upload": csv_file(text), "option": option, "upload_key": key}
        data.update(extra)
        return self.client_auth.post(url or self.url, data)

    def post_json(self, payload, url=None):
        return self.client_auth.post(url or self.url, json.dumps(payload), content_type="application/json")

    def grade(self, area="internal", option="shares"):
        self.project.refresh_from_db()
        return self.project.workbook_data["external_internal_grades"][area][option]

    def test_upload_is_stored_scored_and_kept_from_the_page(self):
        with registered(standin()):
            response = self.upload("Host,Share,Note\nfs1,Data,open\nfs2,Apps,\n")
        self.assertEqual(response.status_code, 200, response.content)
        body = response.json()
        self.assertNotIn("standin_rows", body["data_artifacts"])
        meta = body["data_artifacts"]["option_upload_files"]["internal.shares"]["inventory"]
        self.assertEqual((meta["file_name"], meta["rows"], meta["uploaded_by"]), ("rows.csv", 2, self.user.username))
        self.assertEqual(body["workbook_data"]["standin"]["row_count"], 2)

        self.project.refresh_from_db()
        self.assertEqual(len(self.project.data_artifacts["standin_rows"]), 2)
        grade = self.grade()
        self.assertEqual(grade["score"], 5.0)
        self.assertEqual(grade["computed_score"], 5.0)
        self.assertEqual(grade["score_source"], "computed")
        self.assertEqual(grade["metric_scores"], {"open_shares": 5, "extra": None})
        self.assertEqual(grade["not_assessed"], ["extra"])
        self.assertIn("1 open share", grade["explanations"]["open_shares"])
        self.assertEqual(self.project.data_responses["standin"]["open_shares_risk_string"], grade["risk"])
        self.assertEqual(
            self.project.cap["standin"]["standin_cap_map"],
            {"Stand-in issue": {"recommendation": "Close it.", "score": 7}},
        )
        rows = collect_cap_rows({"shares": {"shares_cap_map": self.project.cap["standin"]["standin_cap_map"]}})
        self.assertEqual([(row["section"], row["issue"]) for row in rows], [("shares", "Stand-in issue")])

    def test_rows_survive_a_later_rebuild(self):
        with registered(standin()):
            self.upload("Host,Share\nfs1,Data\n")
            project = Project.objects.get(pk=self.project.pk)
            project.rebuild_data_artifacts()
            project.refresh_from_db()
            self.assertEqual(len(project.data_artifacts["standin_rows"]), 1)
            self.assertEqual(self.grade()["score"], 1.0)

    def test_missing_column_is_refused_and_named(self):
        with registered(standin()):
            response = self.upload("Host,Nope\nfs1,x\n")
        self.assertEqual(response.status_code, 400)
        self.assertIn("Share", response.json()["error"])
        self.project.refresh_from_db()
        self.assertNotIn("standin_rows", self.project.data_artifacts or {})

    def test_comprehensive_only_file_is_refused_on_an_express(self):
        express = ca_project(depth="express")
        url = reverse("rolodex:project_workbook_data_update", kwargs={"pk": express.pk})
        with registered(standin()):
            refused = self.upload("Host\nfs1\n", key="deep", url=url)
            allowed = self.upload("Host\nfs1\n", key="deep")
        self.assertEqual(refused.status_code, 400)
        self.assertEqual(allowed.status_code, 200, allowed.content)

    def test_upload_is_refused_on_a_tier_project_and_for_an_option_out_of_scope(self):
        legacy = ProjectFactory()
        url = reverse("rolodex:project_workbook_data_update", kwargs={"pk": legacy.pk})
        with registered(standin(), standin(area="internal", option="db_benchmark")):
            self.assertEqual(self.upload("Host,Share\nfs1,Data\n", url=url).status_code, 400)
            self.assertEqual(
                self.upload("Host,Share\nfs1,Data\n", option="internal.db_benchmark").status_code, 400
            )
            self.assertEqual(self.upload("Host,Share\nfs1,Data\n", key="unknown").status_code, 400)

    def test_scoped_upload_needs_a_scope_name(self):
        with registered(standin()):
            self.assertEqual(self.upload("IP\n10.0.0.1\n", key="per_site").status_code, 400)
            response = self.upload("IP\n10.0.0.1\n", key="per_site", scope="HQ")
        self.assertEqual(response.status_code, 200, response.content)
        self.project.refresh_from_db()
        self.assertEqual(self.project.data_artifacts["standin_sites"]["selection"], {"HQ": [{"IP": "10.0.0.1"}]})

    def test_remove_drops_the_rows_the_values_and_the_score(self):
        with registered(standin()):
            self.upload("Host,Share,Note\nfs1,Data,open\n")
            response = self.post_json({"remove_option_upload": {"option": "internal.shares", "upload_key": "inventory"}})
        self.assertEqual(response.status_code, 200, response.content)
        self.project.refresh_from_db()
        self.assertNotIn("standin_rows", self.project.data_artifacts)
        self.assertNotIn(option_uploads.OPTION_UPLOAD_FILES_KEY, self.project.data_artifacts)
        self.assertIsNone(self.project.workbook_data["standin"]["row_count"])
        grade = self.grade()
        self.assertIsNone(grade["score"])
        self.assertIsNone(grade["risk"])
        self.assertNotIn("standin", self.project.cap)

    def test_option_score_override_is_kept_until_handed_back(self):
        with registered(standin()):
            self.upload("Host,Share,Note\nfs1,Data,open\n")
            # A page that was opened before the upload posts every box as it
            # was. That is not an override.
            self.post_json({"scores": {"internal": {"shares": 2.0, "snmp": 3.0}}})
            self.assertEqual(self.grade()["score"], 5.0)
            self.assertEqual(self.grade("internal", "snmp")["score"], 3.0)

            self.post_json(
                {
                    "scores": {"internal": {"shares": 2.0, "snmp": 3.0}},
                    "score_overrides": {"internal": ["shares"]},
                    "score_override_notes": {"internal": {"shares": "Shares hold public leaflets only"}},
                }
            )
            grade = self.grade()
            self.assertEqual((grade["score"], grade["score_source"]), (2.0, "override"))
            self.assertEqual(grade["computed_score"], 5.0)
            self.assertEqual(grade["score_override_by"], self.user.username)
            self.assertEqual(grade["score_override_note"], "Shares hold public leaflets only")

            self.upload("Host,Share,Note\nfs1,Data,open\nfs2,Apps,open\n")
            grade = self.grade()
            self.assertEqual((grade["score"], grade["score_source"]), (2.0, "override"))

            self.post_json(
                {"scores": {"internal": {"shares": 2.0, "snmp": 3.0}}, "score_resets": {"internal": ["shares"]}}
            )
            grade = self.grade()
            self.assertEqual((grade["score"], grade["score_source"]), (5.0, "computed"))
            self.assertNotIn("score_override_by", grade)
            self.assertNotIn("score_override_note", grade)

    def test_metric_override_is_saved_from_the_card_with_who_and_why(self):
        with registered(standin()):
            self.upload("Host,Share,Note\nfs1,Data,open\n")
            response = self.post_json(
                {
                    "areas": {
                        "standin": {
                            "block": {"count": 3},
                            "open_shares_score_override": 2,
                            "open_shares_score_override_note": "Share holds public leaflets only",
                        }
                    }
                }
            )
        self.assertEqual(response.status_code, 200, response.content)
        area = response.json()["workbook_data"]["standin"]
        self.assertEqual(area["block"], {"count": 3})
        self.assertEqual(area["row_count"], 1)
        self.assertEqual(area["open_shares_score_override_by"], self.user.username)
        grade = self.grade()
        self.assertEqual(grade["metric_scores"]["open_shares"], 2)
        self.assertEqual(grade["score"], 2.0)

    def test_option_not_assessed_is_left_out_of_the_area_total(self):
        with registered(standin()):
            self.post_json({"scores": {"internal": {"nexpose": 4.0, "snmp": 4.0}}})
            self.project.refresh_from_db()
            internal = self.project.workbook_data["external_internal_grades"]["internal"]
            self.assertIsNone(internal["shares"]["score"])
            self.assertEqual(internal["total"], 4.0)

            self.upload("Host,Share\nfs1,Data\n")
            self.project.refresh_from_db()
            internal = self.project.workbook_data["external_internal_grades"]["internal"]
            self.assertEqual(internal["shares"]["score"], 1.0)
            self.assertLess(internal["total"], 4.0)
            self.assertEqual(self.project.workbook_data["report_card"]["internal"], internal["grade"])

    def test_iam_total_includes_entra_identity(self):
        entra = standin(area="iam", option="entra_identity", cap_section=None, cap=None)
        with registered(entra):
            self.post_json({"scores": {"iam": {"ad": 1.0, "password": 1.0}}})
            self.project.refresh_from_db()
            self.assertEqual(self.project.workbook_data["external_internal_grades"]["iam"]["total"], 1.0)
            self.upload("Host,Share,Note\nt,x,open\n", option="iam.entra_identity")
            self.project.refresh_from_db()
            iam = self.project.workbook_data["external_internal_grades"]["iam"]
        self.assertEqual(iam["entra_identity"]["score"], 5.0)
        self.assertGreater(iam["total"], 1.0)
        weights = self.project.scoping_weights["iam"]
        self.assertEqual(
            {key: Decimal(str(value)).quantize(Decimal("0.01")) for key, value in weights.items()},
            {
                "ad": Decimal("0.30"),
                "ad_attack_paths": Decimal("0.30"),
                "password": Decimal("0.20"),
                "entra_identity": Decimal("0.20"),
            },
        )

    def test_page_draws_the_card_schema(self):
        with registered(standin()):
            response = self.client_auth.get(reverse("rolodex:project_detail", kwargs={"pk": self.project.pk}))
        self.assertEqual(response.status_code, 200)
        self.assertIn("internal.shares", response.context["option_cards_json"])
        self.assertContains(response, "js/ca_option_cards.js")
        self.assertContains(response, 'id="project-option-cards"')
