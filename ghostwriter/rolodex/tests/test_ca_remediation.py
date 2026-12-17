"""Regression tests for the scope findings of the security review (CW-02 to CW-11)."""

# Standard Libraries
import io
import json
import shutil
import subprocess
from datetime import date, datetime, timezone
from pathlib import Path
from unittest import mock, skipUnless

# Django Imports
from django.core.exceptions import ValidationError
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client, SimpleTestCase, TestCase
from django.urls import reverse

# Ghostwriter Libraries
from ghostwriter.factories import (
    ClientFactory,
    GenerateMockProject,
    ProjectFactory,
    ProjectTypeFactory,
    UserFactory,
)
from ghostwriter.modules.custom_serializers import FullProjectSerializer
from ghostwriter.modules.reportwriter.report.json import ExportReportJson
from ghostwriter.rolodex import ca_scope, data_parsers
from ghostwriter.rolodex.ca_report_context import build_ca_report_context
from ghostwriter.rolodex.constants import FIREWALL_AUDITS_KEY
from ghostwriter.rolodex.forms_project import ProjectForm
from ghostwriter.rolodex.models import Project, ProjectDataFile, ProjectType
from ghostwriter.rolodex.tests.ca_helpers import apply_scope

PASSWORD = "SuperNaturalReporting!"
REPO_ROOT = Path(__file__).resolve().parents[3]
PANEL_SCRIPT = REPO_ROOT / "ghostwriter" / "static" / "js" / "ca_scope_panel.js"
PANEL_TEST = Path(__file__).resolve().parent / "js" / "ca_scope_panel.test.js"
HASURA_PROJECT = (
    REPO_ROOT / "hasura-docker" / "metadata" / "databases" / "default" / "tables" / "public_rolodex_project.yaml"
)
NOW = datetime(2026, 12, 17, 15, 0, tzinfo=timezone.utc)


def answers_for(preset="Hybrid", depth="express", users=600, **changes):
    answers = dict(ca_scope.CA_PRESETS[preset])
    answers.update({"depth": depth, "users": users})
    answers.update(changes)
    return answers


def scope_for(preset="Hybrid", depth="express", adjustments=None, **changes):
    return ca_scope.build_scope(answers_for(preset, depth, **changes), adjustments)


def record_for(preset="Hybrid", depth="express", **changes):
    scope = scope_for(preset, depth, **changes)
    return json.loads(json.dumps({key: value for key, value in scope.items() if key != "resolved"}))


def ca_type():
    return ProjectType.objects.get_or_create(project_type=ca_scope.CA_PROJECT_TYPE_NAME)[0]


# ---------------------------------------------------------------------------
# CW-02 and CW-11: what may be saved
# ---------------------------------------------------------------------------


class StrictValidationTests(SimpleTestCase):
    def refused(self, submission):
        with self.assertRaises(ca_scope.CaScopeError) as raised:
            ca_scope.validated_scope(submission, now=NOW)
        return raised.exception.messages

    def test_user_count_must_be_a_positive_whole_number_in_range(self):
        bad = (None, "", "  ", 0, -3, "0", "-3", True, False, 1.5, 600.0, "1e3", "12 users", [600], {"n": 600},
               1000001, "1000001", "9" * 5000, float("nan"), float("inf"))
        for users in bad:
            with self.subTest(users=repr(users)[:30]):
                messages = self.refused({"form": answers_for(users=users)})
                self.assertTrue([m for m in messages if "nabled users" in m], messages)
        for users, expected in ((1, 1), ("1", 1), (" 600 ", 600), (1000000, 1000000), ("1000000", 1000000)):
            with self.subTest(users=users):
                scope = ca_scope.validated_scope({"form": answers_for(users=users)}, now=NOW)
                self.assertEqual(scope["users"], expected)

    def test_depth_is_required(self):
        for depth in (None, "", "invalid", "Express", 1, True):
            with self.subTest(depth=depth):
                self.assertIn("Choose the depth: Express or Comprehensive.", self.refused({"form": answers_for(depth=depth)}))

    def test_malformed_records_are_refused_and_never_defaulted(self):
        # Each of these used to be rebuilt into an Express, one-user, external-only scope.
        for record in (
            {"depth": "invalid", "users": 0},
            {"resolved": {"band": "XL", "items": [], "scoping": {}}},
            {"depth": "express", "users": 600},
            {"depth": "express", "users": 600, "answers": "yes"},
            {"depth": "express", "users": 600, "answers": {}, "counts": [1, 2]},
            {"depth": "express", "users": 600, "answers": {"q1": "yes"}},
            {"depth": "express", "users": 600, "answers": {"providers": ["nimbus"]}},
            {"depth": "express", "users": 600, "answers": {"providers": {"azure": "yes"}}},
            {"depth": "express", "users": 600, "answers": {}, "cloud": {"expressPick": "nimbus"}},
            {"depth": "express", "users": 600, "answers": {}, "counts": {"extAddr": "lots"}},
            {"depth": "express", "users": 600, "answers": {}, "model_version": {"x": 1}},
            {"form": "answers"},
            {"form": {}},
        ):
            with self.subTest(record=json.dumps(record)[:60]):
                self.refused(record)
        for nothing in (None, {}, [], "express", 7):
            with self.subTest(nothing=nothing):
                self.refused(nothing)

    def test_counts_are_checked_when_given_and_defaulted_when_blank(self):
        for key, value in (
            ("facilities", 0), ("facilities", "9" * 400), ("firewalls", -1), ("extDomains", "two"),
            ("cisSystems", 1000001), ("servers", 2.5), ("dbEngines", True), ("iotAddresses", [8]),
        ):
            with self.subTest(key=key, value=repr(value)[:20]):
                self.refused({"form": answers_for("On-Premises", **{key: value})})
        scope = ca_scope.validated_scope(
            {"form": answers_for("On-Premises", depth="comprehensive", facilities="", cisSystems=0, servers="0")},
            now=NOW,
        )
        self.assertEqual(scope["counts"]["facilities"], 1)
        # Zero is an answer, not a blank.
        self.assertEqual(scope["counts"]["cisSystems"], 0)
        self.assertEqual(scope["counts"]["servers"], 0)

    def test_a_count_whose_question_is_no_may_be_zero(self):
        # A stored record holds 0 for every count its answers do not need.
        for preset in ca_scope.CA_PRESETS:
            for depth in ("express", "comprehensive"):
                with self.subTest(preset=preset, depth=depth):
                    record = record_for(preset, depth)
                    scope = ca_scope.validated_scope(record, now=NOW)
                    self.assertEqual(scope["resolved"], scope_for(preset, depth)["resolved"])

    def test_valid_records_resolve_and_a_tampered_result_is_ignored(self):
        for depth, band in (("express", "M"), ("comprehensive", "M")):
            record = record_for("Hybrid", depth)
            record["resolved"] = {"band": "XL", "items": [], "item_ids": ["fw-rules"], "scoping": {}}
            scope = ca_scope.validated_scope(record, now=NOW)
            self.assertEqual(scope["depth"], depth)
            self.assertEqual(scope["resolved"]["band"], band)
            self.assertEqual(scope["resolved"], scope_for("Hybrid", depth)["resolved"])

    def test_unknown_keys_are_not_stored(self):
        submission = {"form": dict(answers_for(), marker="KEEP-OUT"), "marker": "KEEP-OUT", "package_answers": {"x": "KEEP-OUT"}}
        self.assertNotIn("KEEP-OUT", json.dumps(ca_scope.validated_scope(submission, now=NOW)))

    def test_lenient_number_reading_never_raises_and_stays_in_range(self):
        for value in ("9" * 5000, "-" + "9" * 5000, 10 ** 400, -(10 ** 400), 1e308, float("nan"), float("inf"),
                      None, True, [], {}, "abc", " 12abc"):
            with self.subTest(value=repr(value)[:20]):
                n = ca_scope.normalize(answers_for("On-Premises", users=value, facilities=value, servers=value))
                for key in ("users", "facilities", "servers"):
                    self.assertGreaterEqual(n[key], 0)
                    self.assertLessEqual(n[key], 1000000)
                ca_scope.build_scope(answers_for("On-Premises", users=value, facilities=value))


class ProjectFormStrictTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.client_obj = ClientFactory()
        cls.ca_type = ca_type()
        cls.legacy_type = ProjectTypeFactory(project_type="Gold")
        cls.user = UserFactory(password=PASSWORD, role="manager")

    def form(self, project_type, ca_scope_value=None, instance=None, user=None, **extra):
        data = {
            "start_date": date(2026, 12, 1),
            "end_date": date(2026, 12, 20),
            "project_type": project_type.pk,
            "client": self.client_obj.pk,
            "codename": "CA-STRICT",
            "note": "",
            "timezone": "America/Chicago",
        }
        if ca_scope_value is not None:
            data["ca_scope"] = ca_scope_value if isinstance(ca_scope_value, str) else json.dumps(ca_scope_value)
        data.update(extra)
        return ProjectForm(data=data, instance=instance, user=user or self.user)

    def test_blank_users_cannot_become_one_user_through_the_preview(self):
        client = Client()
        self.assertTrue(client.login(username=self.user.username, password=PASSWORD))
        answers = answers_for(users="")
        preview = client.post(
            reverse("rolodex:ajax_ca_scope_preview"), json.dumps({"answers": answers}), content_type="application/json"
        ).json()
        # The preview draws something, and says what a save would refuse.
        self.assertEqual(preview["scope"]["users"], 1)
        self.assertIn("Enter the number of enabled users.", preview["errors"])
        # Posting what the preview returned, or the answers as typed, is refused.
        for submitted in ({"form": answers}, {"form": dict(answers, users=None)}):
            form = self.form(self.ca_type, submitted)
            self.assertFalse(form.is_valid())
            self.assertIn("Enter the number of enabled users.", form.errors["ca_scope"])
        self.assertTrue(self.form(self.ca_type, {"form": answers_for(users="1")}).is_valid())

    def test_malformed_scopes_give_form_errors(self):
        for value in (
            {"depth": "invalid", "users": 0},
            {"resolved": {"band": "XL"}},
            {"form": answers_for(users="9" * 3000)},
            "[1, 2, 3]",
            '"express"',
            "{not json",
            "[" * 50000,
            "9" * 6000,
            json.dumps({"form": answers_for(), "pad": "x" * 70000}),
        ):
            with self.subTest(value=str(value)[:40]):
                form = self.form(self.ca_type, value)
                self.assertFalse(form.is_valid())
                self.assertIn("ca_scope", form.errors)

    def test_valid_express_and_comprehensive_save(self):
        for depth in ("express", "comprehensive"):
            with self.subTest(depth=depth):
                form = self.form(self.ca_type, {"form": answers_for(depth=depth)}, codename=f"CA-{depth}")
                self.assertTrue(form.is_valid(), form.errors)
                project = form.save()
                project.refresh_from_db()
                self.assertEqual(project.ca_depth, depth)
                self.assertEqual(project.ca_scope["resolved"], scope_for(depth=depth)["resolved"])

    def test_a_scoping_option_ticked_by_hand_is_kept_and_reported(self):
        scoping = json.loads(json.dumps(scope_for()["resolved"]["scoping"]))
        scoping["wireless"]["segmentation"] = True
        form = self.form(self.ca_type, {"form": answers_for()}, scoping=json.dumps(scoping))
        self.assertTrue(form.is_valid(), form.errors)
        project = form.save()
        self.assertTrue(project.scoping["wireless"]["segmentation"])
        differences = ca_scope.scoping_differences(project.ca_scope, project.scoping)
        self.assertEqual([(row["category"], row["option"]) for row in differences], [("wireless", "segmentation")])

    def test_legacy_project_is_untouched(self):
        form = self.form(self.legacy_type, {"depth": "invalid"})
        self.assertTrue(form.is_valid(), form.errors)
        self.assertIsNone(form.save().ca_scope)

    def test_a_form_that_failed_is_drawn_again_with_what_was_typed(self):
        form = self.form(self.ca_type, {"form": answers_for(users="", cisSystems=0, marker="<script>")})
        self.assertFalse(form.is_valid())
        self.assertEqual(form.ca_scope_initial["answers"]["users"], "")
        self.assertEqual(form.ca_scope_initial["answers"]["cisSystems"], 0)
        self.assertNotIn("marker", form.ca_scope_initial["answers"])


class ProjectModelGuardTests(TestCase):
    """Paths that do not go through the project form: the admin, and code."""

    def test_new_type_cannot_be_saved_without_a_valid_scope(self):
        project = ProjectFactory()
        project.project_type = ca_type()
        with self.assertRaises(ValidationError) as raised:
            project.full_clean(exclude=["extra_fields"])
        self.assertIn("ca_scope", raised.exception.message_dict)
        project.ca_scope = {"depth": "invalid", "users": 0}
        with self.assertRaises(ValidationError):
            project.full_clean(exclude=["extra_fields"])
        project.ca_scope = record_for()
        project.full_clean(exclude=["extra_fields"])
        self.assertEqual(project.ca_scope["resolved"], scope_for()["resolved"])

    def test_another_type_cannot_keep_a_scope(self):
        project = ProjectFactory(project_type=ProjectTypeFactory(project_type="Gold"))
        project.ca_scope = record_for()
        with self.assertRaises(ValidationError) as raised:
            project.full_clean(exclude=["extra_fields"])
        self.assertIn("ca_scope", raised.exception.message_dict)

    def test_converting_a_scoped_project_to_a_tier_is_refused_until_the_scope_goes(self):
        project = ProjectFactory()
        apply_scope(project, record_for())
        project.save()
        project.project_type = ProjectTypeFactory(project_type="Platinum")
        with self.assertRaises(ValidationError):
            project.full_clean(exclude=["extra_fields"])
        apply_scope(project, None)
        project.full_clean(exclude=["extra_fields"])

    def test_a_record_saved_as_it_is_now_is_left_alone(self):
        # A project of the new type saved before it had a scope.
        project = ProjectFactory()
        project.codename = "RENAMED"
        project.full_clean(exclude=["extra_fields"])
        legacy = ProjectFactory()
        legacy.full_clean(exclude=["extra_fields"])

    def test_apply_scope_refuses_a_bad_record(self):
        project = ProjectFactory()
        with self.assertRaises(ca_scope.CaScopeError):
            apply_scope(project, {"depth": "invalid", "users": 0})
        self.assertIsNone(project.ca_scope)


class HasuraPermissionTests(SimpleTestCase):
    """The GraphQL API cannot create a project of the new type, or change a type across the line."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        import yaml

        cls.table = yaml.safe_load(HASURA_PROJECT.read_text(encoding="utf-8"))

    def permissions(self, kind):
        return {entry["role"]: entry["permission"] for entry in self.table[kind]}

    def test_scope_record_is_not_writable_or_readable(self):
        for kind in ("insert_permissions", "update_permissions", "select_permissions"):
            for role, permission in self.permissions(kind).items():
                self.assertNotIn("ca_scope", permission["columns"], (kind, role))

    def test_insert_refuses_the_new_type(self):
        for role, permission in self.permissions("insert_permissions").items():
            if "project_type_id" in permission["columns"]:
                self.assertEqual(
                    permission["check"],
                    {"_not": {"projectType": {"project_type": {"_eq": ca_scope.CA_PROJECT_TYPE_NAME}}}},
                    role,
                )

    def test_update_keeps_type_and_scope_in_step(self):
        is_ca = {"projectType": {"project_type": {"_eq": ca_scope.CA_PROJECT_TYPE_NAME}}}
        for role, permission in self.permissions("update_permissions").items():
            if "project_type_id" in permission["columns"]:
                self.assertEqual(
                    permission["check"],
                    {
                        "_or": [
                            {"_and": [is_ca, {"ca_scope": {"_is_null": False}}]},
                            {"_and": [{"_not": is_ca}, {"ca_scope": {"_is_null": True}}]},
                        ]
                    },
                    role,
                )

    def test_the_relationship_the_checks_use_exists(self):
        self.assertIn("projectType", [rel["name"] for rel in self.table["object_relationships"]])


# ---------------------------------------------------------------------------
# CW-11 and CW-10: the preview and import views
# ---------------------------------------------------------------------------


class ScopeViewRobustnessTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = UserFactory(password=PASSWORD)
        cls.other = UserFactory(password=PASSWORD)
        cls.preview_uri = reverse("rolodex:ajax_ca_scope_preview")
        cls.import_uri = reverse("rolodex:ajax_ca_scope_import")

    def setUp(self):
        self.client_auth = Client(raise_request_exception=True)
        self.assertTrue(self.client_auth.login(username=self.user.username, password=PASSWORD))

    def preview(self, body):
        if not isinstance(body, (str, bytes)):
            body = json.dumps(body)
        return self.client_auth.post(self.preview_uri, body, content_type="application/json")

    def upload(self, obj):
        body = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
        return self.client_auth.post(
            self.import_uri, {"file": SimpleUploadedFile("scope.json", body, content_type="application/json")}
        )

    def test_preview_never_fails_on_malformed_numbers(self):
        for value in ("9" * 5000, "-" + "9" * 5000, 1e308, None, True, [], {}, "abc"):
            with self.subTest(value=repr(value)[:20]):
                response = self.preview({"answers": answers_for("On-Premises", users=value, facilities=value)})
                self.assertEqual(response.status_code, 200)
                self.assertTrue(response.json()["errors"])

    def test_preview_refuses_what_is_not_a_set_of_answers(self):
        cases = (
            "[" * 20000,
            '{"answers": ' + "9" * 6000 + "}",
            '{"answers": NaN}',
            b"\xff\xfe",
            {"answers": {}, "adjustments": "x"},
        )
        for body in cases:
            with self.subTest(body=str(body)[:20]):
                response = self.preview(body)
                self.assertEqual(response.status_code, 400)
                self.assertNotIn("Traceback", response.content.decode())
                self.assertNotIn("Error", response.json()["message"])

    def test_boundary_values_agree_between_preview_import_and_save(self):
        for users, ok in ((1, True), (1000000, True), (0, False), (1000001, False)):
            with self.subTest(users=users):
                answers = answers_for(users=users)
                self.assertEqual(self.preview({"answers": answers}).json()["errors"] == [], ok)
                record = record_for()
                record["users"] = users
                imported = self.upload({"scope": record}).json()
                self.assertEqual(imported["errors"] == [], ok)
                self.assertEqual(imported["answers"]["users"], users if ok else None)
                try:
                    ca_scope.validated_scope({"form": answers}, now=NOW)
                    saved = True
                except ca_scope.CaScopeError:
                    saved = False
                self.assertEqual(saved, ok)

    def test_import_refuses_malformed_files_without_failing(self):
        for body in (b"[" * 100000, b"9" * 6000, b"\xff\xfe\x00", b"null", b'"text"', b"{}"):
            with self.subTest(body=body[:10]):
                response = self.upload(body)
                self.assertEqual(response.status_code, 400)
                self.assertEqual(response.json()["result"], "error")

    def test_a_large_package_imports_then_previews_and_saves(self):
        # Far more client answers than a preview request may carry.
        package = {"scope": record_for("Hybrid", "comprehensive"),
                   "answers": {f"Q-{n:04d}": "answer " * 20 for n in range(1000)}}
        self.assertGreater(len(json.dumps(package)), ca_scope.CA_PREVIEW_MAX_BYTES * 2)
        imported = self.upload(package)
        self.assertEqual(imported.status_code, 200)
        data = imported.json()
        self.assertEqual(data["errors"], [])
        self.assertTrue([w for w in data["warnings"] if "1000 client answers" in w])
        # What the panel sends next: the answers it was given, and the adjustments.
        follow_up = {"answers": data["answers"], "adjustments": data["scope"]["adjustments"]}
        self.assertLess(len(json.dumps(follow_up)), ca_scope.CA_PREVIEW_MAX_BYTES)
        preview = self.preview(follow_up)
        self.assertEqual(preview.status_code, 200)
        self.assertEqual(preview.json()["scope"]["resolved"], data["scope"]["resolved"])
        saved = ca_scope.validated_scope({"form": data["answers"]}, now=NOW)
        self.assertEqual(saved["resolved"], scope_for("Hybrid", "comprehensive")["resolved"])

    def test_limits(self):
        too_big = self.upload(b" " * (ca_scope.CA_PACKAGE_MAX_BYTES + 1))
        self.assertEqual(too_big.status_code, 413)
        self.assertEqual(self.preview({"answers": {}, "pad": "x" * ca_scope.CA_PREVIEW_MAX_BYTES}).status_code, 413)

    def test_nothing_is_kept_on_the_server_between_requests(self):
        # The import is stateless: a second account, or a later request, has nothing to read.
        package = {"scope": record_for(), "answers": {"Q-1": "MARKER-7731"}}
        self.assertNotIn("MARKER-7731", self.upload(package).content.decode())
        other = Client()
        self.assertTrue(other.login(username=self.other.username, password=PASSWORD))
        response = other.post(self.preview_uri, json.dumps({"answers": answers_for()}), content_type="application/json")
        self.assertNotIn("MARKER-7731", response.content.decode())
        self.assertEqual(self.client_auth.session.get("ca_scope"), None)


# ---------------------------------------------------------------------------
# CW-09: who made an adjustment
# ---------------------------------------------------------------------------


class AdjustmentAttributionTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = UserFactory(username="analyst.one")
        cls.second = UserFactory(username="analyst.two")

    def submit(self, adjustments, existing=None, user=None, now=NOW, preset="On-Premises", depth="comprehensive"):
        return ca_scope.validated_scope(
            {"form": answers_for(preset, depth), "adjustments": adjustments},
            user=user or self.user,
            existing=existing,
            now=now,
        )

    def test_forged_author_and_time_are_not_recorded(self):
        scope = self.submit(
            {"fw-rules": {"state": "removed", "reason": "Client asked", "by": "ciso@client", "at": "2020-01-01T00:00:00Z"}}
        )
        entry = scope["adjustments"]["fw-rules"]
        self.assertEqual(entry["by"], "analyst.one")
        self.assertEqual(entry["at"], NOW.isoformat())
        self.assertNotIn("imported", entry)
        self.assertNotIn("ciso@client", json.dumps(scope))
        self.assertNotIn("2020-01-01", json.dumps(scope))

    def test_an_unchanged_adjustment_keeps_its_attribution(self):
        first = self.submit({"fw-rules": {"state": "removed", "reason": "Client asked"}})
        later = datetime(2027, 1, 5, tzinfo=timezone.utc)
        second = self.submit(
            {
                "fw-rules": {"state": "removed", "reason": "Client asked", "by": "forged", "at": "forged"},
                "int-backup-ev": {"state": "removed", "reason": "No evidence available"},
            },
            existing=first,
            user=self.second,
            now=later,
        )
        self.assertEqual(second["adjustments"]["fw-rules"], first["adjustments"]["fw-rules"])
        self.assertEqual(second["adjustments"]["int-backup-ev"]["by"], "analyst.two")
        self.assertEqual(second["adjustments"]["int-backup-ev"]["at"], later.isoformat())
        # Changing the reason is a new adjustment, by whoever changed it.
        third = self.submit(
            {"fw-rules": {"state": "removed", "reason": "Different reason"}}, existing=second, user=self.second, now=later
        )
        self.assertEqual(third["adjustments"]["fw-rules"]["by"], "analyst.two")

    def test_imported_attribution_is_kept_apart_and_unverified(self):
        record = record_for("On-Premises", "comprehensive")
        record["adjustments"] = {
            "fw-rules": {"state": "removed", "reason": "Agreed on the call", "by": "tracer.user", "at": "2026-12-10T10:00:00Z"},
            "nonsense": {"state": "removed", "reason": "x"},
            "int-iot": {"state": "removed", "reason": ""},
        }
        parsed = ca_scope.parse_engagement_package({"scope": record})
        self.assertEqual(list(parsed["adjustments"]), ["fw-rules"])
        self.assertEqual(len([w for w in parsed["warnings"] if "was not read" in w]), 2)
        imported = parsed["adjustments"]["fw-rules"]
        self.assertNotIn("by", imported)
        self.assertEqual(imported["imported"], {"by": "tracer.user", "at": "2026-12-10T10:00:00Z", "verified": False})
        entry = self.submit(parsed["adjustments"])["adjustments"]["fw-rules"]
        # The local record is the importer; the file's claim sits beside it.
        self.assertEqual((entry["by"], entry["at"]), ("analyst.one", NOW.isoformat()))
        self.assertEqual(entry["imported"], {"by": "tracer.user", "at": "2026-12-10T10:00:00Z", "verified": False})
        # A browser cannot mark the claim verified.
        forged = dict(parsed["adjustments"]["fw-rules"], imported={"by": "x", "at": "y", "verified": True})
        self.assertFalse(self.submit({"fw-rules": forged})["adjustments"]["fw-rules"]["imported"]["verified"])

    def test_additions_and_exclusions_with_reasons_still_work(self):
        express = self.submit({"fw-rules": {"state": "added", "reason": "Client paid for it"}}, depth="express")
        self.assertIn("fw-rules", express["resolved"]["item_ids"])
        full = self.submit({"fw-rules": {"state": "removed", "reason": "Client asked"}})
        self.assertNotIn("fw-rules", full["resolved"]["item_ids"])
        self.assertEqual(full["resolved"]["excluded_by_agreement"][0]["reason"], "Client asked")

    def test_malformed_adjustments_are_refused(self):
        for adjustments in (
            "x",
            [1],
            {"nonsense": {"state": "removed", "reason": "x"}},
            {"fw-rules": "removed"},
            {"fw-rules": {"state": "deleted", "reason": "x"}},
            {"fw-rules": {"state": "removed"}},
            {"fw-rules": {"state": "removed", "reason": "   "}},
            {"fw-rules": {"state": "removed", "reason": 7}},
            {"fw-rules": {"state": "removed", "reason": "x" * 501}},
        ):
            with self.subTest(adjustments=str(adjustments)[:40]):
                with self.assertRaises(ca_scope.CaScopeError):
                    self.submit(adjustments)

    def test_an_adjustment_that_no_longer_applies_is_reported(self):
        # No firewall in a Cloud-Native scope, so there is nothing to remove.
        scope = self.submit({"fw-rules": {"state": "removed", "reason": "Client asked"}}, preset="Cloud-Native")
        self.assertEqual(scope["adjustments"], {})
        self.assertEqual(len(scope["resolved"]["dropped_adjustments"]), 1)

    def test_stored_attribution_from_before_is_read_as_it_is(self):
        stored = scope_for("On-Premises", "comprehensive",
                           adjustments={"fw-rules": {"state": "removed", "reason": "Old", "by": "someone", "at": "then"}})
        kept = self.submit({"fw-rules": {"state": "removed", "reason": "Old"}}, existing=stored)
        self.assertEqual(kept["adjustments"]["fw-rules"]["by"], "someone")

    def test_the_form_stamps_the_signed_in_user(self):
        form = ProjectForm(
            data={
                "start_date": date(2026, 12, 1), "end_date": date(2026, 12, 20), "project_type": ca_type().pk,
                "client": ClientFactory().pk, "codename": "CA-ADJ", "note": "", "timezone": "America/Chicago",
                "ca_scope": json.dumps({
                    "form": answers_for("On-Premises", "comprehensive"),
                    "adjustments": {"fw-rules": {"state": "removed", "reason": "Client asked", "by": "forged"}},
                }),
            },
            user=self.user,
        )
        self.assertTrue(form.is_valid(), form.errors)
        project = form.save()
        project.refresh_from_db()
        self.assertEqual(project.ca_scope["adjustments"]["fw-rules"]["by"], "analyst.one")


# ---------------------------------------------------------------------------
# CW-08: backup evidence
# ---------------------------------------------------------------------------


class BackupEvidenceTests(TestCase):
    def context(self, depth, adjustments=None):
        project = ProjectFactory()
        apply_scope(project, {"form": answers_for("On-Premises", depth), "adjustments": adjustments or {}})
        project.save()
        flag = project.ca_scope["resolved"]["option_flags"]["internal.virt_backup"]["backup_evidence"]
        value = build_ca_report_context(project)["backup_evidence"]
        # The card flag and the report value never disagree.
        self.assertEqual(flag, value)
        return value

    def test_defaults(self):
        self.assertEqual(self.context("express"), "self_reported")
        self.assertEqual(self.context("comprehensive"), "reviewed")

    def test_comprehensive_with_the_review_excluded(self):
        removed = {"int-backup-ev": {"state": "removed", "reason": "No evidence available"}}
        self.assertEqual(self.context("comprehensive", removed), "self_reported")

    def test_express_with_the_review_added(self):
        added = {"int-backup-ev": {"state": "added", "reason": "Client paid for it"}}
        self.assertEqual(self.context("express", added), "reviewed")

    def test_neither_activity(self):
        both = {
            "int-backup-ev": {"state": "removed", "reason": "Out"},
            "int-backup-q": {"state": "removed", "reason": "Out"},
        }
        self.assertEqual(self.context("comprehensive", both), "not_assessed")
        self.assertEqual(self.context("express", {"int-backup-q": {"state": "removed", "reason": "Out"}}), "not_assessed")

    def test_legacy_project_keeps_the_empty_value(self):
        self.assertEqual(build_ca_report_context(ProjectFactory())["backup_evidence"], "")


# ---------------------------------------------------------------------------
# CW-03: firewall audits follow the scope
# ---------------------------------------------------------------------------


def _report_section(title, audit):
    return (
        f"<section><title>{title}</title><devices><device name=\"fw1\"/></devices>"
        f"<extra-info><AUDIT>{audit}</AUDIT></extra-info><subsections>"
        "<section><title>Finding</title><text>Found.</text></section>"
        "<section><title>Recommendation</title><text>Fix.</text></section>"
        "</subsections></section>"
    )


# The two Nipper export formats, each with a vulnerability, a security and a complexity finding.
NIPPER_REPORT_ROOT = (
    "<report><sections><section><title>Security Audit</title><subsections>"
    + _report_section("CVE-2024-0001", "NVD vulnerability audit")
    + _report_section("Weak admin service", "Security audit")
    + _report_section("Rules without comments", "Complexity")
    + "</subsections></section></sections></report>"
).encode()

NIPPER_DOCUMENT = b"""
<root>
  <section ref="COMPLEXITY">
    <section index="4.4" title="Filter Rules Were Configured With No Comments" ref="COMPLEX.RULES.NOCOMMENTS">
      <section index="4.4.1" title="Overview" ref="COMPLEX.RULES.NOCOMMENTS.OVERVIEW"><text>Overview.</text></section>
      <section index="4.4.2" title="DEVICE-NAME Palo Alto Virtual System" ref="COMPLEX.RULES.NOCOMMENTS.10">
        <text>Device-specific text.</text>
        <table>
          <headings><heading>Rule</heading><heading>Action</heading><heading>Source</heading>
            <heading>Destination</heading><heading>Service</heading></headings>
          <tablebody><tablerow>
            <tablecell><item>Test-Rule</item></tablecell><tablecell><item>Allow</item></tablecell>
            <tablecell><item>[Zone] One</item></tablecell><tablecell><item>[Zone] Three</item></tablecell>
            <tablecell><item>Any</item></tablecell>
          </tablerow></tablebody>
        </table>
      </section>
    </section>
  </section>
  <section ref="VULNAUDIT">
    <section index="2.1" title="CVE-2024-0001" ref="VULNAUDIT.CVE-2024-0001"><text>Vulnerable.</text></section>
  </section>
</root>
"""

REMOVE_RULES = {"fw-rules": {"state": "removed", "reason": "Client asked"}}
ADD_RULES = {"fw-rules": {"state": "added", "reason": "Client paid for it"}}


def types_found(findings):
    return sorted({finding.get("Type") for finding in findings})


class FirewallAuditTests(TestCase):
    def audits(self, depth, adjustments=None, preset="On-Premises"):
        return ca_scope.firewall_audits(scope_for(preset, depth, adjustments=adjustments))

    def test_audits_come_from_the_items_in_scope(self):
        self.assertEqual(self.audits("express"), ["VULNAUDIT", "SECURITYAUDIT"])
        self.assertEqual(self.audits("comprehensive"), ["VULNAUDIT", "SECURITYAUDIT", "COMPLEXITY"])
        self.assertEqual(self.audits("express", ADD_RULES), ["VULNAUDIT", "SECURITYAUDIT", "COMPLEXITY"])
        self.assertEqual(self.audits("comprehensive", REMOVE_RULES), ["VULNAUDIT", "SECURITYAUDIT"])
        both = dict(REMOVE_RULES, **{"fw-config": {"state": "removed", "reason": "Out"}})
        self.assertEqual(self.audits("comprehensive", both), [])
        self.assertIsNone(ca_scope.firewall_audits(None))
        self.assertIsNone(ProjectFactory().ca_firewall_audits)

    def test_both_formats_read_only_the_audits_allowed(self):
        for name, xml, complexity, config in (
            ("report-root", NIPPER_REPORT_ROOT, "Complexity", ["Config", "Vuln"]),
            ("document", NIPPER_DOCUMENT, "Complexity", ["Vuln"]),
        ):
            with self.subTest(format=name):
                parse = lambda **kwargs: types_found(  # noqa: E731
                    data_parsers.parse_nipper_firewall_report(io.BytesIO(xml), **kwargs)
                )
                self.assertEqual(parse(audits=self.audits("express")), config)
                self.assertEqual(parse(audits=self.audits("comprehensive")), sorted(config + [complexity]))
                self.assertEqual(parse(audits=self.audits("express", ADD_RULES)), sorted(config + [complexity]))
                self.assertEqual(parse(audits=self.audits("comprehensive", REMOVE_RULES)), config)
                self.assertEqual(parse(audits=["COMPLEXITY"]), [complexity])
                self.assertEqual(parse(audits=[]), [])
                # The scope decides even when the type name and the depth say otherwise.
                self.assertEqual(parse(audits=self.audits("express"), project_type="titanium", depth="comprehensive"), config)
                # A legacy project still goes by its tier.
                self.assertIn(complexity, parse(project_type="titanium"))
                self.assertNotIn(complexity, parse(project_type="gold"))

    def project(self, depth, adjustments=None, xml=NIPPER_REPORT_ROOT):
        project = ProjectFactory()
        apply_scope(project, {"form": answers_for("On-Premises", depth), "adjustments": adjustments or {}})
        project.save()
        ProjectDataFile.objects.create(
            project=project,
            file=SimpleUploadedFile("firewall_xml.xml", xml, content_type="application/xml"),
            requirement_label="firewall_xml.xml",
        )
        project.rebuild_data_artifacts()
        project.refresh_from_db()
        return project

    def complexity(self, project):
        findings = project.data_artifacts.get("firewall_findings") or []
        return [finding for finding in findings if finding.get("Type") == "Complexity"]

    def test_artifacts_follow_adjustments(self):
        for depth, adjustments, expected in (
            ("express", None, 0), ("comprehensive", None, 1), ("express", ADD_RULES, 1), ("comprehensive", REMOVE_RULES, 0),
        ):
            with self.subTest(depth=depth, adjusted=bool(adjustments)):
                project = self.project(depth, adjustments)
                self.assertEqual(len(self.complexity(project)), expected)
                self.assertEqual(project.data_artifacts[FIREWALL_AUDITS_KEY], project.ca_firewall_audits)
                self.assertFalse(project.firewall_artifacts_stale)

    def test_a_change_of_scope_makes_the_results_stale_and_a_refresh_reads_them_again(self):
        project = self.project("comprehensive")
        self.assertEqual(len(self.complexity(project)), 1)
        apply_scope(project, {"form": answers_for("On-Premises", "comprehensive"), "adjustments": REMOVE_RULES})
        project.save()
        self.assertTrue(project.firewall_artifacts_stale)
        self.assertTrue(project.refresh_stale_firewall_artifacts())
        project.refresh_from_db()
        self.assertEqual(self.complexity(project), [])
        self.assertFalse(project.firewall_artifacts_stale)
        # The uploaded report is still there, and nothing more is done when asked again.
        self.assertEqual(project.data_files.count(), 1)
        self.assertFalse(project.refresh_stale_firewall_artifacts())

    def test_cache_is_reused_until_the_audits_change(self):
        project = self.project("express")
        with mock.patch(
            "ghostwriter.rolodex.data_parsers.parse_nipper_firewall_report",
            wraps=data_parsers.parse_nipper_firewall_report,
        ) as spy:
            project.rebuild_data_artifacts()
            self.assertEqual(spy.call_count, 0, "an unchanged scope reuses the cached parse")
            apply_scope(project, {"form": answers_for("On-Premises", "express"), "adjustments": ADD_RULES})
            project.save()
            self.assertTrue(project.refresh_stale_firewall_artifacts())
            self.assertEqual(spy.call_count, 1)
            self.assertEqual(spy.call_args.kwargs["audits"], ["VULNAUDIT", "SECURITYAUDIT", "COMPLEXITY"])
        project.refresh_from_db()
        self.assertEqual(len(self.complexity(project)), 1)

    def test_results_stored_before_audits_were_recorded_are_stale(self):
        project = self.project("express")
        project.data_artifacts.pop(FIREWALL_AUDITS_KEY)
        self.assertTrue(project.firewall_artifacts_stale)
        # No firewall report, nothing to be stale.
        bare = ProjectFactory()
        apply_scope(bare, {"form": answers_for("On-Premises", "express")})
        self.assertFalse(bare.firewall_artifacts_stale)
        self.assertFalse(ProjectFactory().firewall_artifacts_stale)

    def test_saving_the_project_form_rebuilds_in_the_same_request(self):
        project = self.project("comprehensive")
        user = UserFactory(password=PASSWORD, role="manager")
        client = Client()
        self.assertTrue(client.login(username=user.username, password=PASSWORD))
        data = {
            "start_date": project.start_date, "end_date": project.end_date, "project_type": project.project_type.pk,
            "client": project.client.pk, "codename": project.codename, "note": "", "timezone": "America/Chicago",
            "scoping": json.dumps(project.scoping),
            "ca_scope": json.dumps({"form": answers_for("On-Premises", "express")}),
            "assign-TOTAL_FORMS": 0, "assign-INITIAL_FORMS": 0, "assign-MIN_NUM_FORMS": 0, "assign-MAX_NUM_FORMS": 1000,
        }
        response = client.post(reverse("rolodex:project_update", kwargs={"pk": project.pk}), data)
        self.assertEqual(response.status_code, 302, getattr(response, "context", None) and response.context["form"].errors)
        project.refresh_from_db()
        self.assertEqual(project.ca_depth, "express")
        self.assertEqual(self.complexity(project), [])
        self.assertFalse(project.firewall_artifacts_stale)

    def test_legacy_tier_projects_parse_as_before(self):
        project = ProjectFactory(project_type=ProjectTypeFactory(project_type="Gold"))
        ProjectDataFile.objects.create(
            project=project,
            file=SimpleUploadedFile("firewall_xml.xml", NIPPER_REPORT_ROOT, content_type="application/xml"),
            requirement_label="firewall_xml.xml",
        )
        project.rebuild_data_artifacts()
        project.refresh_from_db()
        self.assertEqual(types_found(project.data_artifacts["firewall_findings"]), ["Config", "Vuln"])
        # The audits the tier read are recorded too, so a later change of tier shows.
        self.assertEqual(project.data_artifacts[FIREWALL_AUDITS_KEY], ["VULNAUDIT", "SECURITYAUDIT"])
        self.assertFalse(project.refresh_stale_firewall_artifacts())


class StaleReportTests(TestCase):
    """A report is never generated from firewall results read under another scope."""

    @classmethod
    def setUpTestData(cls):
        cls.org, cls.project, cls.report = GenerateMockProject()
        cls.user = UserFactory(password=PASSWORD, role="manager")

    def setUp(self):
        self.client_mgr = Client()
        self.assertTrue(self.client_mgr.login(username=self.user.username, password=PASSWORD))
        project = Project.objects.get(pk=self.project.pk)
        project.project_type = ca_type()
        apply_scope(project, {"form": answers_for("On-Premises", "comprehensive")})
        project.save()
        ProjectDataFile.objects.create(
            project=project,
            file=SimpleUploadedFile("firewall_xml.xml", NIPPER_REPORT_ROOT, content_type="application/xml"),
            requirement_label="firewall_xml.xml",
        )
        project.rebuild_data_artifacts()
        apply_scope(project, {"form": answers_for("On-Premises", "comprehensive"), "adjustments": REMOVE_RULES})
        project.save()
        self.assertTrue(project.firewall_artifacts_stale)

    def test_generating_refreshes_first(self):
        response = self.client_mgr.get(reverse("reporting:generate_json", kwargs={"pk": self.report.pk}))
        self.assertEqual(response.status_code, 200)
        findings = json.loads(response.content)["project"]["data_artifacts"].get("firewall_findings") or []
        self.assertEqual([f for f in findings if f.get("Type") == "Complexity"], [])
        self.assertFalse(Project.objects.get(pk=self.project.pk).firewall_artifacts_stale)

    def test_generating_is_refused_when_the_refresh_fails(self):
        with mock.patch.object(Project, "rebuild_data_artifacts", side_effect=RuntimeError("boom")):
            response = self.client_mgr.get(
                reverse("reporting:generate_json", kwargs={"pk": self.report.pk}), follow=True
            )
        self.assertEqual(response.redirect_chain[0][0], reverse("reporting:report_detail", kwargs={"pk": self.report.pk}))
        self.assertTrue([m for m in response.context["messages"] if "out of date" in str(m)])


# ---------------------------------------------------------------------------
# CW-06: the raw scope stays out of exports
# ---------------------------------------------------------------------------


class ExportConfidentialityTests(TestCase):
    MARKER = "MARKER-4f1c9e-SENSITIVE"

    @classmethod
    def setUpTestData(cls):
        cls.org, cls.project, cls.report = GenerateMockProject()

    def setUp(self):
        package = {
            "scope": dict(
                record_for("On-Premises", "comprehensive"),
                adjustments={"fw-rules": {"state": "removed", "reason": "Client asked", "by": self.MARKER, "at": "x"}},
            ),
            "answers": {"NET-01": self.MARKER, self.MARKER: "value", "NET-02": {"nested": [self.MARKER]}},
            "credentials": {"password": self.MARKER},
        }
        self.parsed = ca_scope.parse_upload(json.dumps(package).encode())
        project = Project.objects.get(pk=self.project.pk)
        apply_scope(project, 
            {"form": self.parsed["answers"], "adjustments": self.parsed["adjustments"],
             "package_answers": package["answers"]},
            user=UserFactory(username="importer"),
        )
        # A record written before this was fixed, with the raw answers in it.
        project.ca_scope["package_answers"] = package["answers"]
        project.save()
        self.project_now = project

    def test_marker_is_not_stored_by_a_new_import(self):
        self.assertIsNone(self.parsed["package_answers"])
        fresh = ca_scope.validated_scope(
            {"form": self.parsed["answers"], "package_answers": {"NET-01": self.MARKER}}, now=NOW
        )
        self.assertNotIn(self.MARKER, json.dumps(fresh))

    def test_marker_is_in_no_export(self):
        report = type(self.report).objects.get(pk=self.report.pk)
        exports = {
            "project": json.dumps(FullProjectSerializer(self.project_now).data, default=str),
            "report": ExportReportJson(report).run().getvalue().decode(),
        }
        for name, text in exports.items():
            with self.subTest(export=name):
                self.assertNotIn(self.MARKER, text)
                self.assertNotIn("package_answers", text)
                self.assertNotIn('"ca_scope"', text)
                self.assertNotIn("importer", text)

    def test_derived_values_are_still_exported(self):
        data = FullProjectSerializer(self.project_now).data["project"]
        self.assertEqual(data["ca_depth"], "comprehensive")
        self.assertEqual(data["excluded_by_agreement"], [
            {"item": "Rule review with business justification, and complexity review, one firewall", "reason": "Client asked"}
        ])
        self.assertEqual(data["backup_evidence"], "reviewed")
        legacy = FullProjectSerializer(ProjectFactory()).data["project"]
        self.assertNotIn("ca_scope", legacy)
        self.assertEqual(legacy["ca_depth"], "")

    def test_listed_answers_are_checked_by_kind(self):
        schema = {"NET-01": "text", "NET-02": "text", "NET-03": "int", "NET-04": "bool"}
        with mock.patch.dict(ca_scope.PACKAGE_ANSWER_SCHEMA, schema):
            kept, left_out = ca_scope.clean_package_answers(
                {"NET-01": "ok", "NET-02": "x" * 201, "NET-03": True, "NET-04": True, "OTHER": "secret"}
            )
        self.assertEqual(kept, {"NET-01": "ok", "NET-04": True})
        self.assertEqual(left_out, 3)


# ---------------------------------------------------------------------------
# CW-07: the panel script
# ---------------------------------------------------------------------------


class ScopePanelScriptTests(SimpleTestCase):
    @skipUnless(shutil.which("node"), "node is not installed")
    def test_panel_behaviour(self):
        result = subprocess.run(  # nosec B603
            [shutil.which("node"), "--test", str(PANEL_TEST)],
            capture_output=True,
            text=True,
            timeout=120,
            env={"PANEL_SCRIPT": str(PANEL_SCRIPT), "PATH": "/usr/bin:/bin"},
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout[-4000:] + result.stderr[-2000:])
