"""Tests for the Profile, Depth and Size resolver (``rolodex/ca_scope.py``)."""

# Standard Libraries
import json
from pathlib import Path

from unittest import mock

# Django Imports
from django.test import SimpleTestCase

# Ghostwriter Libraries
from ghostwriter.rolodex import ca_scope
from ghostwriter.rolodex.models import (
    CA_CLOUD_PLATFORM_OPTIONS,
    PROJECT_SCOPING_CONFIGURATION,
    default_project_scoping,
    normalize_project_scoping,
    project_scoping_configuration,
)

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "ca_scope"


def load_cases():
    with open(FIXTURES / "resolver_cases.json", encoding="utf-8") as handle:
        return json.load(handle)


def case_named(name):
    for case in load_cases():
        if case["name"] == name:
            return case
    raise KeyError(name)


def preset_answers(name, depth="express", users=600, **changes):
    answers = dict(ca_scope.CA_PRESETS[name])
    answers.update({"depth": depth, "users": users})
    answers.update(changes)
    return answers


class ModelDataTests(SimpleTestCase):
    def test_model_carries_no_pricing(self):
        """The vendored model must never hold hours, multipliers or a rate."""

        banned = {"hours", "rate", "mult20", "direct", "scales", "l1Hours", "l2Hours"}
        found = set()

        def walk(node):
            if isinstance(node, dict):
                for key, value in node.items():
                    if key in banned:
                        found.add(key)
                    walk(value)
            elif isinstance(node, list):
                for value in node:
                    walk(value)

        walk(ca_scope.load_model())
        self.assertEqual(found, set())

    def test_model_has_a_version_and_source(self):
        model = ca_scope.load_model()
        self.assertTrue(model["version"])
        self.assertTrue(model["source"])
        self.assertEqual(ca_scope.model_version(), str(model["version"]))


class ResolverGoldenCaseTests(SimpleTestCase):
    """The reference form's own results (form spec 9.1 and 9.2), less hours and price."""

    def test_every_case_matches_the_reference(self):
        cases = load_cases()
        self.assertEqual(len(cases), 31)
        for case in cases:
            with self.subTest(case=case["name"]):
                n = ca_scope.normalize(case["answers"])
                resolved = ca_scope.resolve_depth(n, n["depth"])
                label = ca_scope.profile(n)
                expected = case["expected"]
                self.assertEqual(ca_scope.engagement_name(n["depth"]), expected["engagement_name"])
                self.assertEqual(label["base"], expected["profile_base"])
                self.assertEqual(label["label"], expected["profile_label"])
                self.assertEqual(resolved["band"], expected["band"])
                self.assertEqual(resolved["items"], expected["items"])
                self.assertEqual(
                    [{"id": row["id"], "name": row["name"]} for row in resolved["cloud"]],
                    expected["cloud"],
                )
                self.assertEqual(
                    [{"name": row["name"], "qty": row["qty"]} for row in resolved["units"]],
                    expected["units"],
                )
                self.assertEqual(resolved["addons"], expected["addons"])
                self.assertEqual(resolved["not_performed"], expected["not_performed"])
                self.assertEqual(resolved["not_assessed"], expected["not_assessed"])
                self.assertEqual(resolved["notes"], expected["notes"])
                self.assertEqual(resolved["custom"], expected["custom"])
                self.assertEqual(resolved["l1"], expected["l1"])
                self.assertEqual(resolved["second_allowed"], expected["second_allowed"])

    def test_scope_record_matches_the_scoping_file(self):
        for case in load_cases():
            with self.subTest(case=case["name"]):
                record = ca_scope.record_from_answers(ca_scope.normalize(case["answers"]))
                written = case["expected"]["scoping_file"]
                for key in ("depth", "users", "answers", "counts", "cloud", "addons"):
                    self.assertEqual(record[key], written[key], key)

    def test_write_read_write_round_trip(self):
        for case in load_cases():
            with self.subTest(case=case["name"]):
                record = ca_scope.record_from_answers(ca_scope.normalize(case["answers"]))
                answers, warnings = ca_scope.answers_from_record(record)
                self.assertEqual(warnings, [])
                self.assertEqual(ca_scope.record_from_answers(ca_scope.normalize(answers)), record)

    def test_comprehensive_has_nothing_not_performed(self):
        for case in load_cases():
            n = ca_scope.normalize(case["answers"])
            if n["depth"] != "comprehensive":
                continue
            with self.subTest(case=case["name"]):
                resolved = ca_scope.resolve_depth(n, "comprehensive")
                self.assertEqual(resolved["not_performed_items"], {})


class EngagementNameTests(SimpleTestCase):
    def test_names_and_articles(self):
        self.assertEqual(ca_scope.engagement_name("express"), "Express Cybersecurity Assessment")
        self.assertEqual(
            ca_scope.engagement_name("comprehensive"), "Comprehensive Cybersecurity Assessment"
        )
        self.assertEqual(
            ca_scope.engagement_name_with_article("express"), "an Express Cybersecurity Assessment"
        )
        self.assertEqual(
            ca_scope.engagement_name_with_article("comprehensive"),
            "a Comprehensive Cybersecurity Assessment",
        )


class BuildScopeTests(SimpleTestCase):
    def test_record_shape(self):
        scope = ca_scope.build_scope(preset_answers("Hybrid"))
        self.assertEqual(
            list(scope.keys()),
            ["model_version", "depth", "users", "answers", "counts", "cloud", "addons", "adjustments", "resolved"],
        )
        self.assertEqual(scope["depth"], "express")
        self.assertEqual(scope["users"], 600)
        resolved = scope["resolved"]
        self.assertEqual(resolved["band"], "M")
        self.assertEqual(resolved["profile_label"], "Hybrid")
        self.assertEqual(resolved["engagement_name"], "Express Cybersecurity Assessment")
        self.assertEqual(resolved["item_ids"], [row["id"] for row in resolved["items"]])

    def test_resolved_from_the_browser_is_never_trusted(self):
        scope = ca_scope.build_scope(preset_answers("Hybrid"))
        tampered = json.loads(json.dumps(scope))
        tampered["resolved"]["band"] = "XL"
        tampered["resolved"]["items"] = []
        tampered["resolved"]["scoping"] = {}
        rebuilt = ca_scope.rebuild_scope(tampered)
        self.assertEqual(rebuilt["resolved"], scope["resolved"])

    def test_rebuild_of_nothing_is_none(self):
        self.assertIsNone(ca_scope.rebuild_scope(None))
        self.assertIsNone(ca_scope.rebuild_scope({}))
        self.assertIsNone(ca_scope.rebuild_scope("express"))

    def test_only_listed_package_answers_are_kept(self):
        scope = ca_scope.build_scope(preset_answers("Hybrid"), extra={"package_answers": {"WLS-01": "HQ"}})
        # Nothing is listed today, so a stored answer is dropped when the record is read again.
        self.assertNotIn("package_answers", ca_scope.rebuild_scope(scope))
        with mock.patch.dict(ca_scope.PACKAGE_ANSWER_SCHEMA, {"WLS-01": "text"}):
            self.assertEqual(ca_scope.rebuild_scope(scope)["package_answers"], {"WLS-01": "HQ"})


class AdjustmentTests(SimpleTestCase):
    def test_removal_is_listed_as_excluded_by_agreement(self):
        scope = ca_scope.build_scope(
            preset_answers("On-Premises"),
            {"int-iot": {"state": "removed", "reason": "Clinical network freeze", "by": "ben", "at": "2026-12-16"}},
        )
        resolved = scope["resolved"]
        self.assertNotIn("int-iot", resolved["item_ids"])
        self.assertEqual(len(resolved["excluded_by_agreement"]), 1)
        row = resolved["excluded_by_agreement"][0]
        self.assertEqual(row["id"], "int-iot")
        self.assertEqual(row["reason"], "Clinical network freeze")
        self.assertTrue(row["item"])
        self.assertFalse(resolved["scoping"]["internal"]["iot_iomt"])
        self.assertIn("int-iot", scope["adjustments"])

    def test_adjustment_without_a_reason_is_refused(self):
        adjustment = {"int-iot": {"state": "removed", "reason": "  "}}
        with self.assertRaises(ca_scope.CaScopeError):
            ca_scope.build_scope(preset_answers("On-Premises"), adjustment, strict_adjustments=True)
        scope = ca_scope.build_scope(preset_answers("On-Premises"), adjustment)
        self.assertIn("int-iot", scope["resolved"]["item_ids"])
        self.assertEqual(scope["adjustments"], {})
        self.assertEqual(len(scope["resolved"]["dropped_adjustments"]), 1)

    def test_item_whose_condition_is_false_cannot_be_added(self):
        # Cloud-Native has no wireless, so no wireless item applies.
        answers = preset_answers("Cloud-Native", depth="comprehensive")
        self.assertFalse(ca_scope.flags(ca_scope.normalize(answers))["q5"])
        adjustment = {"wl-segmentation": {"state": "added", "reason": "Client asked"}}
        with self.assertRaises(ca_scope.CaScopeError):
            ca_scope.build_scope(answers, adjustment, strict_adjustments=True)
        scope = ca_scope.build_scope(answers, adjustment)
        self.assertNotIn("wl-segmentation", scope["resolved"]["item_ids"])

    def test_adding_a_comprehensive_item_to_an_express_keeps_it_express(self):
        answers = preset_answers("On-Premises")
        plain = ca_scope.build_scope(answers)
        self.assertIn("wl-segmentation", plain["resolved"]["not_performed_items"])
        label = plain["resolved"]["not_performed_items"]["wl-segmentation"]
        self.assertIn(label, plain["resolved"]["not_performed"])

        scope = ca_scope.build_scope(
            answers, {"wl-segmentation": {"state": "added", "reason": "Bought separately"}}
        )
        resolved = scope["resolved"]
        self.assertEqual(scope["depth"], "express")
        self.assertIn("wl-segmentation", resolved["item_ids"])
        self.assertNotIn(label, resolved["not_performed"])
        self.assertTrue(resolved["scoping"]["wireless"]["segmentation"])

    def test_unknown_states_are_dropped(self):
        self.assertEqual(ca_scope.clean_adjustments({"int-iot": {"state": "maybe", "reason": "x"}}), {})
        self.assertEqual(ca_scope.clean_adjustments("nope"), {})


class ScopingFromScopeTests(SimpleTestCase):
    """Spec 5.3: the options each profile and depth ticks."""

    def selected(self, scope):
        scoping = ca_scope.scoping_from_scope(scope)
        return {
            f"{category}.{option}"
            for category, state in scoping.items()
            for option, value in state.items()
            if option != "selected" and value
        }

    def test_fixtures(self):
        with open(FIXTURES / "scoping_cases.json", encoding="utf-8") as handle:
            cases = json.load(handle)
        self.assertEqual(len(cases), 6)
        for case in cases:
            with self.subTest(case=case["name"]):
                scope = ca_scope.build_scope(preset_answers(case["preset"], depth=case["depth"]))
                self.assertEqual(sorted(self.selected(scope)), case["selected"])
                self.assertEqual(scope["resolved"]["option_flags"], case["option_flags"])

    def test_express_leaves_comprehensive_only_options_unticked(self):
        express = self.selected(ca_scope.build_scope(preset_answers("On-Premises")))
        full = self.selected(ca_scope.build_scope(preset_answers("On-Premises", depth="comprehensive")))
        self.assertNotIn("wireless.segmentation", express)
        self.assertNotIn("firewall.rules", express)
        self.assertIn("wireless.segmentation", full)
        self.assertIn("firewall.rules", full)

    def test_backup_option_is_on_every_project(self):
        for name in ca_scope.CA_PRESETS:
            for depth in ("express", "comprehensive"):
                with self.subTest(preset=name, depth=depth):
                    scope = ca_scope.build_scope(preset_answers(name, depth=depth))
                    self.assertIn("internal.virt_backup", self.selected(scope))

    def test_scoping_survives_normalization_unchanged(self):
        for name in ca_scope.CA_PRESETS:
            with self.subTest(preset=name):
                scoping = ca_scope.scoping_from_scope(ca_scope.build_scope(preset_answers(name)))
                self.assertEqual(normalize_project_scoping(scoping), scoping)

    def test_category_selected_follows_its_options(self):
        scoping = ca_scope.scoping_from_scope(ca_scope.build_scope(preset_answers("Cloud-Native")))
        for category, state in scoping.items():
            ticked = any(value for key, value in state.items() if key != "selected")
            self.assertEqual(state["selected"], ticked, category)

    def test_no_scope_gives_default_scoping(self):
        self.assertEqual(ca_scope.scoping_from_scope(None), default_project_scoping())


class ScopingDifferenceTests(SimpleTestCase):
    def test_no_differences_when_scoping_matches(self):
        scope = ca_scope.build_scope(preset_answers("Hybrid"))
        self.assertEqual(ca_scope.scoping_differences(scope, scope["resolved"]["scoping"]), [])

    def test_differences_are_listed_both_ways(self):
        scope = ca_scope.build_scope(preset_answers("On-Premises"))
        scoping = json.loads(json.dumps(scope["resolved"]["scoping"]))
        scoping["wireless"]["segmentation"] = True
        scoping["external"]["dns"] = False
        differences = {
            (row["category"], row["option"]): row for row in ca_scope.scoping_differences(scope, scoping)
        }
        self.assertEqual(set(differences), {("wireless", "segmentation"), ("external", "dns")})
        self.assertFalse(differences[("wireless", "segmentation")]["in_scope"])
        self.assertTrue(differences[("wireless", "segmentation")]["selected"])
        self.assertTrue(differences[("external", "dns")]["in_scope"])
        self.assertFalse(differences[("external", "dns")]["selected"])

    def test_legacy_project_has_no_differences(self):
        self.assertEqual(ca_scope.scoping_differences(None, default_project_scoping()), [])


class ScopingConfigurationTests(SimpleTestCase):
    def test_legacy_configuration_is_what_it_was(self):
        legacy = project_scoping_configuration(False)
        self.assertEqual(
            {category: list(config["options"]) for category, config in legacy.items()},
            {
                "external": ["osint", "dns", "nexpose", "web"],
                "internal": ["nexpose", "iot_iomt", "endpoint", "snmp", "sql"],
                "iam": ["ad", "ad_attack_paths", "password"],
                "wireless": ["walkthru", "segmentation"],
                "firewall": ["os", "configuration"],
                "cloud": ["cloud_management", "iam_management", "system_configuration"],
            },
        )
        self.assertEqual(legacy["internal"]["options"]["sql"], PROJECT_SCOPING_CONFIGURATION["internal"]["options"]["sql"])

    def test_new_model_configuration(self):
        new = project_scoping_configuration(True)
        self.assertEqual(list(new["cloud"]["options"]), list(CA_CLOUD_PLATFORM_OPTIONS))
        for option in ("shares", "virt_backup", "system_configuration", "db_benchmark"):
            self.assertIn(option, new["internal"]["options"])
        self.assertIn("entra_identity", new["iam"]["options"])
        self.assertIn("rules", new["firewall"]["options"])
        self.assertEqual(new["internal"]["options"]["sql"], "Database")

    def test_legacy_cloud_still_forces_system_configuration(self):
        scoping = normalize_project_scoping({"cloud": {"selected": True, "cloud_management": True}})
        self.assertTrue(scoping["cloud"]["system_configuration"])

    def test_platform_cloud_does_not_force_system_configuration(self):
        scoping = normalize_project_scoping({"cloud": {"selected": True, "m365": True}})
        self.assertFalse(scoping["cloud"]["system_configuration"])


class ScopingFileParserTests(SimpleTestCase):
    """Form spec 9.3: the file is untrusted input."""

    def scoping_file(self, name="Hybrid / comprehensive / M"):
        return json.loads(json.dumps(case_named(name)["expected"]["scoping_file"]))

    def test_valid_file_resolves_to_the_same_scope(self):
        case = case_named("Hybrid / comprehensive / M")
        parsed = ca_scope.parse_upload(json.dumps(case["expected"]["scoping_file"]).encode())
        self.assertEqual(parsed["kind"], "scoping_file")
        self.assertEqual(parsed["warnings"], [])
        scope = ca_scope.build_scope(parsed["answers"])
        self.assertEqual(scope["depth"], "comprehensive")
        self.assertEqual(scope["resolved"]["band"], "M")
        self.assertEqual(scope["resolved"]["profile_label"], case["expected"]["profile_label"])
        self.assertEqual(scope["resolved"]["items"], case["expected"]["items"])

    def test_wrong_schema_is_rejected(self):
        data = self.scoping_file()
        data["schema"] = "someone.else"
        with self.assertRaises(ca_scope.CaScopeError):
            ca_scope.parse_scoping_file(data)

    def test_newer_version_is_rejected(self):
        data = self.scoping_file()
        data["schema_version"] = 2
        with self.assertRaises(ca_scope.CaScopeError) as raised:
            ca_scope.parse_upload(json.dumps(data).encode())
        self.assertIn("version 2", str(raised.exception))

    def test_version_true_is_not_version_one(self):
        data = self.scoping_file()
        data["schema_version"] = True
        with self.assertRaises(ca_scope.CaScopeError):
            ca_scope.parse_scoping_file(data)

    def test_not_json_is_rejected(self):
        with self.assertRaises(ca_scope.CaScopeError):
            ca_scope.parse_upload(b"<html>not json</html>")
        with self.assertRaises(ca_scope.CaScopeError):
            ca_scope.parse_upload(b"\xff\xfe\x00bad")

    def test_oversized_scoping_file_is_rejected(self):
        data = self.scoping_file()
        data["padding"] = "x" * (ca_scope.CA_SCOPING_FILE_MAX_BYTES + 1)
        with self.assertRaises(ca_scope.CaScopeError) as raised:
            ca_scope.parse_upload(json.dumps(data).encode())
        self.assertIn("200 KB", str(raised.exception))

    def test_hostile_values_are_cleaned(self):
        answers, warnings = ca_scope.answers_from_record(
            {
                "depth": "<script>",
                "users": "1e99",
                "answers": {"q1": "yes", "q2": 1, "q6": True, "providers": ["azure", "<script>", "aws", 7]},
                "counts": {"facilities": -5, "extAddr": "zzz", "firewalls": 10 ** 12},
                "addons": {"dbEngines": 10 ** 12},
            }
        )
        # Only JSON true is true.
        self.assertFalse(answers["q1"])
        self.assertFalse(answers["q2"])
        self.assertTrue(answers["q6"])
        self.assertEqual(sorted(key for key, on in answers["providers"].items() if on), ["aws", "azure"])
        # Neither the depth nor the user count is assumed.
        self.assertIsNone(answers["depth"])
        self.assertIsNone(answers["users"])
        self.assertEqual(answers["facilities"], 1)
        self.assertEqual(answers["extAddr"], "16")
        self.assertEqual(answers["firewalls"], 1000000)
        self.assertEqual(answers["dbEngines"], 1000000)
        self.assertEqual(len(warnings), 2)
        # And it still resolves.
        ca_scope.build_scope(answers)

    def test_text_is_stripped_of_control_characters(self):
        data = self.scoping_file()
        data["contact"] = {"organization": "Acme\x00 Health\r\n" + "x" * 500}
        parsed = ca_scope.parse_scoping_file(data)
        self.assertNotIn("\x00", parsed["organization"])
        self.assertNotIn("\n", parsed["organization"])
        self.assertLessEqual(len(parsed["organization"]), 120)


class EngagementPackageParserTests(SimpleTestCase):
    def record(self):
        scope = ca_scope.build_scope(
            preset_answers("Hybrid", depth="comprehensive"),
            {"int-iot": {"state": "removed", "reason": "Agreed"}},
        )
        return json.loads(json.dumps({key: scope[key] for key in scope if key != "resolved"}))

    def test_scope_at_the_top_level(self):
        parsed = ca_scope.parse_upload(json.dumps(self.record()).encode())
        self.assertEqual(parsed["kind"], "engagement_package")
        self.assertIsNone(parsed["package_answers"])
        self.assertIn("int-iot", parsed["adjustments"])
        scope = ca_scope.build_scope(parsed["answers"], parsed["adjustments"])
        self.assertEqual(scope["depth"], "comprehensive")
        self.assertNotIn("int-iot", scope["resolved"]["item_ids"])

    def test_scope_under_a_scope_key_keeps_only_listed_client_answers(self):
        package = {
            "scope": self.record(),
            "answers": {"WLS-01": "Headquarters", "NET-09": {"nested": "x"}},
            "secrets": {"x": "y"},
        }
        parsed = ca_scope.parse_engagement_package(package)
        self.assertIsNone(parsed["package_answers"])
        self.assertTrue([w for w in parsed["warnings"] if "2 client answers" in w])
        self.assertNotIn("secrets", parsed)
        with mock.patch.dict(ca_scope.PACKAGE_ANSWER_SCHEMA, {"WLS-01": "text", "NET-09": "text"}):
            parsed = ca_scope.parse_engagement_package(package)
        # Listed and the right kind is kept; listed and the wrong kind is not.
        self.assertEqual(parsed["package_answers"], {"WLS-01": "Headquarters"})

    def test_package_without_a_scope_is_rejected(self):
        for bad in ({}, {"answers": {}}, {"depth": "express"}, [], "text"):
            with self.subTest(bad=bad):
                with self.assertRaises(ca_scope.CaScopeError):
                    ca_scope.parse_engagement_package(bad)


class QuestionGateTests(SimpleTestCase):
    def test_gates_have_the_keys_the_panel_reads(self):
        gates = ca_scope.question_gates(preset_answers("Cloud-Native"))
        for key in ("open", "locked_yes", "internal", "platforms", "providers"):
            self.assertIn(key, gates)
