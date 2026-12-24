"""Tests for the typed fields, benchmark values and wireless files of model spec 7.6, 7.7, 7.9 and 5.8.

The definitions under test add data and a card; none of them is scored. All
fixtures are made up.
"""

# Standard Libraries
import json

# Django Imports
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client, SimpleTestCase, TestCase
from django.urls import reverse

# Ghostwriter Libraries
from ghostwriter.factories import MgrFactory
from ghostwriter.rolodex import option_cards, option_uploads
from ghostwriter.rolodex.scoring import benchmarks, typed_fields, wireless_extra
from ghostwriter.rolodex.scoring.context import build_scoring_context
from ghostwriter.rolodex.tests.test_scoring_registry import ca_project, registered
from ghostwriter.rolodex.tests.test_wireless_facilities import page_rows
from ghostwriter.rolodex.workbook_defaults import WORKBOOK_DEFAULTS
from ghostwriter.rolodex.workbook_entry import AREA_FIELDS, FIREWALL_SUMMARY_FIELDS, OSINT_FIELDS

PASSWORD = "SuperNaturalReporting!"

ALL_DEFINITIONS = benchmarks.DEFINITIONS + wireless_extra.DEFINITIONS + typed_fields.DEFINITIONS

# The keys the existing normaliser (``_normalize_area_payload``) and the
# workbook defaults own, per area. Those of the Nexpose, SNMP, password and
# wireless branches are written out here as that function names them.
OWNED_KEYS = {
    "osint": set(OSINT_FIELDS),
    "external_nexpose": {
        "total",
        "total_high",
        "total_med",
        "total_low",
        "unique",
        "unique_high_med",
        "unique_majority",
        "unique_majority_sub",
        "unique_minority",
        "majority_type",
        "unique_majority_sub_info",
        "minority_type",
    },
    "snmp": {"total_strings", "total_systems", "read_write_access", "subnets"},
    "password": {"policies", "removed_ad_domains"},
    "firewall": set(FIREWALL_SUMMARY_FIELDS) | {"devices"},
    "wireless": {
        "open_count",
        "psk_count",
        "hidden_count",
        "rogue_count",
        "rogue_signals",
        "weak_psks",
        "802_1x_used",
        "internal_access",
        "wep_inuse",
        "wep_confirm",
        "wep_key_cracked",
    },
    "cloud_config": set(AREA_FIELDS["cloud_config"]),
    "system_config": set(AREA_FIELDS["system_config"]) | {"total_pass", "total_fail"},
    "db_benchmark": set(),
}
for _area_key, _owned in OWNED_KEYS.items():
    _owned.update(WORKBOOK_DEFAULTS.get(_area_key, {}).keys())

ROGUE_FLAGS = {"rogue_validation": True, "client_networks": True, "psk_crack": True}


def wireless_context(depth="comprehensive", **flags):
    values = dict(ROGUE_FLAGS)
    values.update(flags)
    return {
        "is_ca_model": True,
        "depth": depth,
        "is_express": depth == "express",
        "option_flags": {"wireless.walkthru": values},
    }


def rogue_row(bssid, result, ssid="Lobby", reason="Strong signal; not client gear", **lease):
    row = {"BSSID": bssid, "SSID": ssid, "Result": result, "RogueReason": reason}
    row.update(lease)
    return row


ROGUE_ROWS = [
    rogue_row(
        "AA:BB:CC:00:00:01",
        "Confirmed",
        ssid="Free-WiFi",
        MatchRule="window",
        LeaseIP="10.20.30.41",
        LeaseHostName="ap-lab-01",
        Scope="10.20.30.0",
    ),
    rogue_row("AA:BB:CC:00:00:02", "Probable", ssid="Print-Setup", MatchRule="oui+hostname", LeaseIP="10.20.30.42"),
    rogue_row("AA-BB-CC-00-00-03", "Probable", ssid="Camera-7"),
    rogue_row("AA:BB:CC:00:00:04", "Not found", ssid="Neighbour-1"),
    rogue_row("AA:BB:CC:00:00:05", "Not found", ssid="Neighbour-2"),
    rogue_row(
        "AA:BB:CC:00:00:06", "Client equipment", ssid="Staff-Test", reason="Unapproved SSID on client gear"
    ),
    rogue_row(
        "AA:BB:CC:00:00:07", "Client equipment", ssid="Staff-Test", reason="Unapproved SSID on client gear"
    ),
    rogue_row(
        "AA:BB:CC:00:00:08",
        "Client equipment",
        ssid="Old-Guest",
        reason="Unapproved SSID on client gear (de-cloaked: Old-Guest)",
    ),
]

PSK_ROWS = [
    {
        "SSID": "Clinic-Staff",
        "Crypt": "WPA2-PSK",
        "Capture": "handshake",
        "Method": "disconnect",
        "Result": "Recovered",
        "Tier": "2",
        "CandidatesTried": "412000",
        "Seconds": "1864",
        "TiersRun": "1,2",
        "TiersSkipped": "",
    },
    {
        "SSID": "Clinic-Devices",
        "Crypt": "WPA2-PSK",
        "Capture": "pmkid",
        "Method": "request",
        "Result": "Resisted",
        "Tier": "",
        "CandidatesTried": "9500000",
        "Seconds": "43200",
        "TiersRun": "1,2,3,4",
        "TiersSkipped": "",
    },
    {"SSID": "Clinic-Lab", "Capture": "unverified", "Method": "listen", "Result": "No usable capture"},
    {"SSID": "Clinic-New", "Crypt": "WPA3-SAE", "Capture": "none", "Method": "", "Result": "Not attempted"},
]


def wireless(area=None, rogue=None, psk=None, **context):
    artifacts = {}
    if rogue is not None:
        artifacts[wireless_extra.ROGUE_VALIDATION.artifact_key] = rogue
    if psk is not None:
        artifacts[wireless_extra.PSK_CRACK.artifact_key] = psk
    return wireless_extra.derive_wireless_extra(dict(area or {}), artifacts, wireless_context(**context))


class DefinitionShapeTests(SimpleTestCase):
    def test_none_of_the_definitions_is_scored_or_raises_cap_entries(self):
        for definition in ALL_DEFINITIONS:
            with self.subTest(option=definition.option_id):
                self.assertIsNone(definition.score)
                self.assertIsNone(definition.cap)
                self.assertIsNone(definition.cap_section)
                self.assertEqual(tuple(definition.metric_keys), ())
                self.assertEqual(dict(definition.cap_defaults), {})
                self.assertFalse(
                    any(section.get("type") == "scores" for section in definition.card["sections"])
                )

    def test_options_and_workbook_keys(self):
        self.assertEqual(
            [(definition.option_id, definition.workbook_key) for definition in ALL_DEFINITIONS],
            [
                ("cloud.m365", "cloud_config"),
                ("cloud.azure", "cloud_config"),
                ("cloud.aws", "cloud_config"),
                ("cloud.oci", "cloud_config"),
                ("cloud.gcp", "cloud_config"),
                ("internal.system_configuration", "system_config"),
                ("internal.db_benchmark", "db_benchmark"),
                ("wireless.walkthru", "wireless"),
                ("external.osint", "osint"),
                ("external.nexpose", "external_nexpose"),
                ("internal.snmp", "snmp"),
                ("iam.password", "password"),
                ("firewall.rules", "firewall"),
            ],
        )
        self.assertNotIn("internal.nexpose", [definition.option_id for definition in ALL_DEFINITIONS])

    @staticmethod
    def card_keys(definition):
        """The top-level workbook keys a card lets the analyst type."""

        keys = set()
        for section in definition.card["sections"]:
            if section.get("type") == "fields":
                keys.update(field["path"].split(".")[0] for field in section["fields"])
            elif section.get("type") == "list":
                keys.add(section["path"].split(".")[0])
        return keys

    def test_no_card_or_derive_takes_a_key_the_existing_normaliser_owns(self):
        context = wireless_context()
        context["scoping"] = {"cloud": {"selected": True}}
        for definition in ALL_DEFINITIONS:
            with self.subTest(option=definition.option_id):
                owned = OWNED_KEYS[definition.workbook_key]
                self.assertEqual(self.card_keys(definition) & owned, set())
                # With nothing typed and nothing uploaded, no derive returns an owned key.
                returned = set(definition.derive({}, {}, context))
                self.assertEqual(returned & owned, set())

    def test_firewall_complexity_keys_are_left_alone(self):
        keys = self.card_keys(typed_fields.FIREWALL_RULES)
        self.assertEqual(keys, {"rules_total", "rules_no_reason", "rules_any_any"})
        self.assertNotIn("complexity_count", keys)
        derived = typed_fields.derive_firewall_rules({"complexity_count": 4, "rules_total": 120}, {}, {})
        self.assertNotIn("complexity_count", derived)
        self.assertEqual(
            {key: derived[key] for key in ("rules_total", "rules_no_reason", "rules_any_any", "rule_review_source")},
            {"rules_total": 120, "rules_no_reason": None, "rules_any_any": None, "rule_review_source": "typed"},
        )

    def test_flags_on_the_typed_cards(self):
        self.assertEqual(typed_fields.OSINT_CARD["sections"][0]["flag"], "depth_pass")
        self.assertEqual(
            [field["path"] for field in typed_fields.OSINT_CARD["sections"][0]["fields"]],
            ["breach_accounts", "breach_with_password", "usernames_enumerated"],
        )
        self.assertTrue(all(section["flag"] == "validation" for section in typed_fields.VALIDATED_CARD["sections"]))
        rows = next(section for section in typed_fields.VALIDATED_CARD["sections"] if section["type"] == "list")
        self.assertEqual((rows["type"], rows["path"]), ("list", "validated_exploitable_rows"))
        self.assertEqual(tuple(field["path"] for field in rows["fields"]), typed_fields.VALIDATED_ROW_FIELDS)
        snmp = typed_fields.SNMP_CARD["sections"][0]
        self.assertEqual(snmp["flag"], "write_tested")
        self.assertEqual(snmp["fields"][0]["choices"], ["Confirmed", "Refused", "Not restored"])


class TypedFieldTests(SimpleTestCase):
    def test_typed_values_are_kept_and_missing_ones_are_none(self):
        self.assertEqual(
            typed_fields.derive_osint_depth({"breach_accounts": 14, "total_leaks": 3}, {}, {}),
            {"breach_accounts": 14, "breach_with_password": None, "usernames_enumerated": None},
        )
        rows = [{"host": "web-01.example.test", "vulnerability": "Default login", "how_confirmed": "Logged in"}]
        self.assertEqual(
            typed_fields.derive_validated({"validated_tested": 5, "validated_exploitable_rows": rows}, {}, {}),
            {
                "validated_tested": 5,
                "validated_exploitable": None,
                "validated_exploitable_rows": rows,
                "validated_tested_typed": 5,
                "validated_exploitable_typed": None,
                "validated_exploitable_rows_typed": rows,
                "validated_not_tested": None,
                "validation_source": "typed",
                "warnings": [],
            },
        )
        self.assertEqual(typed_fields.derive_validated({}, {}, {})["validated_exploitable_rows"], [])

    def test_write_tested_follows_the_flag(self):
        on = {"option_flags": {"internal.snmp": {"write_tested": True}}}
        off = {"option_flags": {"internal.snmp": {"write_tested": False}}}
        self.assertEqual(
            typed_fields.derive_snmp_write({"write_result": "Refused", "write_tested": False}, {}, on),
            {"write_tested": True, "write_result": "Refused"},
        )
        self.assertEqual(
            typed_fields.derive_snmp_write({"write_tested": True}, {}, off),
            {"write_tested": False, "write_result": None},
        )
        self.assertFalse(typed_fields.derive_snmp_write({}, {}, {})["write_tested"])
        self.assertIsNone(typed_fields.derive_snmp_write({"write_result": "Invented"}, {}, on)["write_result"])

    def test_password_counts_from_the_per_domain_values(self):
        policies = [
            {"domain_name": "corp.example.test", "admin_cracked": {"confirm": "Yes", "count": 3}, "lanman_stored": "Yes"},
            {"domain_name": "lab.example.test", "admin_cracked": {"confirm": "No", "count": 0}, "lanman_stored": "No"},
            {"domain_name": "old.example.test", "admin_cracked": {"confirm": "Yes", "count": 1}, "lanman_stored": "Yes"},
            {"domain_name": "new.example.test", "admin_cracked": {"confirm": "Yes", "count": 0}},
            "not a policy",
        ]
        self.assertEqual(
            typed_fields.derive_password_counts({"policies": policies}, {}, {}),
            {"admin_cracked_count": 2, "lanman_count": 2},
        )

    def test_password_counts_are_recomputed_and_none_without_data(self):
        stale = {"admin_cracked_count": 9, "lanman_count": 9}
        for policies in (None, [], [{"domain_name": "corp.example.test", "min_length": 8}]):
            with self.subTest(policies=policies):
                self.assertEqual(
                    typed_fields.derive_password_counts(dict(stale, policies=policies), {}, {}),
                    {"admin_cracked_count": None, "lanman_count": None},
                )
        # One of the two answered: the other stays not assessed, and a "No" is a real 0.
        self.assertEqual(
            typed_fields.password_counts([{"domain_name": "corp.example.test", "lanman_stored": "No"}]),
            {"admin_cracked_count": None, "lanman_count": 0},
        )
        # A domain listed twice counts once; the later row is the one in force.
        self.assertEqual(
            typed_fields.password_counts(
                [
                    {"domain_name": "corp.example.test", "admin_cracked": {"confirm": "Yes", "count": 2}},
                    {"domain_name": "corp.example.test", "admin_cracked": {"confirm": "No"}},
                ]
            )["admin_cracked_count"],
            0,
        )


class CloudBenchmarkTests(SimpleTestCase):
    def context(self, **flags):
        option_flags = {"cloud.m365": {"cis_level": "1+2"}, "cloud.azure": {"cis_level": "1"}}
        option_flags.update(flags)
        return {
            "scoping": {"cloud": {"selected": True, "m365": True, "azure": True, "aws": False}},
            "option_flags": option_flags,
        }

    def area(self):
        return {
            "pass": 1,
            "fail": 2,
            "platforms": {
                "m365": {
                    "cis_level": "1+2",
                    "pass": 80,
                    "fail": 20,
                    "manual": 6,
                    "not_assessed": 2,
                    "failed_cis_refs": "1.1.3, 5.2.2.1\n6.1.2 (L1),,1.1.3\n",
                },
                "azure": {"pass": 40, "fail": 10},
                "aws": {"cis_level": "1", "pass": 500, "fail": 400, "failed_cis_refs": "2.1.1"},
            },
        }

    def test_two_platforms_in_scope_and_one_out(self):
        values = benchmarks.derive_cloud_benchmarks(self.area(), {}, self.context())
        self.assertEqual([entry["platform"] for entry in values["benchmarks"]], ["m365", "azure"])
        self.assertEqual(
            values["benchmarks"][0],
            {
                "platform": "m365",
                "cis_level": "1+2",
                "cis_level_label": "Levels 1 and 2",
                "benchmark": None,
                "pass": 80,
                "fail": 20,
                "manual": 6,
                "not_assessed": 2,
                "not_applicable": None,
                "checked": 100,
                "failed_cis_refs": ["1.1.3", "5.2.2.1", "6.1.2 (L1)"],
                # Typed on the card: no result file is uploaded.
                "source": "typed",
                "unresolved": None,
                # Counts read from result files nobody has verified are provisional. These were typed.
                "provisional": False,
            },
        )
        azure = values["benchmarks"][1]
        self.assertEqual((azure["cis_level"], azure["cis_level_label"]), ("1", "Level 1"))
        self.assertEqual((azure["checked"], azure["manual"], azure["failed_cis_refs"]), (50, None, []))
        # The sums leave out the platform that is not in scope.
        self.assertEqual((values["pass"], values["fail"], values["checked"]), (120, 30, 150))
        # Its typed values are kept all the same.
        self.assertEqual(values["platforms"]["aws"]["pass"], 500)
        self.assertEqual(values["platforms"]["aws"]["failed_cis_refs_list"], ["2.1.1"])
        self.assertNotIn("oci", values["platforms"])

    def test_typed_values_survive_and_the_posted_refs_are_stored_as_posted(self):
        area = self.area()
        values = benchmarks.derive_cloud_benchmarks(area, {}, self.context())
        m365 = values["platforms"]["m365"]
        self.assertEqual(m365["failed_cis_refs"], "1.1.3, 5.2.2.1\n6.1.2 (L1),,1.1.3\n")
        self.assertEqual(m365["failed_cis_refs_list"], ["1.1.3", "5.2.2.1", "6.1.2 (L1)"])
        self.assertEqual((m365["pass"], m365["fail"], m365["manual"], m365["not_assessed"]), (80, 20, 6, 2))
        # Running it again on its own result changes nothing.
        again = benchmarks.derive_cloud_benchmarks(dict(area, **values), {}, self.context())
        self.assertEqual(again, values)

    def test_sums_are_left_alone_when_nothing_is_typed(self):
        area = {"pass": 77, "fail": 5, "platforms": {"aws": {"pass": 500, "fail": 400}}}
        values = benchmarks.derive_cloud_benchmarks(area, {}, self.context())
        self.assertNotIn("pass", values)
        self.assertNotIn("fail", values)
        self.assertEqual(values["checked"], 82)
        self.assertEqual([entry["pass"] for entry in values["benchmarks"]], [None, None])
        self.assertEqual([entry["checked"] for entry in values["benchmarks"]], [None, None])
        # Nothing typed and nothing there before: no count is invented.
        empty = benchmarks.derive_cloud_benchmarks({}, {}, self.context())
        self.assertNotIn("pass", empty)
        self.assertIsNone(empty["checked"])

    def test_one_side_typed_replaces_that_side_only(self):
        area = {"pass": 77, "fail": 5, "platforms": {"m365": {"pass": 60}}}
        values = benchmarks.derive_cloud_benchmarks(area, {}, self.context())
        self.assertEqual(values["pass"], 60)
        self.assertNotIn("fail", values)
        self.assertIsNone(values["platforms"]["m365"]["checked"])

    def test_cis_level_is_pre_filled_from_the_scope_while_empty(self):
        values = benchmarks.derive_cloud_benchmarks({}, {}, self.context())
        self.assertEqual(values["platforms"]["m365"]["cis_level"], "1+2")
        self.assertEqual(values["platforms"]["m365"]["cis_level_label"], "Levels 1 and 2")
        self.assertEqual(values["platforms"]["azure"]["cis_level"], "1")
        # A level the assessor chose is not replaced.
        typed = {"platforms": {"m365": {"cis_level": "1"}}}
        self.assertEqual(
            benchmarks.derive_cloud_benchmarks(typed, {}, self.context())["platforms"]["m365"]["cis_level"], "1"
        )
        # No flag for the platform: nothing to offer.
        bare = benchmarks.derive_cloud_benchmarks({}, {}, {"scoping": {"cloud": {"selected": True, "gcp": True}}})
        self.assertIsNone(bare["platforms"]["gcp"]["cis_level"])
        self.assertIsNone(bare["platforms"]["gcp"]["cis_level_label"])

    def test_nothing_in_scope(self):
        for scoping in ({}, {"cloud": {"selected": False, "m365": True}}):
            with self.subTest(scoping=scoping):
                values = benchmarks.derive_cloud_benchmarks({}, {}, {"scoping": scoping})
                self.assertEqual(values["benchmarks"], [])
                self.assertEqual(values["platforms"], {})

    def test_failed_cis_refs_parsing(self):
        self.assertEqual(benchmarks.parse_cis_refs("1.1.1,1.1.2\r\n 2.3 ;2.4\n\n"), ["1.1.1", "1.1.2", "2.3", "2.4"])
        self.assertEqual(benchmarks.parse_cis_refs([" 1.1.1 ", "", None, "1.1.1", 5.2]), ["1.1.1", "5.2"])
        self.assertEqual(benchmarks.parse_cis_refs(None), [])
        self.assertEqual(benchmarks.parse_cis_refs("  "), [])

    def test_every_cloud_card_types_its_own_platform_block(self):
        self.assertIs(benchmarks.derive_cloud_benchmarks, benchmarks.CLOUD_DEFINITIONS[0].derive)
        for definition in benchmarks.CLOUD_DEFINITIONS:
            with self.subTest(option=definition.option_id):
                self.assertIs(definition.derive, benchmarks.derive_cloud_benchmarks)
                fields = definition.card["sections"][0]["fields"]
                prefix = f"platforms.{definition.option}."
                self.assertEqual(
                    [field["path"] for field in fields],
                    [
                        prefix + name
                        for name in (
                            "cis_level", "benchmark", "pass", "fail", "manual", "not_assessed", "failed_cis_refs"
                        )
                    ],
                )
                self.assertEqual([choice[0] for choice in fields[0]["choices"]], ["1", "1+2"])
                self.assertEqual(fields[1]["type"], "text")
                self.assertEqual(fields[6]["type"], "textarea")


class OtherBenchmarkTests(SimpleTestCase):
    def test_system_configuration_adds_to_the_existing_counts(self):
        area = {"average_pass": 145, "average_fail": 23, "unique_pass": 110, "cis_level": "1", "manual": 4}
        self.assertEqual(
            benchmarks.derive_system_configuration(area, {}, {}),
            {"cis_level": "1", "cis_level_label": "Level 1", "manual": 4, "not_assessed": None, "checked": 168},
        )
        self.assertEqual(
            benchmarks.derive_system_configuration({"average_pass": 145}, {}, {}),
            {"cis_level": None, "cis_level_label": None, "manual": None, "not_assessed": None, "checked": None},
        )
        fields = benchmarks.SYSTEM_CONFIGURATION_CARD["sections"][0]["fields"]
        self.assertEqual([field["path"] for field in fields], ["cis_level", "manual", "not_assessed"])

    def test_db_benchmark_totals(self):
        area = {
            "instances": [
                {"engine": "PostgreSQL", "version": "15", "benchmark": "CIS PostgreSQL 15 v1.1", "pass": 60, "fail": 12},
                {"engine": "SQL Server", "version": "2019", "benchmark": "CIS SQL Server 2019", "pass": 41, "fail": 9},
                {"engine": "MySQL", "version": "8.0", "benchmark": "CIS MySQL 8.0", "pass": None, "fail": None},
            ]
        }
        self.assertEqual(
            benchmarks.derive_db_benchmark(area, {}, {}),
            {"instance_count": 3, "pass_total": 101, "fail_total": 21, "checked": 122, "incomplete_count": 1},
        )
        self.assertEqual(
            benchmarks.derive_db_benchmark({"instances": []}, {}, {}),
            {
                "instance_count": None,
                "pass_total": None,
                "fail_total": None,
                "checked": None,
                "incomplete_count": None,
            },
        )
        self.assertEqual(benchmarks.derive_db_benchmark({}, {}, {})["instance_count"], None)
        listed = benchmarks.DB_BENCHMARK_CARD["sections"][0]
        self.assertEqual((listed["type"], listed["path"]), ("list", "instances"))
        self.assertEqual(
            [field["path"] for field in listed["fields"]], ["engine", "version", "benchmark", "pass", "fail"]
        )


class RogueValidationTests(SimpleTestCase):
    def test_counts_from_the_file(self):
        values = wireless(rogue=ROGUE_ROWS)
        self.assertEqual(values["rogue_validation"], "performed")
        self.assertEqual(
            (values["rogue_confirmed"], values["rogue_probable"], values["rogue_not_found"]), (1, 2, 2)
        )
        self.assertEqual(values["warnings"], [])
        self.assertEqual(
            values["rogue_confirmed_rows"],
            [
                {
                    "ssid": "Free-WiFi",
                    "bssid": "AA:BB:CC:00:00:01",
                    "address": "10.20.30.41",
                    "host_name": "ap-lab-01",
                    "scope": "10.20.30.0",
                    "raised": False,
                    # The facility whose file holds the row: none for a file that names none.
                    "facility": None,
                }
            ],
        )
        self.assertEqual(
            [row["bssid"] for row in values["rogue_probable_rows"]], ["AA:BB:CC:00:00:02", "AA:BB:CC:00:00:03"]
        )

    def test_client_equipment_is_left_out_of_the_three_results(self):
        values = wireless(rogue=ROGUE_ROWS)
        counted = values["rogue_confirmed"] + values["rogue_probable"] + values["rogue_not_found"]
        self.assertEqual(counted, 5)
        self.assertEqual(values["undeclared_count"], 2)
        self.assertEqual(
            values["undeclared_networks"],
            [{"name": "Staff-Test", "facility": None}, {"name": "Old-Guest", "facility": None}],
        )
        self.assertTrue(all(set(entry) == {"name", "facility"} for entry in values["undeclared_networks"]))

    def test_one_facility_names_the_undeclared_networks_facility(self):
        one = wireless({"facilities": [{"name": "Main Clinic", "address": "1 Example Street"}]}, rogue=ROGUE_ROWS)
        self.assertEqual([entry["facility"] for entry in one["undeclared_networks"]], ["Main Clinic", "Main Clinic"])
        two = wireless({"facilities": [{"name": "Main Clinic"}, {"name": "Annex"}]}, rogue=ROGUE_ROWS)
        self.assertEqual([entry["facility"] for entry in two["undeclared_networks"]], [None, None])

    def test_not_performed_when_the_flag_is_off_or_on_an_express(self):
        for context in ({"rogue_validation": False}, {"depth": "express"}):
            with self.subTest(context=context):
                values = wireless({"rogue_not_windows_dhcp": True}, rogue=ROGUE_ROWS, **context)
                self.assertEqual(values["rogue_validation"], "not_performed")
                for key in ("rogue_confirmed", "rogue_probable", "rogue_not_found", "undeclared_count"):
                    self.assertIsNone(values[key])
                self.assertEqual(values["undeclared_networks"], [])
                self.assertEqual(values["warnings"], [])

    def test_not_possible_when_every_row_is_not_validated(self):
        rows = [
            rogue_row("AA:BB:CC:00:00:01", "Not validated"),
            rogue_row("AA:BB:CC:00:00:06", "Not validated", ssid="Staff-Test", reason="Unapproved SSID on client gear"),
        ]
        values = wireless(rogue=rows)
        self.assertEqual(values["rogue_validation"], "not_possible")
        self.assertEqual(
            (values["rogue_confirmed"], values["rogue_probable"], values["rogue_not_found"]), (None, None, None)
        )
        # The undeclared network is still a finding: the reason column says what the row is.
        self.assertEqual(values["undeclared_count"], 1)
        self.assertEqual(values["undeclared_networks"], [{"name": "Staff-Test", "facility": None}])

    def test_not_possible_when_addresses_are_not_served_from_windows(self):
        values = wireless({"rogue_not_windows_dhcp": True})
        self.assertEqual(values["rogue_validation"], "not_possible")
        self.assertIsNone(values["rogue_confirmed"])
        self.assertEqual(values["warnings"], [])
        # A file with results beside the tick box is pointed out, and not counted.
        both = wireless({"rogue_not_windows_dhcp": True}, rogue=ROGUE_ROWS)
        self.assertEqual(both["rogue_validation"], "not_possible")
        self.assertIsNone(both["rogue_confirmed"])
        self.assertEqual(len(both["warnings"]), 1)
        self.assertIn("not served from Windows", both["warnings"][0])

    def test_flag_on_and_no_file_is_not_performed_with_a_warning(self):
        values = wireless()
        self.assertEqual(values["rogue_validation"], "not_performed")
        self.assertEqual(
            (values["rogue_confirmed"], values["rogue_probable"], values["rogue_not_found"]), (None, None, None)
        )
        self.assertIsNone(values["undeclared_count"])
        self.assertEqual(len(values["warnings"]), 1)
        self.assertIn("no validation file", values["warnings"][0])

    def test_file_with_no_rows_is_performed_with_nothing_found(self):
        values = wireless(rogue=[])
        self.assertEqual(values["rogue_validation"], "performed")
        self.assertEqual(
            (values["rogue_confirmed"], values["rogue_probable"], values["rogue_not_found"]), (0, 0, 0)
        )
        self.assertEqual(values["undeclared_count"], 0)

    def test_raising_a_probable_with_a_note_moves_it_to_confirmed(self):
        raised = [{"bssid": "aa-bb-cc-00-00-02", "note": "Lease is a consumer router in the print room", "by": "analyst"}]
        values = wireless({"rogue_raised": raised}, rogue=ROGUE_ROWS)
        self.assertEqual(
            (values["rogue_confirmed"], values["rogue_probable"], values["rogue_not_found"]), (2, 1, 2)
        )
        self.assertEqual(values["warnings"], [])
        self.assertEqual(
            [(row["bssid"], row["raised"]) for row in values["rogue_confirmed_rows"]],
            [("AA:BB:CC:00:00:01", False), ("AA:BB:CC:00:00:02", True)],
        )
        self.assertEqual([row["bssid"] for row in values["rogue_probable_rows"]], ["AA:BB:CC:00:00:03"])
        # What the assessor typed is handed back as it was, stamp and all.
        self.assertEqual(values["rogue_raised"], raised)

    def test_raising_without_a_note_does_not_move_it_and_is_named(self):
        raised = [{"bssid": "AA:BB:CC:00:00:02", "note": None}, {"bssid": "AA:BB:CC:00:00:03", "note": "  "}]
        values = wireless({"rogue_raised": raised}, rogue=ROGUE_ROWS)
        self.assertEqual((values["rogue_confirmed"], values["rogue_probable"]), (1, 2))
        self.assertEqual(len(values["warnings"]), 2)
        self.assertIn("AA:BB:CC:00:00:02", values["warnings"][0])
        self.assertIn("no note", values["warnings"][0])
        self.assertIn("AA:BB:CC:00:00:03", values["warnings"][1])

    def test_raising_a_row_that_is_not_probable_changes_nothing(self):
        raised = [
            {"bssid": "AA:BB:CC:00:00:04", "note": "Looks like ours"},
            {"bssid": "AA:BB:CC:00:00:06", "note": "Client gear"},
            {"bssid": "AA:BB:CC:00:00:02", "note": "Confirmed on site"},
            {"bssid": "AA:BB:CC:00:00:02", "note": "Entered twice"},
        ]
        values = wireless({"rogue_raised": raised}, rogue=ROGUE_ROWS)
        self.assertEqual(
            (values["rogue_confirmed"], values["rogue_probable"], values["rogue_not_found"]), (2, 1, 2)
        )
        self.assertEqual(values["undeclared_count"], 2)
        self.assertEqual(len(values["warnings"]), 2)
        self.assertTrue(all("not a Probable row" in warning for warning in values["warnings"]))

    def test_unrecognised_results_are_not_counted(self):
        rows = [rogue_row("AA:BB:CC:00:00:01", "confirmed"), rogue_row("AA:BB:CC:00:00:09", "Maybe")]
        values = wireless(rogue=rows)
        self.assertEqual(values["rogue_validation"], "performed")
        self.assertEqual(
            (values["rogue_confirmed"], values["rogue_probable"], values["rogue_not_found"]), (1, 0, 0)
        )
        self.assertIn("1 row(s)", values["warnings"][0])

    def test_client_networks_and_facilities(self):
        facilities = [
            {"name": "Main Clinic", "address": "1 Example Street", "open_count": 1, "psk_count": 2},
            "junk",
        ]
        values = wireless({"facilities": facilities, "open_count": 4})
        self.assertIs(values["client_networks"], True)
        # Each row is given its identity, which the card carries (review CW-CC-04-R1).
        self.assertRegex(values["facilities"][0].pop("row_id"), r"^[A-Za-z0-9_-]{1,64}$")
        # A row from before the counts were kept apart has them copied to *_typed, which
        # stand while the facility has no survey workbook (CA collection additions spec D.1).
        self.assertEqual(
            values["facilities"],
            [
                {
                    **facilities[0],
                    "open_count_typed": 1,
                    "psk_count_typed": 2,
                    "hidden_count_typed": None,
                    "rogue_count_typed": None,
                    "hidden_count": None,
                    "rogue_count": None,
                    "survey_file": "",
                    "rogue_not_windows_dhcp": False,
                    # Each facility's own validation result (CA collection additions spec D.3).
                    "rogue_validation": "not_performed",
                }
            ],
        )
        self.assertNotIn("open_count", values)
        self.assertIs(wireless(client_networks=False)["client_networks"], False)
        self.assertEqual(wireless()["facilities"], [])

    def test_card_holds_the_fields_the_spec_names(self):
        sections = {section.get("path"): section for section in wireless_extra.CARD["sections"] if section.get("path")}
        facility_list = next(
            section
            for section in wireless_extra.CARD["sections"]
            if section.get("path") == "facilities" and section["type"] == "list"
        )
        self.assertEqual(
            [field["path"] for field in facility_list["fields"]],
            [
                "name",
                "address",
                "open_count_typed",
                "psk_count_typed",
                "hidden_count_typed",
                "rogue_count_typed",
                "rogue_not_windows_dhcp",
            ],
        )
        self.assertEqual(facility_list["unique"], "name")
        raised = sections["rogue_raised"]
        self.assertEqual((raised["type"], raised["stamp"], raised["flag"]), ("list", True, "rogue_validation"))
        self.assertEqual([field["path"] for field in raised["fields"]], ["bssid", "facility", "note"])
        self.assertEqual(sections["warnings"]["type"], "warnings")
        # Where addresses come from is asked per facility (CA collection additions spec D.3).
        tick = facility_list["fields"][-1]
        self.assertEqual((tick["flag"], tick["type"]), ("rogue_validation", "checkbox"))
        self.assertEqual(sections["psk_networks"]["flag"], "psk_crack")


class RogueUploadTests(SimpleTestCase):
    spec = wireless_extra.ROGUE_VALIDATION

    def test_upload_spec(self):
        self.assertEqual((self.spec.key, self.spec.artifact_key, self.spec.flag), (
            "rogue_validation", "wireless_rogue_validation", "rogue_validation"
        ))

    def test_file_is_read_to_the_columns_the_report_needs(self):
        text = (
            "BSSID,SSID,Manufacturer,MaxSignal,RogueReason,Result,MatchRule,LeaseMAC,LeaseIP,LeaseHostName,"
            "Scope,Server,LeaseState,LeaseExpiry\n"
            "AA:BB:CC:00:00:01,Free-WiFi,Acme,-41,Strong signal,Confirmed,window,AABBCC000000,10.20.30.41,"
            "ap-lab-01,10.20.30.0,dhcp-01,Active,2026-12-20\n"
            "AA:BB:CC:00:00:04,Neighbour-1,Acme,-48,Strong signal,Not found,,,,,,,,\n"
        )
        parsed = option_uploads.read_upload(SimpleUploadedFile("x_Rogue-Validation.csv", text.encode()), self.spec)
        self.assertEqual(
            parsed["rows"][0],
            {
                "BSSID": "AA:BB:CC:00:00:01",
                "SSID": "Free-WiFi",
                "Result": "Confirmed",
                "RogueReason": "Strong signal",
                "MatchRule": "window",
                "LeaseIP": "10.20.30.41",
                "LeaseHostName": "ap-lab-01",
                "Scope": "10.20.30.0",
            },
        )
        values = wireless(rogue=parsed["rows"])
        self.assertEqual(
            (values["rogue_confirmed"], values["rogue_probable"], values["rogue_not_found"]), (1, 0, 1)
        )

    def test_file_without_a_result_column_is_refused(self):
        with self.assertRaises(option_uploads.UploadError) as raised:
            option_uploads.read_upload(SimpleUploadedFile("x.csv", b"BSSID,SSID\nAA,Lobby\n"), self.spec)
        self.assertIn("Result", str(raised.exception))


class PskCrackTests(SimpleTestCase):
    spec = wireless_extra.PSK_CRACK

    def test_upload_spec_lists_no_column_that_could_hold_a_secret(self):
        self.assertEqual((self.spec.key, self.spec.artifact_key, self.spec.flag), (
            "psk_crack", "wireless_psk_crack", "psk_crack"
        ))
        headers = self.spec.required_headers + self.spec.optional_headers
        documented = {
            "SSID", "Crypt", "Capture", "Method", "Result", "Tier", "CandidatesTried", "Seconds",
            "RatePerSecond", "KeyLength", "KeyClasses", "TiersRun", "TiersSkipped",
        }
        self.assertTrue(set(headers) <= documented)
        for header in headers:
            for word in ("key", "psk", "pass", "hash", "pmk", "secret", "recovered"):
                self.assertNotIn(word, header.lower())
        self.assertNotIn("KeyLength", headers)
        self.assertNotIn("KeyClasses", headers)

    def test_columns_outside_the_spec_are_dropped_at_upload(self):
        text = (
            "SSID,Crypt,Capture,Method,Result,Tier,CandidatesTried,Seconds,RatePerSecond,KeyLength,KeyClasses,"
            "TiersRun,TiersSkipped,Key,Hash\n"
            "Clinic-Staff,WPA2-PSK,handshake,listen,Recovered,2,412000,1864,221,11,lower+digits,\"1,2\",,"
            "NotARealKey1!,00ff00ff\n"
        )
        parsed = option_uploads.read_upload(SimpleUploadedFile("x_PSK-Crack.csv", text.encode()), self.spec)
        row = parsed["rows"][0]
        self.assertEqual(set(row), set(self.spec.required_headers + self.spec.optional_headers))
        stored = json.dumps(parsed["rows"])
        for dropped in ("NotARealKey1!", "00ff00ff", "lower+digits", "KeyLength", "KeyClasses"):
            self.assertNotIn(dropped, stored)
        values = wireless(psk=parsed["rows"])
        self.assertNotIn("NotARealKey1!", json.dumps(values))
        self.assertEqual(values["psk_networks"][0]["psk_cracked"], "Recovered")
        self.assertEqual(values["psk_networks"][0]["psk_tiers_run"], "1,2")

    def test_per_network_values(self):
        values = wireless(psk=PSK_ROWS)
        self.assertEqual(values["psk_recovered_count"], 1)
        self.assertEqual(
            values["psk_networks"][0],
            {
                "ssid": "Clinic-Staff",
                "crypt": "WPA2-PSK",
                "psk_captured": "handshake",
                "psk_method": "disconnect",
                "psk_cracked": "Recovered",
                "psk_tier": "2",
                "psk_tier_label": "a published list of common wireless keys",
                "psk_seconds": 1864,
                "psk_candidates_tried": 412000,
                "psk_tiers_run": "1,2",
                "psk_tiers_skipped": None,
                "psk_disconnected": True,
                "psk_disconnect_excluded": None,
                "facility": None,
            },
        )
        self.assertEqual(
            [
                (network["psk_captured"], network["psk_method"], network["psk_cracked"])
                for network in values["psk_networks"]
            ],
            [
                ("handshake", "disconnect", "Recovered"),
                ("pmkid", "request", "Resisted"),
                ("unverified", "listen", "No usable capture"),
                ("none", None, "Not attempted"),
            ],
        )
        resisted = values["psk_networks"][1]
        self.assertEqual(
            (resisted["psk_tier"], resisted["psk_seconds"], resisted["psk_candidates_tried"]),
            (None, 43200, 9500000),
        )
        lab = values["psk_networks"][2]
        self.assertEqual((lab["psk_seconds"], lab["psk_candidates_tried"], lab["psk_disconnected"]), (None, None, False))
        self.assertFalse(any("cracking" in warning for warning in values["warnings"]))

    def test_values_outside_the_spec_are_not_carried(self):
        rows = [{"SSID": "Clinic-Staff", "Capture": "NotARealKey1!", "Method": "typed", "Result": "Cracked"}]
        values = wireless(psk=rows)
        network = values["psk_networks"][0]
        self.assertEqual((network["psk_captured"], network["psk_method"], network["psk_cracked"]), (None, None, None))
        # No row holds a result the file uses: there is no "0 recovered" to report.
        self.assertIsNone(values["psk_recovered_count"])
        self.assertNotIn("NotARealKey1!", json.dumps(values))
        self.assertTrue(any("cracking results file" in warning for warning in values["warnings"]))

    def test_nothing_uploaded_or_out_of_scope(self):
        for values in (wireless(), wireless(psk=PSK_ROWS, psk_crack=False), wireless(psk=PSK_ROWS, depth="express")):
            self.assertEqual(values["psk_networks"], [])
            self.assertIsNone(values["psk_recovered_count"])
        empty = wireless(psk=[])
        self.assertEqual((empty["psk_networks"], empty["psk_recovered_count"]), ([], 0))


# ---------------------------------------------------------------------------
# Review finding CW-B03: a blank or unreadable value is not a zero or a "no"
# ---------------------------------------------------------------------------

ROGUE_HEADER = (
    "BSSID,SSID,Manufacturer,MaxSignal,RogueReason,Result,MatchRule,LeaseMAC,LeaseIP,LeaseHostName,"
    "Scope,Server,LeaseState,LeaseExpiry\n"
)
PSK_HEADER = (
    "SSID,Crypt,Capture,Method,Result,Tier,CandidatesTried,Seconds,RatePerSecond,KeyLength,KeyClasses,"
    "TiersRun,TiersSkipped\n"
)


def rogue_line(result, reason="Strong signal"):
    return f"AA:BB:CC:00:00:01,Lobby,Acme,-41,{reason},{result},,,,,,,,\n"


def psk_line(result="Resisted", capture="handshake", method="listen", tried="1200", seconds="6"):
    return f"Clinic-Staff,WPA2-PSK,{capture},{method},{result},1,{tried},{seconds},200.0,,,1,\n"


def read(spec, text):
    return option_uploads.read_upload(SimpleUploadedFile("upload.csv", text.encode()), spec)


class RogueUnreadRowsTests(SimpleTestCase):
    """A validation file is "performed, nothing found" only when its rows say so."""

    counts = ("rogue_confirmed", "rogue_probable", "rogue_not_found")

    def test_rows_that_are_all_not_found_are_a_validation_that_found_nothing(self):
        values = wireless(
            rogue=[rogue_row("AA:BB:CC:00:00:04", "Not found"), rogue_row("AA:BB:CC:00:00:05", "not found")]
        )
        self.assertEqual(values["rogue_validation"], "performed")
        self.assertEqual([values[key] for key in self.counts], [0, 0, 2])
        self.assertEqual(values["warnings"], [])

    def test_rows_with_no_result_at_all_are_not_a_validation(self):
        values = wireless(rogue=[rogue_row("AA:BB:CC:00:00:01", ""), rogue_row("AA:BB:CC:00:00:02", "Maybe")])
        self.assertEqual(values["rogue_validation"], "not_performed")
        self.assertEqual([values[key] for key in self.counts], [None, None, None])
        self.assertEqual(len(values["warnings"]), 1)
        self.assertIn("2 row(s) of the validation file", values["warnings"][0])
        self.assertIn("not recorded as performed", values["warnings"][0])
        self.assertNotIn("Maybe", values["warnings"][0])

    def test_a_row_with_no_result_beside_not_validated_rows_is_not_a_validation_either(self):
        # Before: one unreadable row turned "not possible" into "performed" with 0 confirmed.
        values = wireless(
            rogue=[rogue_row("AA:BB:CC:00:00:01", "Not validated"), rogue_row("AA:BB:CC:00:00:02", "")]
        )
        self.assertEqual(values["rogue_validation"], "not_possible")
        self.assertEqual([values[key] for key in self.counts], [None, None, None])
        self.assertEqual(len(values["warnings"]), 1)
        self.assertIn("1 row(s) of the validation file", values["warnings"][0])

    def test_a_confirmed_row_counts_beside_rows_that_cannot_be_read(self):
        rows = [
            rogue_row("AA:BB:CC:00:00:01", "Confirmed", LeaseIP="10.20.30.41"),
            rogue_row("AA:BB:CC:00:00:02", ""),
            rogue_row("AA:BB:CC:00:00:03", "Not validated"),
        ]
        values = wireless(rogue=rows)
        self.assertEqual(values["rogue_validation"], "performed")
        self.assertEqual([values[key] for key in self.counts], [1, 0, 0])
        self.assertEqual([row["bssid"] for row in values["rogue_confirmed_rows"]], ["AA:BB:CC:00:00:01"])
        self.assertEqual(len(values["warnings"]), 1)
        self.assertIn("2 row(s)", values["warnings"][0])

    def test_no_zero_is_reported_when_every_apparent_rogue_went_uncounted(self):
        rows = [
            rogue_row(
                "AA:BB:CC:00:00:06", "Client equipment", ssid="Staff-Test", reason="Unapproved SSID on client gear"
            ),
            rogue_row("AA:BB:CC:00:00:02", "Maybe"),
        ]
        values = wireless(rogue=rows)
        self.assertEqual(values["rogue_validation"], "performed")
        self.assertEqual([values[key] for key in self.counts], [None, None, None])
        self.assertEqual(values["undeclared_count"], 1)
        self.assertEqual(len(values["warnings"]), 1)

    def test_client_equipment_alone_is_a_validation_with_no_rogue(self):
        rows = [
            rogue_row(
                "AA:BB:CC:00:00:06", "Client equipment", ssid="Staff-Test", reason="Unapproved SSID on client gear"
            )
        ]
        values = wireless(rogue=rows)
        self.assertEqual(values["rogue_validation"], "performed")
        self.assertEqual([values[key] for key in self.counts], [0, 0, 0])
        self.assertEqual(values["undeclared_count"], 1)

    def test_an_undeclared_network_is_kept_when_its_result_cannot_be_read(self):
        rows = [
            rogue_row("AA:BB:CC:00:00:06", "", ssid="Staff-Test", reason="Unapproved SSID on client gear"),
            rogue_row("AA:BB:CC:00:00:04", "Not found"),
        ]
        values = wireless(rogue=rows)
        self.assertEqual(values["undeclared_count"], 1)
        self.assertEqual(values["undeclared_networks"], [{"name": "Staff-Test", "facility": None}])
        self.assertEqual([values[key] for key in self.counts], [0, 0, 1])

    def test_the_file_is_refused_for_a_result_it_does_not_use(self):
        spec = wireless_extra.ROGUE_VALIDATION
        for result in ("Confirmed", "probable", "Not found", "Client equipment", "Not validated"):
            self.assertEqual(len(read(spec, ROGUE_HEADER + rogue_line(result))["rows"]), 1)
        self.assertEqual(read(spec, ROGUE_HEADER)["rows"], [])
        for result in ("Maybe", ""):
            with self.assertRaises(option_uploads.UploadError) as raised:
                read(spec, ROGUE_HEADER + rogue_line(result))
            self.assertIn("Result", str(raised.exception))
            self.assertNotIn("Maybe", str(raised.exception))

    def test_a_long_reason_is_cut_and_not_refused(self):
        reason = "Unapproved SSID on client gear " + "x" * (option_uploads.MAX_CELL_CHARS + 10)
        rows = read(wireless_extra.ROGUE_VALIDATION, ROGUE_HEADER + rogue_line("Client equipment", reason))["rows"]
        self.assertTrue(wireless_extra.is_client_equipment(rows[0]))
        self.assertLess(len(rows[0]["RogueReason"]), len(reason))


class PskUnreadRowsTests(SimpleTestCase):
    """A count of 0 recovered needs a row that says what happened to a network."""

    def psk(self, rows):
        return wireless(psk=rows, rogue_validation=False)

    def test_resisted_networks_are_a_real_zero(self):
        values = self.psk([{"SSID": "Clinic-Staff", "Capture": "pmkid", "Method": "request", "Result": "Resisted"}])
        self.assertEqual(values["psk_recovered_count"], 0)
        self.assertEqual(values["warnings"], [])

    def test_a_run_that_did_not_finish_is_neither_recovered_nor_resisted(self):
        rows = [{"SSID": "Clinic-Staff", "Capture": "handshake", "Method": "listen", "Result": "In progress"}]
        values = self.psk(rows)
        self.assertIsNone(values["psk_recovered_count"])
        self.assertIsNone(values["psk_networks"][0]["psk_cracked"])
        self.assertEqual(len(values["warnings"]), 1)
        self.assertIn("not counted as resisted", values["warnings"][0])

    def test_a_recovered_key_counts_beside_rows_with_no_result(self):
        rows = [dict(PSK_ROWS[0]), {"SSID": "Clinic-Lab", "Capture": "handshake", "Method": "listen", "Result": ""}]
        values = self.psk(rows)
        self.assertEqual(values["psk_recovered_count"], 1)
        self.assertEqual(len(values["warnings"]), 1)
        self.assertIn("1 row(s) of the cracking results file", values["warnings"][0])

    def test_a_resisted_network_beside_an_unfinished_one_is_a_zero_with_the_gap_reported(self):
        rows = [
            dict(PSK_ROWS[1]),
            {"SSID": "Clinic-Lab", "Capture": "handshake", "Method": "listen", "Result": "In progress"},
        ]
        values = self.psk(rows)
        self.assertEqual(values["psk_recovered_count"], 0)
        self.assertEqual(len(values["warnings"]), 1)

    def test_the_file_is_refused_for_a_word_or_a_number_it_does_not_use(self):
        spec = wireless_extra.PSK_CRACK
        self.assertEqual(read(spec, PSK_HEADER)["rows"], [])
        for result in wireless_extra.PSK_RESULTS + (wireless_extra.PSK_IN_PROGRESS,):
            self.assertEqual(len(read(spec, PSK_HEADER + psk_line(result=result))["rows"]), 1)
        for capture in wireless_extra.PSK_CAPTURES + ("",):
            read(spec, PSK_HEADER + psk_line(capture=capture))
        for method in wireless_extra.PSK_METHODS + ("",):
            read(spec, PSK_HEADER + psk_line(method=method))
        read(spec, PSK_HEADER + psk_line(tried="", seconds=""))
        for change, column in (
            ({"result": "Cracked"}, "Result"),
            ({"result": ""}, "Result"),
            ({"capture": "NotARealKey1!"}, "Capture"),
            ({"method": "typed"}, "Method"),
            ({"tried": "many"}, "CandidatesTried"),
            ({"seconds": "-5"}, "Seconds"),
        ):
            with self.assertRaises(option_uploads.UploadError) as raised:
                read(spec, PSK_HEADER + psk_line(**change))
            self.assertIn(column, str(raised.exception))
            for word in ("Cracked", "NotARealKey1!", "typed", "many"):
                self.assertNotIn(word, str(raised.exception))


class TypedSumTests(SimpleTestCase):
    """A blank is not a zero in a total, and only a "No" is a no."""

    cloud = {"scoping": {"cloud": {"selected": True, "m365": True, "azure": True}}, "option_flags": {}}

    def test_every_platform_typed_is_a_total_with_nothing_left_out(self):
        area = {"platforms": {"m365": {"pass": 80, "fail": 20}, "azure": {"pass": 40, "fail": 0}}}
        values = benchmarks.derive_cloud_benchmarks(area, {}, self.cloud)
        self.assertEqual((values["pass"], values["fail"], values["checked"]), (120, 20, 140))
        self.assertEqual(values["incomplete_platforms"], [])

    def test_nothing_typed_names_no_platform_and_invents_no_total(self):
        values = benchmarks.derive_cloud_benchmarks({}, {}, self.cloud)
        self.assertEqual(values["incomplete_platforms"], [])
        self.assertNotIn("pass", values)
        self.assertNotIn("fail", values)
        self.assertIsNone(values["checked"])

    def test_a_platform_in_scope_with_no_counts_is_named_beside_the_sum(self):
        area = {"platforms": {"m365": {"pass": 80, "fail": 20}}}
        values = benchmarks.derive_cloud_benchmarks(area, {}, self.cloud)
        self.assertEqual((values["pass"], values["fail"], values["checked"]), (80, 20, 100))
        self.assertEqual(values["incomplete_platforms"], ["Azure"])

    def test_passes_of_one_platform_and_fails_of_another_are_not_added_to_a_checked_total(self):
        area = {"pass": 1, "fail": 2, "platforms": {"m365": {"pass": 80, "fail": 20}, "azure": {"pass": 40}}}
        values = benchmarks.derive_cloud_benchmarks(area, {}, self.cloud)
        self.assertEqual((values["pass"], values["fail"]), (120, 20))
        self.assertIsNone(values["checked"])
        self.assertEqual(values["incomplete_platforms"], ["Azure"])
        # One side typed on one platform only: the other side's old total is not added to it.
        area = {"pass": 77, "fail": 5, "platforms": {"m365": {"pass": 60}}}
        one_side = benchmarks.derive_cloud_benchmarks(area, {}, self.cloud)
        self.assertIsNone(one_side["checked"])
        self.assertEqual(one_side["incomplete_platforms"], ["Microsoft 365", "Azure"])

    def test_every_cloud_card_shows_the_platforms_left_out(self):
        for definition in benchmarks.CLOUD_DEFINITIONS:
            worked_out = next(s for s in definition.card["sections"] if s.get("title") == "Worked out")
            self.assertIn("incomplete_platforms", [item["path"] for item in worked_out["items"]])

    def test_a_database_instance_with_one_count_is_not_added_to_a_checked_total(self):
        area = {
            "instances": [{"engine": "PostgreSQL", "pass": 60, "fail": 12}, {"engine": "MySQL", "pass": 41, "fail": ""}]
        }
        values = benchmarks.derive_db_benchmark(area, {}, {})
        self.assertEqual((values["pass_total"], values["fail_total"]), (101, 12))
        self.assertIsNone(values["checked"])
        self.assertEqual(values["incomplete_count"], 1)

    def test_complete_database_instances_leave_nothing_out(self):
        area = {"instances": [{"engine": "PostgreSQL", "pass": 60, "fail": 0}]}
        self.assertEqual(
            benchmarks.derive_db_benchmark(area, {}, {}),
            {"instance_count": 1, "pass_total": 60, "fail_total": 0, "checked": 60, "incomplete_count": 0},
        )
        paths = [item["path"] for item in benchmarks.DB_BENCHMARK_CARD["sections"][1]["items"]]
        self.assertIn("incomplete_count", paths)

    def test_an_answer_that_is_not_yes_or_no_does_not_count_a_domain_as_clean(self):
        policies = [
            {"domain_name": "corp.example.test", "admin_cracked": {"confirm": "Unknown"}, "lanman_stored": "n/a"},
            {"domain_name": "lab.example.test", "admin_cracked": {"confirm": "Yes", "count": ""}},
        ]
        self.assertEqual(
            typed_fields.password_counts(policies), {"admin_cracked_count": None, "lanman_count": None}
        )
        policies.append(
            {"domain_name": "old.example.test", "admin_cracked": {"confirm": "Yes", "count": 2}, "lanman_stored": "Yes"}
        )
        self.assertEqual(typed_fields.password_counts(policies), {"admin_cracked_count": 1, "lanman_count": 1})
        policies.append(
            {"domain_name": "new.example.test", "admin_cracked": {"confirm": "No", "count": 0}, "lanman_stored": False}
        )
        self.assertEqual(typed_fields.password_counts(policies), {"admin_cracked_count": 1, "lanman_count": 1})
        # A later row that cannot be read replaces the domain's earlier "No".
        again = [
            {"domain_name": "corp.example.test", "admin_cracked": {"confirm": "No"}, "lanman_stored": "No"},
            {"domain_name": "corp.example.test", "admin_cracked": {"confirm": "?"}, "lanman_stored": "?"},
        ]
        self.assertEqual(typed_fields.password_counts(again), {"admin_cracked_count": None, "lanman_count": None})


class CardAndRebuildTests(TestCase):
    """The definitions on a real project: what the cards accept and what a rebuild stores."""

    @classmethod
    def setUpTestData(cls):
        cls.user = MgrFactory(password=PASSWORD)

    def setUp(self):
        self.client_auth = Client()
        self.assertTrue(self.client_auth.login(username=self.user.username, password=PASSWORD))
        self.project = ca_project()
        self.url = reverse("rolodex:project_workbook_data_update", kwargs={"pk": self.project.pk})

    def post_json(self, payload):
        return self.client_auth.post(self.url, json.dumps(payload), content_type="application/json")

    def upload(self, text, key, name, facility="Main Clinic"):
        data = {
            "option_upload": SimpleUploadedFile(name, text.encode(), content_type="text/csv"),
            "option": "wireless.walkthru",
            "upload_key": key,
            # Kept per facility (CA collection additions spec D.3).
            "scope": facility,
        }
        return self.client_auth.post(self.url, data)

    def flag(self, option_id, name):
        context = build_scoring_context(self.project, self.project.workbook_data, {})
        return context["option_flags"].get(option_id, {}).get(name)

    def test_cards_are_drawn_without_scores(self):
        with registered(*ALL_DEFINITIONS):
            cards = option_cards.build_option_cards(self.project)
        self.assertIn("wireless.walkthru", cards)
        self.assertIn("external.osint", cards)
        for option_id, card in cards.items():
            self.assertFalse(card["scored"], option_id)
            self.assertEqual(card["metric_keys"], [], option_id)

    def test_typed_values_are_saved_and_derived_on_the_rebuild(self):
        self.assertTrue(self.flag("wireless.walkthru", "rogue_validation"))
        self.assertTrue(self.flag("wireless.walkthru", "psk_crack"))
        rogue_text = "BSSID,SSID,RogueReason,Result,MatchRule,LeaseIP,LeaseHostName,Scope\n" + "".join(
            "{BSSID},{SSID},{RogueReason},{Result},,,,\n".format(**row) for row in ROGUE_ROWS
        )
        psk_text = (
            "SSID,Crypt,Capture,Method,Result,Tier,CandidatesTried,Seconds,RatePerSecond,KeyLength,KeyClasses,"
            "TiersRun,TiersSkipped\n"
            "Clinic-Staff,WPA2-PSK,handshake,listen,Recovered,2,412000,1864,221,11,lower+digits,1;2,\n"
        )
        with registered(*ALL_DEFINITIONS):
            facility = {"name": "Main Clinic", "address": "1 Example Street", "rogue_count_typed": 5}
            self.assertEqual(self.post_json({"areas": {"wireless": {"facilities": [facility]}}}).status_code, 200)
            self.assertEqual(self.upload(rogue_text, "rogue_validation", "x_Rogue-Validation.csv").status_code, 200)
            self.assertEqual(self.upload(psk_text, "psk_crack", "x_PSK-Crack.csv").status_code, 200)
            response = self.post_json(
                {
                    "areas": {
                        "wireless": {
                            "facilities": page_rows(self.project, [facility]),
                            "rogue_raised": [{"bssid": "AA:BB:CC:00:00:02", "note": "Seen on the switch"}],
                            "rogue_confirmed": 99,
                        },
                        "firewall": {"rules_total": 120, "rules_no_reason": 31, "rules_any_any": 2},
                        "snmp": {"write_result": "Refused", "write_tested": False},
                    }
                }
            )
        self.assertEqual(response.status_code, 200, response.content)
        body = response.json()
        self.assertNotIn("wireless_psk_crack", body["data_artifacts"])
        wireless_area = body["workbook_data"]["wireless"]
        self.assertEqual(wireless_area["rogue_validation"], "performed")
        self.assertEqual(
            (wireless_area["rogue_confirmed"], wireless_area["rogue_probable"], wireless_area["rogue_not_found"]),
            (2, 1, 2),
        )
        self.assertEqual(wireless_area["undeclared_count"], 2)
        self.assertEqual(wireless_area["undeclared_networks"][0], {"name": "Staff-Test", "facility": "Main Clinic"})
        self.assertEqual(wireless_area["rogue_raised"][0]["by"], self.user.username)
        self.assertTrue(wireless_area["rogue_raised"][0]["at"])
        self.assertEqual(wireless_area["psk_recovered_count"], 1)
        self.assertEqual(wireless_area["psk_networks"][0]["psk_cracked"], "Recovered")
        # Only what the evidence still lacks: the facility's counts were typed, with no survey workbook.
        self.assertEqual(wireless_area["warnings"], ["No survey workbook is held for: Main Clinic."])
        # The keys the Wireless card held before are still there, untouched.
        self.assertIn("open_count", wireless_area)

        firewall = body["workbook_data"]["firewall"]
        self.assertEqual((firewall["rules_total"], firewall["rules_no_reason"], firewall["rules_any_any"]), (120, 31, 2))
        self.assertIn("complexity_count", firewall)

        snmp = body["workbook_data"]["snmp"]
        self.assertEqual(snmp["write_tested"], bool(self.flag("internal.snmp", "write_tested")))
        if snmp["write_tested"]:
            self.assertEqual(snmp["write_result"], "Refused")

        self.project.refresh_from_db()
        stored = json.dumps(self.project.data_artifacts["wireless_psk_crack"])
        self.assertNotIn("KeyLength", stored)
        self.assertNotIn("lower+digits", stored)

    def test_rogue_file_is_refused_on_an_express(self):
        express = ca_project(depth="express")
        url = reverse("rolodex:project_workbook_data_update", kwargs={"pk": express.pk})
        data = {
            "option_upload": SimpleUploadedFile("x.csv", b"BSSID,SSID,Result\nAA,Lobby,Confirmed\n"),
            "option": "wireless.walkthru",
            "upload_key": "rogue_validation",
        }
        with registered(*ALL_DEFINITIONS):
            response = self.client_auth.post(url, data)
            express.refresh_from_db()
            express.rebuild_data_artifacts()
        self.assertNotEqual(response.status_code, 200)
        express.refresh_from_db()
        self.assertNotIn("wireless_rogue_validation", express.data_artifacts or {})
        self.assertEqual(express.workbook_data["wireless"]["rogue_validation"], "not_performed")
        self.assertIsNone(express.workbook_data["wireless"]["rogue_confirmed"])

    def test_cloud_card_values_reach_the_shared_block(self):
        context = build_scoring_context(self.project, self.project.workbook_data, {})
        in_scope = benchmarks.platforms_in_scope(context)
        if not in_scope:
            self.skipTest("The preset has no cloud benchmark in scope.")
        platform = in_scope[0]
        with registered(*ALL_DEFINITIONS):
            response = self.post_json(
                {
                    "areas": {
                        "cloud_config": {
                            "platforms": {
                                platform: {"pass": 80, "fail": 20, "manual": 3, "failed_cis_refs": "1.1.3\n5.2.2"},
                                "invented": {"pass": 1},
                            }
                        }
                    }
                }
            )
        self.assertEqual(response.status_code, 200, response.content)
        area = response.json()["workbook_data"]["cloud_config"]
        self.assertNotIn("invented", area["platforms"])
        block = area["platforms"][platform]
        self.assertEqual((block["pass"], block["fail"], block["manual"], block["checked"]), (80, 20, 3, 100))
        self.assertEqual(block["failed_cis_refs"], "1.1.3\n5.2.2")
        self.assertEqual(block["failed_cis_refs_list"], ["1.1.3", "5.2.2"])
        self.assertEqual(block["cis_level"], self.flag(f"cloud.{platform}", "cis_level"))
        self.assertEqual([entry["platform"] for entry in area["benchmarks"]], in_scope)
        self.assertEqual((area["pass"], area["fail"], area["checked"]), (80, 20, 100))
