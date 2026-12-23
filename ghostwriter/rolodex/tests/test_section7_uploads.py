"""Tests for the uploads of model spec sections 7.2 to 7.5.

Sample selection and credentialed access (Internal Nexpose), cloud-managed
endpoints (Endpoint) and the database review (Database). Every fixture is
made up: the addresses are private and the names end in ``.test``.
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
from ghostwriter.rolodex.scoring import database, endpoint_cloud, internal_scan
from ghostwriter.rolodex.tests.test_scoring_registry import ca_project, registered

PASSWORD = "SuperNaturalReporting!"

ALL_DEFINITIONS = internal_scan.DEFINITIONS + endpoint_cloud.DEFINITIONS + database.DEFINITIONS


def put(artifacts, option_id, spec, text, scope=None, encoding="utf-8"):
    """Read ``text`` as the upload path does and keep it in ``artifacts``."""

    upload = SimpleUploadedFile("upload.csv", text.encode(encoding), content_type="text/csv")
    parsed = option_uploads.read_upload(upload, spec)
    option_uploads.store_upload(artifacts, option_id, spec, parsed, file_name="upload.csv", scope=scope)
    return artifacts


def context(**option_flags):
    """A scoring context with the given flags, keyed ``area_option__flag=value``."""

    flags = {}
    for name, value in option_flags.items():
        option_id, _, flag = name.partition("__")
        flags.setdefault(option_id.replace("_", ".", 1), {})[flag] = value
    return {"is_ca_model": True, "is_express": False, "depth": "comprehensive", "option_flags": flags}


# ---------------------------------------------------------------------------
# Internal Nexpose: sample selection (7.2) and credentialed access (7.3)
# ---------------------------------------------------------------------------

SELECTION_HEADER = "Order,IP,Hostname,HostClass,Subnet,Bucket,Basis,RiskReasons\n"
SELECTION_HQ = SELECTION_HEADER + (
    "1,10.20.0.1,dc1.hq.test,Server,10.20.0.0/24,Required,DC: AD inventory,\n"
    "2,10.20.0.2,bk1.hq.test,Server,10.20.0.0/24,Required,Backup: port 9392,\n"
    "3,10.20.0.30,old1.hq.test,Server,10.20.0.0/24,Risk-flagged,Telnet (risk score 5),Telnet;FTP\n"
    "4,10.20.1.40,pc40.hq.test,Workstation,10.20.1.0/24,Random,Workstation / 10.20.1.0/24,\n"
)
SELECTION_BRANCH = SELECTION_HEADER + (
    "1,10.30.0.1,dc2.branch.test,Server,10.30.0.0/24,Required,DC: AD inventory,\n"
    "2,10.30.0.50,pc50.branch.test,Workstation,10.30.0.0/24,Random,Workstation / 10.30.0.0/24,\n"
    "3,10.30.0.51,pc51.branch.test,Workstation,10.30.0.0/24,Random,Workstation / 10.30.0.0/24,\n"
)
SUMMARY_HQ = """Express sample selection log

Script version:   1.0
Run time:         2026-12-01T10:00:00
Site:             HQ
Engagement ID:    CW-TEST-001
Band:             S
Sample size:      4

Pool
  Assets in the site:   60
  Hosts in the pool:    52
  Eligible hosts:       40 (30 Workstation, 10 Server)
  Ineligible hosts:     12 (12 Unknown)

Selection (4 of 4 hosts)
  Required:      quota 1, filled 2 (1 DC, 1 Backup)
"""
SUMMARY_BRANCH_SENTENCE_ONLY = """Express sample selection log

Report sentence
  Discovery identified 1,020 hosts, of which 15 were eligible for credentialed scanning. ecfirst selected
  a sample of 3 hosts from the discovery results. No hosts were excluded.
"""
SUMMARY_WITHOUT_FIGURES = "Express sample selection log\n\nWarnings\n  none\n"
EXCLUSIONS_HQ = (
    "Host,MatchedIPs,Type,Reason,RequestedBy,Date,WouldHaveBeenSelected,Bucket,ReplacedBy\n"
    "10.20.0.9,10.20.0.9,ClientExclusion,Fragile lab controller,A Person,2026-12-01,Yes,Random,10.20.1.40\n"
    "10.20.9.0/24,Unmatched,ScopeExclusion,Medical device network,A Person,2026-12-01,,,\n"
)
ACCESS_HEADER = "IP,Hostname,OS,AccessStatus,AuthMethod,Diagnostics,UnmappedDiagnostics,SoftwareCount,KitResult\n"


def access_file(full=0, limited=0, failed=0, not_assessed=0, start=1):
    lines = [ACCESS_HEADER]
    number = start
    for status, count in (
        ("Full", full),
        ("Limited", limited),
        ("Failed", failed),
        ("Not Assessed", not_assessed),
    ):
        for _ in range(count):
            lines.append(f"10.40.{number // 250}.{number % 250 + 1},h{number}.hq.test,Linux,{status},SSH,,,12,\n")
            number += 1
    return "".join(lines)


def nexpose_artifacts(**files):
    """Artifacts holding the named Internal Nexpose files, each as ``{site: text}``."""

    specs = {
        "selection": internal_scan.SAMPLE_SELECTION,
        "summary": internal_scan.SAMPLE_SUMMARY,
        "exclusions": internal_scan.SAMPLE_EXCLUSIONS,
        "access": internal_scan.ACCESS_REPORT,
    }
    artifacts = {}
    for name, by_site in files.items():
        for site, text in by_site.items():
            put(artifacts, internal_scan.OPTION_ID, specs[name], text, scope=site)
    return artifacts


class DefinitionShapeTests(SimpleTestCase):
    def test_the_definitions_carry_no_score_and_no_cap(self):
        self.assertEqual(
            [definition.option_id for definition in ALL_DEFINITIONS],
            ["internal.nexpose", "internal.endpoint", "internal.sql"],
        )
        for definition in ALL_DEFINITIONS:
            self.assertIsNone(definition.score, definition.option_id)
            self.assertIsNone(definition.cap, definition.option_id)
            self.assertIsNone(definition.cap_section, definition.option_id)
            self.assertEqual(definition.metric_keys, (), definition.option_id)
            self.assertNotIn("scores", [section["type"] for section in definition.card["sections"]])

    def test_the_definitions_use_the_existing_workbook_areas_and_the_agreed_artifact_keys(self):
        keys = {definition.option_id: definition.workbook_key for definition in ALL_DEFINITIONS}
        self.assertEqual(
            keys, {"internal.nexpose": "internal_nexpose", "internal.endpoint": "endpoint", "internal.sql": "sql"}
        )
        stored = {
            spec.key: (spec.artifact_key, spec.artifact_subkey, spec.scope)
            for definition in ALL_DEFINITIONS
            for spec in definition.uploads
        }
        self.assertEqual(
            stored,
            {
                "sample_selection": ("internal_sample_selection", "selection", "site"),
                "sample_summary": ("internal_sample_selection", "summary", "site"),
                "sample_exclusions": ("internal_sample_selection", "exclusions", "site"),
                "build_selection": ("internal_full_selection", "selection", "site"),
                "full_summary": ("internal_full_selection", "summary", "site"),
                "access_report": ("internal_access_report", None, "site"),
                "validation_results": ("internal_validation", None, "site"),
                "ad_comparison": ("internal_ad_comparison", None, "site"),
                "endpoint_cloud": ("endpoint_cloud", None, None),
                "db_inventory": ("database", "db_inventory", "site"),
                "db_open_data_stores": ("database", "db_open_data_stores", "site"),
                "db_ad_reconcile": ("database", "db_ad_reconcile", "site"),
                "db_sql_access": ("database", "db_sql_access", "site"),
                "ad_sql_instances": ("database", "ad_sql_instances", None),
            },
        )
        self.assertFalse(internal_scan.SAMPLE_SELECTION.required)
        self.assertEqual(internal_scan.SAMPLE_SUMMARY.fmt, "text")
        self.assertEqual(database.DB_SQL_ACCESS.flag, "user_access")
        self.assertIsNone(endpoint_cloud.ENDPOINT_CLOUD.flag)

    def test_every_card_path_a_section_shows_is_a_key_derive_returns(self):
        returned = {
            "internal.nexpose": internal_scan.derive({}, {}, context()),
            "internal.endpoint": endpoint_cloud.derive({}, {}, context()),
            "internal.sql": database.derive({}, {}, context()),
        }
        for definition in ALL_DEFINITIONS:
            values = returned[definition.option_id]
            for section in definition.card["sections"]:
                paths = [item["path"] for item in section.get("items", [])]
                if section["type"] in ("table", "warnings"):
                    paths.append(section["path"])
                for path in paths:
                    found = option_cards._get_path(values, path)
                    self.assertIsNot(found, option_cards._MISSING, f"{definition.option_id}: {path}")


class SampleSelectionTests(SimpleTestCase):
    def test_two_sites_are_counted_one_by_one_and_added_up(self):
        artifacts = nexpose_artifacts(
            selection={"HQ": SELECTION_HQ, "Branch": SELECTION_BRANCH},
            summary={"HQ": SUMMARY_HQ, "Branch": SUMMARY_BRANCH_SENTENCE_ONLY},
            exclusions={"HQ": EXCLUSIONS_HQ},
        )
        sample = internal_scan.derive({}, artifacts, context())["sample"]
        self.assertEqual([site["site"] for site in sample["sites"]], ["Branch", "HQ"])
        branch, hq = sample["sites"]
        self.assertEqual(
            hq,
            {
                "site": "HQ",
                "hosts_discovered": 52,
                "hosts_eligible": 40,
                "hosts_selected": 4,
                "required": 2,
                "risk_flagged": 1,
                "random": 1,
                "exclusions": [
                    {"host": "10.20.0.9", "reason": "Fragile lab controller", "type": "ClientExclusion"},
                    {"host": "10.20.9.0/24", "reason": "Medical device network", "type": "ScopeExclusion"},
                ],
                "seed": "CW-TEST-001",
            },
        )
        self.assertEqual(
            branch,
            {
                "site": "Branch",
                "hosts_discovered": 1020,
                "hosts_eligible": 15,
                "hosts_selected": 3,
                "required": 1,
                "risk_flagged": 0,
                "random": 2,
                "exclusions": [],
                "seed": None,
            },
        )
        self.assertEqual(
            {key: sample[key] for key in ("hosts_discovered", "hosts_eligible", "hosts_selected")},
            {"hosts_discovered": 1072, "hosts_eligible": 55, "hosts_selected": 7},
        )
        self.assertEqual((sample["required"], sample["risk_flagged"], sample["random"]), (3, 1, 3))
        self.assertEqual([row["site"] for row in sample["exclusions"]], ["HQ", "HQ"])
        self.assertEqual(sample["exclusions"][0]["host"], "10.20.0.9")

    def test_no_file_gives_none_and_never_zero(self):
        values = internal_scan.derive({}, {}, context())
        sample = values["sample"]
        self.assertEqual(sample["sites"], [])
        self.assertEqual(sample["exclusions"], [])
        for key in ("hosts_discovered", "hosts_eligible", "hosts_selected", "required", "risk_flagged", "random"):
            self.assertIsNone(sample[key], key)
        for key in ("access_full", "access_limited", "access_failed", "access_not_assessed"):
            self.assertIsNone(values[key], key)
        self.assertEqual(values["warnings"], [])

    def test_summary_only_leaves_the_counts_from_the_csv_empty(self):
        artifacts = nexpose_artifacts(summary={"HQ": SUMMARY_HQ})
        values = internal_scan.derive({}, artifacts, context())
        site = values["sample"]["sites"][0]
        self.assertEqual((site["hosts_discovered"], site["hosts_eligible"], site["seed"]), (52, 40, "CW-TEST-001"))
        for key in ("hosts_selected", "required", "risk_flagged", "random"):
            self.assertIsNone(site[key], key)
            self.assertIsNone(values["sample"][key], key)

    def test_a_figure_the_summary_does_not_give_is_none_until_typed(self):
        artifacts = nexpose_artifacts(
            selection={"HQ": SELECTION_HQ, "Branch": SELECTION_BRANCH},
            summary={"HQ": SUMMARY_HQ, "Branch": SUMMARY_WITHOUT_FIGURES},
        )
        sample = internal_scan.derive({}, artifacts, context())["sample"]
        branch = sample["sites"][0]
        self.assertIsNone(branch["hosts_discovered"])
        self.assertIsNone(branch["hosts_eligible"])
        self.assertIsNone(branch["seed"])
        # One site short: no part total is passed off as the whole.
        self.assertIsNone(sample["hosts_discovered"])
        self.assertIsNone(sample["hosts_eligible"])
        self.assertEqual(sample["hosts_selected"], 7)

        typed = {"sample": {"hosts_discovered_typed": 90, "hosts_eligible_typed": "61", "sites": ["stale"]}}
        sample = internal_scan.derive(typed, artifacts, context())["sample"]
        self.assertEqual((sample["hosts_discovered"], sample["hosts_eligible"]), (90, 61))
        self.assertEqual((sample["hosts_discovered_typed"], sample["hosts_eligible_typed"]), (90, 61))
        self.assertEqual(len(sample["sites"]), 2)

    def test_the_summary_wins_over_a_typed_figure_and_the_typed_figure_is_kept(self):
        artifacts = nexpose_artifacts(selection={"HQ": SELECTION_HQ}, summary={"HQ": SUMMARY_HQ})
        typed = {"sample": {"hosts_discovered_typed": 999, "hosts_eligible_typed": None}}
        sample = internal_scan.derive(typed, artifacts, context())["sample"]
        self.assertEqual(sample["hosts_discovered"], 52)
        self.assertEqual(sample["hosts_discovered_typed"], 999)
        self.assertIsNone(sample["hosts_eligible_typed"])

    def test_summary_lines_are_read_by_their_label(self):
        parsed = internal_scan.parse_sample_summary(
            "Ineligible hosts:     12 (12 Unknown)\n"
            "  eligible HOSTS :  1,240 (all)\n"
            "Hosts in the pool: n/a\n"
            "Seed:  abc \n"
        )
        self.assertEqual(parsed, {"hosts_discovered": None, "hosts_eligible": 1240, "seed": "abc"})
        self.assertEqual(
            internal_scan.parse_sample_summary(None), {"hosts_discovered": None, "hosts_eligible": None, "seed": None}
        )

    def test_only_the_columns_the_report_needs_are_stored(self):
        artifacts = nexpose_artifacts(
            selection={"HQ": SELECTION_HQ}, exclusions={"HQ": EXCLUSIONS_HQ}, access={"HQ": access_file(full=1)}
        )
        stored = artifacts["internal_sample_selection"]
        self.assertEqual(stored["selection"]["HQ"][0], {"IP": "10.20.0.1", "Bucket": "Required"})
        self.assertEqual(
            stored["exclusions"]["HQ"][0],
            {"Host": "10.20.0.9", "Reason": "Fragile lab controller", "Type": "ClientExclusion"},
        )
        self.assertEqual(
            artifacts["internal_access_report"]["HQ"][0],
            {"IP": "10.40.0.2", "AccessStatus": "Full", "Hostname": "h1.hq.test", "AuthMethod": "SSH"},
        )
        self.assertNotIn("A Person", json.dumps(artifacts))

    def test_a_sampled_project_with_no_selection_file_is_warned_about(self):
        sampled = context(internal_nexpose__selection="sample")
        full = context(internal_nexpose__selection="full")
        self.assertEqual(len(internal_scan.derive({}, {}, sampled)["warnings"]), 1)
        self.assertIn("no sample selection file", internal_scan.derive({}, {}, sampled)["warnings"][0])
        self.assertEqual(internal_scan.derive({}, {}, full)["warnings"], [])

        summary_only = nexpose_artifacts(summary={"HQ": SUMMARY_HQ})
        self.assertEqual(len(internal_scan.derive({}, summary_only, sampled)["warnings"]), 1)

        uploaded = nexpose_artifacts(selection={"HQ": SELECTION_HQ})
        self.assertEqual(internal_scan.derive({}, uploaded, sampled)["warnings"], [])

    def test_a_site_with_a_summary_and_no_selection_file_is_named(self):
        artifacts = nexpose_artifacts(selection={"HQ": SELECTION_HQ}, summary={"HQ": SUMMARY_HQ, "Branch": SUMMARY_HQ})
        values = internal_scan.derive({}, artifacts, context(internal_nexpose__selection="sample"))
        self.assertEqual(len(values["warnings"]), 1)
        self.assertIn("Branch", values["warnings"][0])
        self.assertIsNone(values["sample"]["hosts_selected"])


class CredentialedAccessTests(SimpleTestCase):
    def derive(self, **counts):
        artifacts = nexpose_artifacts(access={"HQ": access_file(**counts)})
        return internal_scan.derive({}, artifacts, context())

    def test_counts_by_status(self):
        values = self.derive(full=5, limited=3, failed=2, not_assessed=4)
        self.assertEqual(
            {key: values[key] for key in ("access_full", "access_limited", "access_failed", "access_not_assessed")},
            {"access_full": 5, "access_limited": 3, "access_failed": 2, "access_not_assessed": 4},
        )

    def test_counts_are_added_across_sites(self):
        artifacts = nexpose_artifacts(
            access={"HQ": access_file(full=2, failed=1), "Branch": access_file(full=1, limited=1, start=500)}
        )
        values = internal_scan.derive({}, artifacts, context())
        self.assertEqual((values["access_full"], values["access_limited"], values["access_failed"]), (3, 1, 1))
        self.assertEqual(values["access_not_assessed"], 0)

    def test_49_percent_full_warns(self):
        values = self.derive(full=49, limited=30, failed=21)
        self.assertEqual(len(values["warnings"]), 1)
        self.assertIn("49 of 100 scanned hosts (49%)", values["warnings"][0])
        self.assertIn("understate", values["warnings"][0])

    def test_50_percent_full_does_not_warn(self):
        self.assertEqual(self.derive(full=50, limited=30, failed=20)["warnings"], [])
        self.assertEqual(self.derive(full=1, limited=1)["warnings"], [])

    def test_just_under_half_warns_and_never_reads_as_50_percent(self):
        warning = self.derive(full=499, limited=501)["warnings"][0]
        self.assertIn("499 of 1000", warning)
        self.assertIn("(49%)", warning)

    def test_hosts_with_discovery_data_only_are_not_scanned_hosts(self):
        # A site holds every discovered host; only the sample was scanned.
        values = self.derive(full=30, limited=2, not_assessed=400)
        self.assertEqual(values["access_not_assessed"], 400)
        self.assertEqual(values["warnings"], [])
        self.assertEqual(len(self.derive(full=10, failed=22, not_assessed=400)["warnings"]), 1)

    def test_a_file_with_no_scanned_host_gives_zero_counts_and_no_warning(self):
        values = self.derive(not_assessed=3)
        self.assertEqual((values["access_full"], values["access_not_assessed"]), (0, 3))
        self.assertEqual(values["warnings"], [])

    def test_an_unknown_status_is_refused_at_upload_and_counted_apart_when_stored(self):
        text = ACCESS_HEADER + "10.40.0.1,a.hq.test,Linux,full,SSH,,,1,\n10.40.0.2,b.hq.test,Linux,Pending,,,,0,\n"
        with self.assertRaises(option_uploads.UploadError) as raised:
            nexpose_artifacts(access={"HQ": text})
        self.assertIn("AccessStatus", str(raised.exception))
        self.assertNotIn("Pending", str(raised.exception))

        # Rows kept before cells were checked: in none of the four counts, and said so.
        stored = {
            "internal_access_report": {
                "HQ": [{"IP": "10.40.0.1", "AccessStatus": "full"}, {"IP": "10.40.0.2", "AccessStatus": "Pending"}]
            }
        }
        values = internal_scan.derive({}, stored, context())
        self.assertEqual(
            [values[key] for key in ("access_full", "access_limited", "access_failed", "access_not_assessed")],
            [1, 0, 0, 0],
        )
        self.assertEqual(values["access_unread"], 1)
        self.assertEqual(len(values["warnings"]), 1)
        self.assertIn("1 row of the credentialed access report", values["warnings"][0])
        self.assertNotIn("Pending", values["warnings"][0])


class BucketTaggingTests(SimpleTestCase):
    AREA = {
        "top_hosts": [
            {"host": "10.20.0.1 (dc1.hq.test)", "high": 3, "med": 1, "low": 0, "total": 4, "score": 11},
            {"host": "10.20.0.30", "high": 1, "med": 0, "low": 0, "total": 1, "score": 3},
        ],
        "host_counts": [
            {"host": "10.20.0.1 (dc1.hq.test)", "high": 3, "med": 1, "low": 0},
            {"host": "10.20.0.30", "high": 1, "med": 0, "low": 0},
            {"host": "10.20.1.40 (pc40.hq.test, pc40)", "high": 0, "med": 2, "low": 1},
            {"host": "10.30.0.51 (pc51.branch.test)", "high": 0, "med": 0, "low": 1},
            {"host": "10.99.0.7 (stray.hq.test)", "high": 0, "med": 0, "low": 1},
            {"host": "dc1.hq.test", "high": 0, "med": 0, "low": 1},
        ],
        "total": 12,
    }

    def test_each_host_row_is_tagged_with_its_bucket_by_address(self):
        artifacts = nexpose_artifacts(selection={"HQ": SELECTION_HQ, "Branch": SELECTION_BRANCH})
        values = internal_scan.late_derive(dict(self.AREA), artifacts, context())
        self.assertEqual(sorted(values), ["host_counts", "top_hosts"])
        self.assertEqual([row["bucket"] for row in values["top_hosts"]], ["required", "risk_flagged"])
        self.assertEqual(
            [row["bucket"] for row in values["host_counts"]],
            ["required", "risk_flagged", "random", "random", None, None],
        )
        self.assertEqual(values["host_counts"][0]["high"], 3)
        self.assertNotIn("bucket", self.AREA["host_counts"][0])

    def test_no_selection_file_leaves_the_rows_alone(self):
        self.assertEqual(internal_scan.late_derive(dict(self.AREA), {}, context()), {})
        access_only = nexpose_artifacts(access={"HQ": access_file(full=1)}, summary={"HQ": SUMMARY_HQ})
        self.assertEqual(internal_scan.late_derive(dict(self.AREA), access_only, context()), {})

    def test_only_the_host_lists_that_exist_are_returned(self):
        artifacts = nexpose_artifacts(selection={"HQ": SELECTION_HQ})
        self.assertEqual(internal_scan.late_derive({"top_hosts": []}, artifacts, context()), {"top_hosts": []})
        self.assertEqual(internal_scan.late_derive({}, artifacts, context()), {})

    def test_a_host_in_two_buckets_keeps_the_first_of_required_risk_flagged_random(self):
        twice = SELECTION_HEADER + (
            "1,10.20.0.1,a.hq.test,Server,10.20.0.0/24,Random,x,\n"
            "2,10.20.0.1,a.hq.test,Server,10.20.0.0/24,Risk-flagged,x,\n"
        )
        artifacts = nexpose_artifacts(selection={"HQ": twice})
        # A bucket the sampler does not write is refused at upload; a row kept before
        # cells were checked is tagged with no bucket.
        with self.assertRaises(option_uploads.UploadError):
            nexpose_artifacts(
                selection={"HQ": twice + "3,10.20.0.2,b.hq.test,Server,10.20.0.0/24,Surprise,x,\n"}
            )
        artifacts["internal_sample_selection"]["selection"]["HQ"].append({"IP": "10.20.0.2", "Bucket": "Surprise"})
        buckets = internal_scan.sample_buckets(artifacts)
        self.assertEqual(buckets, {"10.20.0.1": "risk_flagged"})
        self.assertEqual(internal_scan.host_bucket("10.20.0.1 (a.hq.test)", buckets), "risk_flagged")
        self.assertIsNone(internal_scan.host_bucket("10.20.0.2", buckets))

    def test_ipv6_addresses_match_however_they_are_written(self):
        text = SELECTION_HEADER + "1,FD00:0:0:0:0:0:0:1A,v6.hq.test,Server,fd00::/64,Required,x,\n"
        buckets = internal_scan.sample_buckets(nexpose_artifacts(selection={"HQ": text}))
        self.assertEqual(internal_scan.host_bucket("fd00::1a (v6.hq.test)", buckets), "required")


class InternalNexposeCardTests(SimpleTestCase):
    definition = internal_scan.DEFINITIONS[0]
    payload = {
        "validated_tested": "12",
        "validated_exploitable": 2,
        "validated_exploitable_rows": [
            {"host": "10.20.0.1", "vulnerability": "Example flaw", "how_confirmed": "Read the banner", "extra": 1},
            {"host": "", "vulnerability": "", "how_confirmed": ""},
        ],
        "sample": {"hosts_discovered_typed": "88", "hosts_eligible_typed": "", "hosts_selected": 5, "sites": []},
        "access_full": 9,
        "warnings": ["typed"],
        "total": 1,
    }

    def test_validation_fields_are_typed_only_when_validation_is_in_scope(self):
        with_validation = context(internal_nexpose__validation=True)
        values = option_cards.normalize_card_payload(self.definition, self.payload, {}, with_validation)
        self.assertEqual(values["validated_tested"], 12)
        self.assertEqual(values["validated_exploitable"], 2)
        self.assertEqual(
            values["validated_exploitable_rows"],
            [{"host": "10.20.0.1", "vulnerability": "Example flaw", "how_confirmed": "Read the banner"}],
        )
        self.assertEqual(values["sample"], {"hosts_discovered_typed": 88, "hosts_eligible_typed": None})
        for key in ("access_full", "warnings", "total"):
            self.assertNotIn(key, values)

        without = option_cards.normalize_card_payload(
            self.definition, self.payload, {}, context(internal_nexpose__validation=False)
        )
        self.assertEqual(sorted(without), ["sample"])
        titles = [
            section["title"]
            for section in option_cards.filtered_sections(self.definition, context(internal_nexpose__validation=False))
        ]
        self.assertNotIn("Validation by hand", titles)
        self.assertNotIn("Confirmed exploitable vulnerabilities", titles)

    def test_derive_hands_the_typed_validation_fields_back_unchanged(self):
        area = {"validated_tested": 12, "validated_exploitable": 2, "validated_exploitable_rows": [{"host": "x"}]}
        values = internal_scan.derive(area, nexpose_artifacts(selection={"HQ": SELECTION_HQ}), context())
        for key, typed in area.items():
            self.assertEqual(values[key], typed, key)
        self.assertEqual(
            sorted(values),
            [
                "access_failed",
                "access_full",
                "access_limited",
                "access_not_assessed",
                "access_unread",
                "ad_comparison",
                "full_scan",
                "sample",
                "validated_exploitable",
                "validated_exploitable_rows",
                "validated_exploitable_rows_typed",
                "validated_exploitable_typed",
                "validated_not_tested",
                "validated_tested",
                "validated_tested_typed",
                "validation_source",
                "warnings",
            ],
        )

    def test_the_validation_keys_exist_before_anything_is_typed(self):
        values = internal_scan.derive({}, {}, context())
        self.assertIsNone(values["validated_tested"])
        self.assertIsNone(values["validated_exploitable"])
        self.assertEqual(values["validated_exploitable_rows"], [])


# ---------------------------------------------------------------------------
# Endpoint: cloud-managed devices (7.4)
# ---------------------------------------------------------------------------

CLOUD_HEADER = (
    "Device\tEntraDeviceId\tOS\tOSVersion\tTrustType\tManaged\tScope\tLastSignIn\tLastIntuneSync\tUser\tVerdict\t"
    "Products\tDefenderMode\tRealTimeProtection\tSignatureVersion\tSignatureState\tComplianceAntivirus\t"
    "IntuneCompliance\tSources\tNotes\n"
)


def cloud_row(number, scope, verdict, sources):
    return (
        f"LT-{number:03d}\t00000000-0000-0000-0000-{number:012d}\tWindows\t10.0\tAzureAd\tYes\t{scope}\t2026-12-01\t"
        f"2026-12-01\tuser{number}@tenant.test\t{verdict}\tWindows Defender (Enabled, UpToDate)\tActive\tYes\t1.1\t"
        f"UpToDate\tCompliant\tCompliant\t{sources}\t\n"
    )


CLOUD_FILE = CLOUD_HEADER + "".join(
    [
        cloud_row(1, "Assessed", "Protected", "Defender+Intune+Compliance"),
        cloud_row(2, "Assessed", "Protected", "Intune+Compliance+Inventory"),
        cloud_row(3, "Assessed", "Protected", "Intune"),
        cloud_row(4, "Assessed", "Missing", "Compliance"),
        cloud_row(5, "Assessed", "Missing", "Defender+Intune"),
        cloud_row(6, "Assessed", "Unknown", "Inventory"),
        cloud_row(7, "Assessed", "", ""),
        cloud_row(8, "Inactive", "Not Assessed", "Intune"),
        cloud_row(9, "Unmanaged-Registered", "Not Assessed", ""),
        cloud_row(10, "Other-Platform", "Not Assessed", ""),
        cloud_row(11, "Disabled", "Not Assessed", "Defender"),
    ]
)
EXPECTED_CLOUD = {
    "devices_total": 7,
    "protected": 3,
    "missing": 2,
    "unknown": 2,
    "unread": 0,
    "sources": {"intune": 4, "compliance": 3, "defender": 2},
}
EMPTY_CLOUD = {
    "devices_total": None,
    "protected": None,
    "missing": None,
    "unknown": None,
    "unread": None,
    "sources": {"intune": None, "compliance": None, "defender": None},
}


def cloud_artifacts(text=CLOUD_FILE, encoding="utf-16"):
    return put({}, endpoint_cloud.OPTION_ID, endpoint_cloud.ENDPOINT_CLOUD, text, encoding=encoding)


class EndpointCloudTests(SimpleTestCase):
    cloud = context(internal_endpoint__endpoint_mode="cloud")
    ad = context(internal_endpoint__endpoint_mode="ad")

    def test_cloud_mode_counts_the_assessed_devices_by_verdict_and_source(self):
        values = endpoint_cloud.derive({}, cloud_artifacts(), self.cloud)
        self.assertEqual(values["endpoint_mode"], "cloud")
        self.assertEqual(values["cloud"], EXPECTED_CLOUD)

    def test_ad_mode_ignores_the_cloud_file(self):
        values = endpoint_cloud.derive({}, cloud_artifacts(), self.ad)
        self.assertEqual(values["endpoint_mode"], "ad")
        self.assertEqual(values["cloud"], EMPTY_CLOUD)

    def test_cloud_mode_with_no_file_gives_none_and_never_zero(self):
        self.assertEqual(endpoint_cloud.derive({}, {}, self.cloud)["cloud"], EMPTY_CLOUD)

    def test_an_uploaded_file_with_no_assessed_device_counts_zero(self):
        text = CLOUD_HEADER + cloud_row(1, "Inactive", "Not Assessed", "Intune")
        values = endpoint_cloud.derive({}, cloud_artifacts(text), self.cloud)
        self.assertEqual(
            values["cloud"],
            {
                "devices_total": 0,
                "protected": 0,
                "missing": 0,
                "unknown": 0,
                "unread": 0,
                "sources": {"intune": 0, "compliance": 0, "defender": 0},
            },
        )

    def test_only_scope_verdict_and_sources_are_stored(self):
        artifacts = cloud_artifacts()
        self.assertEqual(
            artifacts["endpoint_cloud"][0],
            {"Scope": "Assessed", "Verdict": "Protected", "Sources": "Defender+Intune+Compliance"},
        )
        self.assertNotIn("tenant.test", json.dumps(artifacts))

    def test_the_mode_is_filled_from_the_scope_only_while_nothing_is_typed(self):
        self.assertEqual(endpoint_cloud.derive({"endpoint_mode": None}, {}, self.cloud)["endpoint_mode"], "cloud")
        self.assertEqual(endpoint_cloud.derive({"endpoint_mode": ""}, {}, self.ad)["endpoint_mode"], "ad")
        self.assertEqual(endpoint_cloud.derive({"endpoint_mode": "ad"}, {}, self.cloud)["endpoint_mode"], "ad")
        self.assertEqual(endpoint_cloud.derive({"endpoint_mode": "cloud"}, {}, self.ad)["endpoint_mode"], "cloud")
        self.assertIsNone(endpoint_cloud.derive({}, {}, context())["endpoint_mode"])
        self.assertEqual(endpoint_cloud.derive({"endpoint_mode": "other"}, {}, self.ad)["endpoint_mode"], "ad")

    def test_the_typed_mode_decides_whether_the_file_is_read(self):
        typed_cloud = endpoint_cloud.derive({"endpoint_mode": "cloud"}, cloud_artifacts(), self.ad)
        self.assertEqual(typed_cloud["cloud"], EXPECTED_CLOUD)
        typed_ad = endpoint_cloud.derive({"endpoint_mode": "ad"}, cloud_artifacts(), self.cloud)
        self.assertEqual(typed_ad["cloud"], EMPTY_CLOUD)

    def test_everything_is_worked_out_again_on_every_call(self):
        # The Endpoint values are replaced whole when the card is saved, and a
        # file can be removed: nothing returned last time may be relied on.
        stale = {"cloud": dict(EXPECTED_CLOUD), "endpoint_totals": {"total_computers": 99}, "endpoint_mode": "cloud"}
        values = endpoint_cloud.derive(stale, {}, self.cloud)
        self.assertEqual(values["cloud"], EMPTY_CLOUD)
        self.assertEqual(values["endpoint_totals"]["total_computers"], None)
        wiped = endpoint_cloud.derive({"domains": []}, cloud_artifacts(), self.cloud)
        self.assertEqual(wiped["cloud"], EXPECTED_CLOUD)
        self.assertEqual(sorted(wiped), ["cloud", "endpoint_mode", "endpoint_totals"])

    def test_endpoint_totals_add_each_figure_across_the_domains_with_blanks_as_zero(self):
        area = {
            "domains": [
                {
                    "domain": "hq.test",
                    "total_computers": 100,
                    "audited_computers": 90,
                    "systems_ood": 7,
                    "open_wifi": 3,
                    "access_pct": "90.00%",
                    "usb_control_indication": "Yes",
                },
                {"domain": "branch.test", "total_computers": "20", "audited_computers": None, "systems_ood": ""},
                {"domain": "lab.test", "total_computers": 5, "audited_computers": 5, "systems_ood": 1, "open_wifi": 0},
                "not a domain",
            ]
        }
        self.assertEqual(
            endpoint_cloud.derive(area, {}, self.ad)["endpoint_totals"],
            {"total_computers": 125, "audited_computers": 95, "systems_ood": 8, "open_wifi": 3},
        )

    def test_endpoint_totals_with_no_domain_are_none(self):
        empty = {"total_computers": None, "audited_computers": None, "systems_ood": None, "open_wifi": None}
        self.assertEqual(endpoint_cloud.derive({}, {}, self.ad)["endpoint_totals"], empty)
        self.assertEqual(endpoint_cloud.derive({"domains": []}, {}, self.ad)["endpoint_totals"], empty)

    def test_the_totals_use_the_figures_the_endpoint_card_stores(self):
        from ghostwriter.rolodex.workbook_entry import _normalize_area_payload

        figures = {figure: 1 for figure in endpoint_cloud.DOMAIN_FIGURES}
        stored = _normalize_area_payload("endpoint", {"domains": [dict(figures, domain="hq.test")]})
        for figure in endpoint_cloud.DOMAIN_FIGURES:
            self.assertEqual(stored["domains"][0][figure], 1, figure)

    def test_the_card_takes_the_mode_and_shows_the_cloud_parts_in_cloud_mode_only(self):
        definition = endpoint_cloud.DEFINITIONS[0]
        values = option_cards.normalize_card_payload(
            definition, {"endpoint_mode": "cloud", "cloud": {"protected": 5}, "endpoint_totals": {}}, {}, self.ad
        )
        self.assertEqual(values, {"endpoint_mode": "cloud"})
        refused = option_cards.normalize_card_payload(definition, {"endpoint_mode": "hybrid"}, {}, self.ad)
        self.assertEqual(refused, {"endpoint_mode": None})

        sections = {section["type"]: section for section in definition.card["sections"]}
        self.assertEqual(sorted(sections), ["fields", "metrics", "notice", "uploads"])
        in_cloud_mode = {"path": "endpoint_mode", "equals": "cloud"}
        for section_type in ("notice", "uploads", "metrics"):
            self.assertEqual(sections[section_type]["show_if"], in_cloud_mode, section_type)
        self.assertIn("wireless network history is not collected", sections["notice"]["text"])
        # The upload path cannot test a flag's value, so the file is not flagged.
        self.assertTrue(option_cards.upload_allowed(endpoint_cloud.ENDPOINT_CLOUD, definition, self.ad))


# ---------------------------------------------------------------------------
# Database review (7.5)
# ---------------------------------------------------------------------------

INVENTORY_HEADER = (
    "IP,Hostname,Port,Engine,Instance,Version,VersionSource,DefaultPort,FoundBy,Zone,HostClass,Subnet,OnWorkstation,"
    "Internet,InAD,ServiceAccount,EndOfSupport,EndOfSupportDate,Transport,EncryptionOffered,EncryptionRequired,"
    "UnauthAccess,ProbeStatus,Notes\n"
)


def inventory_row(
    ip, port, engine, default="Yes", internet="No", eol="No", offered="Yes", unauth="Not Applicable", status="OK"
):
    return (
        f"{ip},db.hq.test,{port},{engine},,1.0,Probe,{default},Port,internal,Server,10.50.0.0/24,No,{internet},"
        f"Unknown,HQ\\svc-sql,{eol},,Plain,{offered},No,{unauth},{status},a note\n"
    )


INVENTORY_HQ = INVENTORY_HEADER + "".join(
    [
        inventory_row("10.50.0.1", 1433, "mssql", eol="Yes"),
        inventory_row("10.50.0.2", 50000, "mssql", default="No", offered="No", internet="Yes"),
        inventory_row("10.50.0.3", 5432, "postgres", offered="No", eol="Unknown"),
        inventory_row("10.50.0.4", 6379, "redis", offered="No", unauth="Yes"),
        inventory_row("10.50.0.5", 27017, "mongodb", unauth="No", eol="Yes"),
        inventory_row("10.50.0.6", 3306, "mysql", offered="Unknown", status="No Response"),
    ]
)
INVENTORY_BRANCH = INVENTORY_HEADER + "".join(
    [
        inventory_row("10.60.0.1", 1521, "oracle", internet="Unknown", offered="Unknown"),
        inventory_row("10.60.0.2", 9200, "elasticsearch", default="No", internet="Unknown", unauth="Yes"),
    ]
)
STORES_HEADER = "IP,Hostname,Port,Engine,Version,Transport,ContainerCount,ItemCount,Names,Evidence\n"
STORES_HQ = STORES_HEADER + "10.50.0.4,db.hq.test,6379,redis,7.0,Plain,2,340,payroll; hr,PING answered\n"
STORES_BRANCH = STORES_HEADER + "10.60.0.2,es.branch.test,9200,elasticsearch,8,Plain,3,9,,\n"
STORES_NONE = STORES_HEADER
RECONCILE_HQ = (
    "Source,Host,Port,Instance,ServiceAccount,AccountType,Result\n"
    "AD,sql01.hq.test,1433,,HQ\\svc-sql,User,Matched a listener\n"
    "AD,sql09.hq.test,1433,,HQ\\svc-old,User,Not seen on the network\n"
    "AD,sql10.hq.test,,REPORTS,HQ\\svc-old,User,Not seen on the network\n"
    "AD,sql04.hq.test,,APPS,HQ\\svc-app,User,Unknown: the host has a listener whose instance name could not be read\n"
    "Network,10.50.0.2,50000,,,,Not in AD\n"
)
SQL_ACCESS_HEADER = (
    "IP,Hostname,Port,Instance,LoginDomain,LoginResult,ErrorNumber,LoginAs,IsSysadmin,MixedMode,Version,Edition,"
    "RiskySettings,LinkedServers,LinkedServersWithRpc,ImpersonatableLogins,AccessibleDatabases,"
    "TrustworthyDatabases,UnencryptedDatabases,CanExecXpDirtree\n"
)
SQL_ACCESS_HQ = SQL_ACCESS_HEADER + (
    "10.50.0.1,sql01.hq.test,1433,,hq.test,Success,,HQ\\jdoe,Yes,Yes,15.0,Standard,xp_cmdshell,LNK1,LNK1,sa,"
    "master; payroll,payroll,payroll,Yes; xp_fileexist No\n"
    "10.50.0.2,sql02.hq.test,50000,,hq.test,Success,,HQ\\jdoe,No,No,15.0,Standard,,,,,master,,,No; xp_fileexist No\n"
    "10.50.0.7,sql03.hq.test,1433,,hq.test,Denied,18456,,,,,,,,,,,,,\n"
    "10.50.0.8,sql04.hq.test,1433,,hq.test,Windows authentication unavailable,18452,,,,,,,,,,,,,\n"
)
AD_SQL_INSTANCES = (
    "Domain\tHost\tPort\tInstance\tAccount\tAccountType\tEnabled\tPasswordLastSet\tDaysSincePwdSet\tLastLogonDate\t"
    "Tier0\tKerberoastable\tDescription\n"
    "DC=hq,DC=test\tsql01.hq.test\t1433\t\tsvc-sql\tUser\tTrue\t2020-01-01\t2100\t2026-11-30\tNo\tYes\tpw in vault\n"
)
DB_COUNT_KEYS = (
    "listeners",
    "non_default_port",
    "open_data_stores",
    "unencrypted",
    "unsupported",
    "internet_exposed",
    "not_in_ad",
    "ad_not_seen",
    "sql_login_allowed",
    "sql_elevated",
)


def database_artifacts(ad_instances=None, **files):
    specs = {
        "inventory": database.DB_INVENTORY,
        "stores": database.DB_OPEN_DATA_STORES,
        "reconcile": database.DB_AD_RECONCILE,
        "access": database.DB_SQL_ACCESS,
    }
    artifacts = {}
    for name, by_site in files.items():
        for site, text in by_site.items():
            put(artifacts, database.OPTION_ID, specs[name], text, scope=site)
    if ad_instances is not None:
        put(artifacts, database.OPTION_ID, database.AD_SQL_INSTANCES, ad_instances, encoding="utf-16")
    return artifacts


class DatabaseReviewTests(SimpleTestCase):
    def counts(self, artifacts, area=None, ctx=None):
        values = database.derive(area or {}, artifacts, ctx or context(internal_sql__user_access=True))
        return {key: values[key] for key in DB_COUNT_KEYS}

    def test_every_file_gives_its_counts(self):
        artifacts = database_artifacts(
            inventory={"HQ": INVENTORY_HQ},
            stores={"HQ": STORES_HQ},
            reconcile={"HQ": RECONCILE_HQ},
            access={"HQ": SQL_ACCESS_HQ},
            ad_instances=AD_SQL_INSTANCES,
        )
        self.assertEqual(
            self.counts(artifacts),
            {
                "listeners": 6,
                "non_default_port": 1,
                "open_data_stores": 1,
                "unencrypted": 3,
                "unsupported": 2,
                "internet_exposed": 1,
                "not_in_ad": 1,
                "ad_not_seen": 2,
                "sql_login_allowed": 2,
                "sql_elevated": 1,
            },
        )

    def test_two_sites_are_added_up(self):
        artifacts = database_artifacts(
            inventory={"HQ": INVENTORY_HQ, "Branch": INVENTORY_BRANCH},
            stores={"HQ": STORES_HQ, "Branch": STORES_BRANCH},
            reconcile={"HQ": RECONCILE_HQ, "Branch": RECONCILE_HQ},
        )
        counts = self.counts(artifacts)
        self.assertEqual((counts["listeners"], counts["non_default_port"], counts["open_data_stores"]), (8, 2, 2))
        self.assertEqual((counts["unencrypted"], counts["unsupported"], counts["internet_exposed"]), (3, 2, 1))
        self.assertEqual((counts["not_in_ad"], counts["ad_not_seen"]), (2, 4))

    def test_a_missing_file_gives_none_and_never_zero(self):
        self.assertEqual(self.counts({}), {key: None for key in DB_COUNT_KEYS})

        inventory_only = self.counts(database_artifacts(inventory={"HQ": INVENTORY_HQ}))
        for key in ("not_in_ad", "ad_not_seen", "sql_login_allowed", "sql_elevated"):
            self.assertIsNone(inventory_only[key], key)
        self.assertEqual(inventory_only["listeners"], 6)

        reconcile_only = self.counts(database_artifacts(reconcile={"HQ": RECONCILE_HQ}))
        self.assertEqual((reconcile_only["not_in_ad"], reconcile_only["ad_not_seen"]), (1, 2))
        for key in ("listeners", "non_default_port", "open_data_stores", "unencrypted", "unsupported"):
            self.assertIsNone(reconcile_only[key], key)
        self.assertIsNone(reconcile_only["internet_exposed"])

        access_only = self.counts(database_artifacts(access={"HQ": SQL_ACCESS_HQ}))
        self.assertEqual((access_only["sql_login_allowed"], access_only["sql_elevated"]), (2, 1))
        self.assertIsNone(access_only["listeners"])

        ad_only = self.counts(database_artifacts(ad_instances=AD_SQL_INSTANCES))
        self.assertEqual(ad_only, {key: None for key in DB_COUNT_KEYS})

    def test_an_uploaded_file_with_no_rows_counts_zero(self):
        artifacts = database_artifacts(
            inventory={"HQ": INVENTORY_HEADER},
            stores={"HQ": STORES_NONE},
            reconcile={"HQ": "Source,Host,Port,Instance,ServiceAccount,AccountType,Result\n"},
            access={"HQ": SQL_ACCESS_HEADER},
        )
        self.assertEqual(self.counts(artifacts), {key: 0 for key in DB_COUNT_KEYS})

    def test_open_data_stores_come_from_their_file_or_from_the_inventory_without_one(self):
        from_inventory = self.counts(database_artifacts(inventory={"HQ": INVENTORY_HQ, "Branch": INVENTORY_BRANCH}))
        self.assertEqual(from_inventory["open_data_stores"], 2)
        stores_only = self.counts(database_artifacts(stores={"HQ": STORES_HQ}))
        self.assertEqual(stores_only["open_data_stores"], 1)
        self.assertIsNone(stores_only["listeners"])
        # A site's own file is its count: here HQ's lists the one store its inventory has.
        mixed = database_artifacts(inventory={"HQ": INVENTORY_HQ, "Branch": INVENTORY_BRANCH}, stores={"HQ": STORES_HQ})
        self.assertEqual(self.counts(mixed)["open_data_stores"], 2)
        warnings = database.derive({}, mixed, context())["warnings"]
        self.assertFalse(any("do not agree" in warning for warning in warnings), warnings)

    def test_a_stores_file_that_disagrees_with_the_inventory_does_not_drop_the_finding(self):
        # An empty stores file beside an inventory that names an open store: the store is kept.
        artifacts = database_artifacts(
            inventory={"HQ": INVENTORY_HQ, "Branch": INVENTORY_BRANCH}, stores={"HQ": STORES_NONE}
        )
        self.assertEqual(self.counts(artifacts)["open_data_stores"], 2)
        warnings = database.derive({}, artifacts, context())["warnings"]
        self.assertTrue(any("do not agree" in warning and "HQ" in warning for warning in warnings), warnings)
        self.assertFalse(any("Branch" in warning for warning in warnings), warnings)
        # An empty stores file that agrees with its inventory is "none found".
        clean = INVENTORY_HEADER + inventory_row("10.50.0.1", 1433, "mssql")
        agreed = database_artifacts(inventory={"HQ": clean}, stores={"HQ": STORES_NONE})
        self.assertEqual(self.counts(agreed)["open_data_stores"], 0)
        self.assertEqual(database.derive({}, agreed, context())["warnings"], [])

    def test_internet_exposure_is_none_when_no_listener_was_checked_for_it(self):
        counts = self.counts(database_artifacts(inventory={"Branch": INVENTORY_BRANCH}))
        self.assertIsNone(counts["internet_exposed"])
        self.assertEqual(counts["listeners"], 2)

    def test_unknown_answers_are_not_counted(self):
        counts = self.counts(database_artifacts(inventory={"Branch": INVENTORY_BRANCH}))
        self.assertEqual((counts["unencrypted"], counts["unsupported"]), (0, 0))

    def test_user_access_outside_the_scope_gives_no_count_and_refuses_the_file(self):
        artifacts = database_artifacts(access={"HQ": SQL_ACCESS_HQ})
        out_of_scope = context(internal_sql__user_access=False)
        counts = self.counts(artifacts, ctx=out_of_scope)
        self.assertIsNone(counts["sql_login_allowed"])
        self.assertIsNone(counts["sql_elevated"])
        definition = database.DEFINITIONS[0]
        self.assertFalse(option_cards.upload_allowed(database.DB_SQL_ACCESS, definition, out_of_scope))
        self.assertTrue(
            option_cards.upload_allowed(database.DB_SQL_ACCESS, definition, context(internal_sql__user_access=True))
        )
        self.assertTrue(option_cards.upload_allowed(database.DB_INVENTORY, definition, out_of_scope))
        titles = [section["title"] for section in option_cards.filtered_sections(definition, out_of_scope)]
        self.assertNotIn("Access as an ordinary domain user", titles)

    def test_names_accounts_and_evidence_are_not_stored(self):
        artifacts = database_artifacts(
            inventory={"HQ": INVENTORY_HQ},
            stores={"HQ": STORES_HQ},
            reconcile={"HQ": RECONCILE_HQ},
            access={"HQ": SQL_ACCESS_HQ},
            ad_instances=AD_SQL_INSTANCES,
        )
        stored = json.dumps(artifacts["database"])
        for secret in ("svc-sql", "svc-old", "jdoe", "payroll", "PING answered", "pw in vault", "a note", "LNK1"):
            self.assertNotIn(secret, stored, secret)
        self.assertEqual(
            artifacts["database"]["db_open_data_stores"]["HQ"][0],
            {
                "IP": "10.50.0.4",
                "Port": "6379",
                "Engine": "redis",
                "Version": "7.0",
                "Transport": "Plain",
                "ContainerCount": "2",
                "ItemCount": "340",
            },
        )
        self.assertEqual(
            artifacts["database"]["ad_sql_instances"][0],
            {
                "Host": "sql01.hq.test",
                "AccountType": "User",
                "Domain": "DC=hq,DC=test",
                "Port": "1433",
                "Instance": "",
                "Enabled": "True",
                "Tier0": "No",
                "Kerberoastable": "Yes",
            },
        )

    def test_a_file_that_is_not_the_inventory_is_refused_by_column_name(self):
        with self.assertRaises(option_uploads.UploadError) as raised:
            put({}, database.OPTION_ID, database.DB_INVENTORY, STORES_HQ, scope="HQ")
        self.assertIn("DefaultPort", str(raised.exception))


class DatabasePrefillTests(SimpleTestCase):
    artifacts = database_artifacts(inventory={"HQ": INVENTORY_HQ})
    ctx = context(internal_sql__user_access=True)

    def test_the_inventory_fills_the_two_existing_fields_while_they_are_empty(self):
        for area in ({}, {"unsupported_dbs": {"confirm": None, "count": 0}, "db_types": None}, {"db_types": ""}):
            values = database.derive(area, self.artifacts, self.ctx)
            self.assertEqual(values["unsupported_dbs"], {"confirm": "Yes", "count": 2}, area)
            self.assertEqual(values["db_types"], "MSSQL, MySQL, PostgreSQL, MongoDB, Redis", area)

    def test_no_end_of_support_version_fills_a_no(self):
        artifacts = database_artifacts(inventory={"Branch": INVENTORY_BRANCH})
        values = database.derive({}, artifacts, self.ctx)
        self.assertEqual(values["unsupported_dbs"], {"confirm": "No", "count": 0})
        self.assertEqual(values["db_types"], "Oracle, Elasticsearch")

    def test_a_typed_value_is_not_overwritten(self):
        area = {"unsupported_dbs": {"confirm": "No", "count": 0}, "db_types": "MSSQL only"}
        values = database.derive(area, self.artifacts, self.ctx)
        self.assertNotIn("unsupported_dbs", values)
        self.assertNotIn("db_types", values)
        self.assertEqual(values["unsupported"], 2)

        typed_yes = {"unsupported_dbs": {"confirm": "Yes", "count": 9}}
        values = database.derive(typed_yes, self.artifacts, self.ctx)
        self.assertNotIn("unsupported_dbs", values)
        self.assertIn("db_types", values)

    def test_nothing_is_filled_without_an_inventory(self):
        artifacts = database_artifacts(stores={"HQ": STORES_HQ}, reconcile={"HQ": RECONCILE_HQ})
        values = database.derive({}, artifacts, self.ctx)
        self.assertEqual(sorted(values), sorted(DB_COUNT_KEYS + ("warnings", "unsupported_versions")))
        self.assertEqual(values["unsupported_versions"], [])

    def test_weak_creds_and_total_open_are_never_returned(self):
        area = {"weak_creds": 4, "total_open": 11, "subnets": "10.50.0.0/24"}
        values = database.derive(area, self.artifacts, self.ctx)
        for key in ("weak_creds", "total_open", "subnets"):
            self.assertNotIn(key, values)

    def test_the_filled_values_have_the_shape_the_sql_card_stores(self):
        from ghostwriter.rolodex.workbook_entry import _normalize_area_payload

        values = database.derive({}, self.artifacts, self.ctx)
        stored = _normalize_area_payload(
            "sql", {"unsupported_dbs": values["unsupported_dbs"], "db_types": values["db_types"]}
        )
        self.assertEqual(stored["unsupported_dbs"], values["unsupported_dbs"])
        self.assertEqual(stored["db_types"], values["db_types"])

    def test_an_engine_the_table_does_not_know_is_listed_as_written(self):
        rows = [{"Engine": "couchdb"}, {"Engine": "mssql"}, {"Engine": ""}, {"Engine": "MSSQL"}]
        self.assertEqual(database.engine_labels(rows), "MSSQL, couchdb")


# ---------------------------------------------------------------------------
# Review finding CW-B03: a cell that says neither yes nor no is not a "no"
# ---------------------------------------------------------------------------


def refused(test, option_id, spec, text, column, scope="HQ", encoding="utf-8", leaked=()):
    """Assert the upload path refuses ``text`` for ``column`` and repeats no cell of it."""

    with test.assertRaises(option_uploads.UploadError) as raised:
        put({}, option_id, spec, text, scope=scope, encoding=encoding)
    message = str(raised.exception)
    test.assertIn(column, message)
    for word in leaked:
        test.assertNotIn(word, message)


class InternalScanUnreadRowsTests(SimpleTestCase):
    """Sample selection and credentialed access: rows that name no bucket or status."""

    def stored_access(self, *statuses):
        rows = [{"IP": f"10.40.0.{number}", "AccessStatus": status} for number, status in enumerate(statuses, 1)]
        return {"internal_access_report": {"HQ": rows}}

    def stored_selection(self, *buckets):
        rows = [{"IP": f"10.20.0.{number}", "Bucket": bucket} for number, bucket in enumerate(buckets, 1)]
        return {"internal_sample_selection": {"selection": {"HQ": rows}}}

    def test_valid_statuses_are_counted_with_no_unread_row(self):
        values = internal_scan.derive({}, nexpose_artifacts(access={"HQ": access_file(full=3, failed=1)}), context())
        self.assertEqual((values["access_full"], values["access_failed"], values["access_unread"]), (3, 1, 0))
        self.assertEqual(values["warnings"], [])

    def test_a_header_only_access_report_counts_zero(self):
        values = internal_scan.derive({}, nexpose_artifacts(access={"HQ": ACCESS_HEADER}), context())
        for key in ("access_full", "access_limited", "access_failed", "access_not_assessed", "access_unread"):
            self.assertEqual(values[key], 0, key)
        self.assertEqual(values["warnings"], [])

    def test_no_access_report_leaves_the_unread_count_empty(self):
        self.assertIsNone(internal_scan.derive({}, {}, context())["access_unread"])

    def test_an_access_report_with_no_status_at_all_gives_no_counts(self):
        values = internal_scan.derive({}, self.stored_access("", "Pending", "OK"), context())
        for key in ("access_full", "access_limited", "access_failed", "access_not_assessed"):
            self.assertIsNone(values[key], key)
        self.assertEqual(values["access_unread"], 3)
        self.assertEqual(len(values["warnings"]), 1)
        self.assertIn("3 rows of the credentialed access report", values["warnings"][0])

    def test_rows_with_no_status_do_not_hide_a_low_share_of_full_access(self):
        values = internal_scan.derive({}, self.stored_access("Full", "Failed", "Failed", "", "Pending"), context())
        self.assertEqual((values["access_full"], values["access_failed"], values["access_unread"]), (1, 2, 2))
        self.assertEqual(len(values["warnings"]), 2)
        self.assertIn("1 of 3 scanned hosts", values["warnings"][0])
        self.assertIn("2 rows of the credentialed access report", values["warnings"][1])
        for warning in values["warnings"]:
            self.assertNotIn("Pending", warning)

    def test_the_card_shows_the_rows_with_no_status(self):
        paths = [
            item["path"]
            for section in internal_scan.DEFINITIONS[0].card["sections"]
            for item in section.get("items", [])
        ]
        self.assertIn("access_unread", paths)

    def test_a_selection_with_no_bucket_at_all_gives_no_bucket_counts(self):
        values = internal_scan.derive({}, self.stored_selection("", "Surprise"), context())
        site = values["sample"]["sites"][0]
        self.assertEqual(site["hosts_selected"], 2)
        for bucket in ("required", "risk_flagged", "random"):
            self.assertIsNone(site[bucket], bucket)
            self.assertIsNone(values["sample"][bucket], bucket)
        self.assertEqual(len(values["warnings"]), 1)
        self.assertIn("HQ (2)", values["warnings"][0])
        self.assertNotIn("Surprise", values["warnings"][0])

    def test_a_selected_host_with_no_bucket_is_reported_beside_the_counted_ones(self):
        values = internal_scan.derive({}, self.stored_selection("Required", "random", "Surprise"), context())
        site = values["sample"]["sites"][0]
        self.assertEqual(
            (site["hosts_selected"], site["required"], site["risk_flagged"], site["random"]), (3, 1, 0, 1)
        )
        self.assertEqual(len(values["warnings"]), 1)
        self.assertIn("HQ (1)", values["warnings"][0])

    def test_a_valid_selection_and_a_header_only_selection_warn_about_nothing(self):
        for text, expected in ((SELECTION_HQ, (4, 2, 1, 1)), (SELECTION_HEADER, (0, 0, 0, 0))):
            values = internal_scan.derive({}, nexpose_artifacts(selection={"HQ": text}), context())
            site = values["sample"]["sites"][0]
            self.assertEqual(
                (site["hosts_selected"], site["required"], site["risk_flagged"], site["random"]), expected
            )
            self.assertEqual(values["warnings"], [])

    def test_the_selection_file_is_refused_for_a_bucket_or_an_address_it_does_not_use(self):
        row = "1,{ip},a.hq.test,Server,10.20.0.0/24,{bucket},x,\n"
        put({}, internal_scan.OPTION_ID, internal_scan.SAMPLE_SELECTION, SELECTION_HQ, scope="HQ")
        for ip, bucket, column in (
            ("10.20.0.1", "Surprise", "Bucket"),
            ("10.20.0.1", "", "Bucket"),
            ("", "Required", "IP"),
        ):
            text = SELECTION_HEADER + row.format(ip=ip, bucket=bucket)
            refused(self, internal_scan.OPTION_ID, internal_scan.SAMPLE_SELECTION, text, column, leaked=("Surprise",))

    def test_the_access_report_is_refused_for_a_status_or_an_address_it_does_not_use(self):
        row = "{ip},a.hq.test,Linux,{status},SSH,,,1,\n"
        for status in ("Full", "limited", "FAILED", "Not Assessed"):
            text = ACCESS_HEADER + row.format(ip="10.40.0.1", status=status)
            put({}, internal_scan.OPTION_ID, internal_scan.ACCESS_REPORT, text, scope="HQ")
        for ip, status, column in (
            ("10.40.0.1", "Partial", "AccessStatus"),
            ("10.40.0.1", "", "AccessStatus"),
            ("", "Full", "IP"),
        ):
            text = ACCESS_HEADER + row.format(ip=ip, status=status)
            refused(self, internal_scan.OPTION_ID, internal_scan.ACCESS_REPORT, text, column, leaked=("Partial",))

    def test_the_exclusions_file_is_refused_for_a_blank_host_or_reason_or_an_unknown_type(self):
        header = EXCLUSIONS_HQ.splitlines(keepends=True)[0]
        row = "{host},10.20.0.9,{kind},{reason},A Person,2026-12-01,Yes,Random,10.20.1.40\n"
        for kind in ("ClientExclusion", "ScopeExclusion", "AuthFailure", "Unreachable", ""):
            text = header + row.format(host="10.20.0.9", kind=kind, reason="Fragile lab controller")
            put({}, internal_scan.OPTION_ID, internal_scan.SAMPLE_EXCLUSIONS, text, scope="HQ")
        for host, kind, reason, column in (
            ("", "ClientExclusion", "Fragile lab controller", "Host"),
            ("10.20.0.9", "ClientExclusion", "", "Reason"),
            ("10.20.0.9", "Holiday", "Fragile lab controller", "Type"),
        ):
            text = header + row.format(host=host, kind=kind, reason=reason)
            refused(
                self,
                internal_scan.OPTION_ID,
                internal_scan.SAMPLE_EXCLUSIONS,
                text,
                column,
                leaked=("Holiday", "Fragile"),
            )

    def test_a_long_exclusion_reason_is_kept_short_and_not_refused(self):
        header = EXCLUSIONS_HQ.splitlines(keepends=True)[0]
        reason = "Fragile lab controller " * 60
        text = header + f"10.20.0.9,10.20.0.9,ClientExclusion,{reason},A Person,2026-12-01,Yes,Random,\n"
        artifacts = put({}, internal_scan.OPTION_ID, internal_scan.SAMPLE_EXCLUSIONS, text, scope="HQ")
        site = internal_scan.derive({}, artifacts, context())["sample"]["sites"][0]
        self.assertEqual(len(site["exclusions"]), 1)
        self.assertLessEqual(len(site["exclusions"][0]["reason"]), internal_scan.REASON_MAX)


class EndpointCloudUnreadRowsTests(SimpleTestCase):
    """Cloud-managed endpoints: a device is Protected only when its row says so."""

    cloud = context(internal_endpoint__endpoint_mode="cloud")

    def stored(self, *rows):
        return {"endpoint_cloud": [{"Scope": scope, "Verdict": verdict, "Sources": ""} for scope, verdict in rows]}

    def test_a_header_only_file_counts_zero_devices(self):
        values = endpoint_cloud.derive({}, cloud_artifacts(CLOUD_HEADER), self.cloud)
        self.assertEqual(
            {key: values["cloud"][key] for key in ("devices_total", "protected", "missing", "unknown", "unread")},
            {"devices_total": 0, "protected": 0, "missing": 0, "unknown": 0, "unread": 0},
        )

    def test_a_verdict_the_tool_does_not_write_is_unknown_and_never_protected(self):
        cloud = endpoint_cloud.derive(
            {}, self.stored(("Assessed", "Protected?"), ("Assessed", ""), ("Assessed", "Not Assessed")), self.cloud
        )["cloud"]
        self.assertEqual((cloud["devices_total"], cloud["protected"], cloud["missing"], cloud["unknown"]), (3, 0, 0, 3))

    def test_a_file_with_no_scope_the_tool_writes_gives_no_figures(self):
        cloud = endpoint_cloud.derive({}, self.stored(("", "Protected"), ("Assesed", "Missing")), self.cloud)["cloud"]
        for key in ("devices_total", "protected", "missing", "unknown"):
            self.assertIsNone(cloud[key], key)
        self.assertEqual(cloud["sources"], {"intune": None, "compliance": None, "defender": None})
        self.assertEqual(cloud["unread"], 2)

    def test_a_row_with_no_scope_is_counted_apart_from_the_assessed_devices(self):
        cloud = endpoint_cloud.derive(
            {}, self.stored(("Assessed", "Missing"), ("Assessed", "Protected"), ("", "Protected")), self.cloud
        )["cloud"]
        self.assertEqual((cloud["devices_total"], cloud["protected"], cloud["missing"]), (2, 1, 1))
        self.assertEqual(cloud["unread"], 1)

    def test_the_card_shows_the_rows_with_no_scope(self):
        paths = [
            item["path"]
            for section in endpoint_cloud.DEFINITIONS[0].card["sections"]
            for item in section.get("items", [])
        ]
        self.assertIn("cloud.unread", paths)

    def test_the_file_is_refused_for_a_scope_or_a_verdict_it_does_not_use(self):
        for scope in endpoint_cloud.SCOPES:
            for verdict in endpoint_cloud.VERDICTS + ("",):
                cloud_artifacts(CLOUD_HEADER + cloud_row(1, scope, verdict, "Intune"))
        for scope, verdict, column in (
            ("Assesed", "Protected", "Scope"),
            ("", "Protected", "Scope"),
            ("Assessed", "Protectedish", "Verdict"),
        ):
            refused(
                self,
                endpoint_cloud.OPTION_ID,
                endpoint_cloud.ENDPOINT_CLOUD,
                CLOUD_HEADER + cloud_row(1, scope, verdict, "Intune"),
                column,
                scope=None,
                encoding="utf-16",
                leaked=("Assesed", "Protectedish"),
            )

    def test_a_total_is_none_until_a_domain_holds_that_figure(self):
        area = {
            "domains": [
                {"domain": "hq.test", "total_computers": 10, "audited_computers": "", "open_wifi": None},
                {"domain": "branch.test", "total_computers": None, "audited_computers": None},
            ]
        }
        totals = endpoint_cloud.derive(area, {}, context(internal_endpoint__endpoint_mode="ad"))["endpoint_totals"]
        self.assertEqual(
            totals, {"total_computers": 10, "audited_computers": None, "systems_ood": None, "open_wifi": None}
        )
        # A typed 0 is a figure.
        area["domains"][1]["open_wifi"] = 0
        totals = endpoint_cloud.derive(area, {}, context(internal_endpoint__endpoint_mode="ad"))["endpoint_totals"]
        self.assertEqual(totals["open_wifi"], 0)


class DatabaseUnreadRowsTests(SimpleTestCase):
    """Database review: Unknown, blank and unrecognised answers are not a "no"."""

    ctx = context(internal_sql__user_access=True)

    def derive(self, artifacts, area=None, ctx=None):
        return database.derive(area or {}, artifacts, ctx or self.ctx)

    def inventory(self, *rows):
        return database_artifacts(inventory={"HQ": INVENTORY_HEADER + "".join(rows)})

    def test_explicit_negatives_count_zero_and_fill_a_no(self):
        values = self.derive(
            self.inventory(inventory_row("10.50.0.1", 1433, "mssql"), inventory_row("10.50.0.2", 5432, "postgres"))
        )
        for key in ("non_default_port", "unencrypted", "unsupported", "internet_exposed", "open_data_stores"):
            self.assertEqual(values[key], 0, key)
        self.assertEqual(values["unsupported_dbs"], {"confirm": "No", "count": 0})
        self.assertEqual(values["warnings"], [])

    def test_a_header_only_inventory_counts_zero_with_no_warning(self):
        values = self.derive(database_artifacts(inventory={"HQ": INVENTORY_HEADER}))
        for key in ("listeners", "non_default_port", "unencrypted", "unsupported", "open_data_stores"):
            self.assertEqual(values[key], 0, key)
        self.assertEqual(values["unsupported_dbs"], {"confirm": "No", "count": 0})
        self.assertEqual(values["warnings"], [])

    def test_an_inventory_of_unknowns_gives_no_counts_and_fills_nothing(self):
        rows = [
            inventory_row(
                f"10.50.0.{number}",
                6379,
                "redis",
                default="",
                internet="Unknown",
                eol="Unknown",
                offered="Unknown",
                unauth="Unknown",
                status="No Response",
            )
            for number in (1, 2)
        ]
        values = self.derive(self.inventory(*rows))
        self.assertEqual(values["listeners"], 2)
        for key in ("non_default_port", "unencrypted", "unsupported", "internet_exposed", "open_data_stores"):
            self.assertIsNone(values[key], key)
        self.assertNotIn("unsupported_dbs", values)
        self.assertEqual(len(values["warnings"]), 5)
        for warning in values["warnings"]:
            self.assertIn("2 rows", warning)

    def test_a_finding_beside_unknowns_is_counted_and_the_gap_is_reported(self):
        values = self.derive(
            self.inventory(
                inventory_row("10.50.0.1", 1433, "mssql", eol="Yes", offered="No", internet="Yes", default="No"),
                inventory_row(
                    "10.50.0.2", 6379, "redis", eol="Unknown", offered="Unknown", internet="Unknown", default=""
                ),
                inventory_row("10.50.0.3", 6379, "redis", unauth="Yes"),
                inventory_row("10.50.0.4", 6379, "redis", unauth="Unknown"),
            )
        )
        self.assertEqual(
            {key: values[key] for key in ("non_default_port", "unencrypted", "unsupported", "internet_exposed")},
            {"non_default_port": 1, "unencrypted": 1, "unsupported": 1, "internet_exposed": 1},
        )
        self.assertEqual(values["open_data_stores"], 1)
        self.assertEqual(values["unsupported_dbs"], {"confirm": "Yes", "count": 1})
        self.assertEqual(len(values["warnings"]), 5)
        for warning in values["warnings"]:
            self.assertIn("1 row", warning)

    def test_a_no_is_not_filled_while_a_version_is_not_known(self):
        values = self.derive(
            self.inventory(
                inventory_row("10.50.0.1", 1433, "mssql"), inventory_row("10.50.0.2", 3306, "mysql", eol="Unknown")
            )
        )
        self.assertEqual(values["unsupported"], 0)
        self.assertNotIn("unsupported_dbs", values)
        self.assertIn("db_types", values)
        self.assertEqual(len(values["warnings"]), 1)
        self.assertIn("end-of-support", values["warnings"][0])

    def test_stored_rows_with_a_word_the_tool_does_not_write_are_not_a_no(self):
        artifacts = self.inventory(inventory_row("10.50.0.1", 1433, "mssql"))
        artifacts["database"]["db_inventory"]["HQ"][0].update(
            {"EndOfSupport": "Maybe", "EncryptionOffered": "", "UnauthAccess": "Open?", "DefaultPort": "n/a"}
        )
        values = self.derive(artifacts)
        for key in ("non_default_port", "unencrypted", "unsupported", "open_data_stores"):
            self.assertIsNone(values[key], key)
        self.assertEqual(values["internet_exposed"], 0)
        self.assertNotIn("unsupported_dbs", values)
        for warning in values["warnings"]:
            for word in ("Maybe", "Open?", "n/a"):
                self.assertNotIn(word, warning)

    def test_a_reconciliation_that_matched_nothing_either_way_gives_no_counts(self):
        header = "Source,Host,Port,Instance,ServiceAccount,AccountType,Result\n"
        unknown = "AD,sql04.hq.test,,APPS,HQ\\svc-app,User,Unknown: the instance name could not be read\n"
        values = self.derive(database_artifacts(reconcile={"HQ": header + unknown + unknown}))
        self.assertIsNone(values["not_in_ad"])
        self.assertIsNone(values["ad_not_seen"])
        self.assertEqual(len(values["warnings"]), 1)
        self.assertIn("2 rows of the Active Directory reconciliation", values["warnings"][0])
        self.assertNotIn("instance name", values["warnings"][0])

        mixed = self.derive(database_artifacts(reconcile={"HQ": RECONCILE_HQ}))
        self.assertEqual((mixed["not_in_ad"], mixed["ad_not_seen"]), (1, 2))
        self.assertIn("1 row of the Active Directory reconciliation", mixed["warnings"][0])

        matched = header + "AD,sql01.hq.test,1433,,HQ\\svc-sql,User,Matched a listener\n"
        clean = self.derive(database_artifacts(reconcile={"HQ": matched}))
        self.assertEqual((clean["not_in_ad"], clean["ad_not_seen"], clean["warnings"]), (0, 0, []))

    def test_logins_that_errored_or_were_not_tried_are_not_refusals(self):
        row = "10.50.0.{n},sql0{n}.hq.test,1433,,hq.test,{result},,,{sysadmin},,,,,,,,,,,\n"
        errors = SQL_ACCESS_HEADER + "".join(
            [
                row.format(n=1, result="Error", sysadmin="Unknown"),
                row.format(n=2, result="Not attempted (check stopped)", sysadmin="Unknown"),
            ]
        )
        values = self.derive(database_artifacts(access={"HQ": errors}))
        self.assertIsNone(values["sql_login_allowed"])
        self.assertIsNone(values["sql_elevated"])
        self.assertEqual(len(values["warnings"]), 2)
        self.assertNotIn("check stopped", " ".join(values["warnings"]))

        refused_only = SQL_ACCESS_HEADER + row.format(n=1, result="Denied", sysadmin="")
        values = self.derive(database_artifacts(access={"HQ": refused_only}))
        self.assertEqual((values["sql_login_allowed"], values["sql_elevated"], values["warnings"]), (0, 0, []))

        with_error = SQL_ACCESS_HQ + row.format(n=9, result="Error", sysadmin="")
        mixed = self.derive(database_artifacts(access={"HQ": with_error}))
        self.assertEqual((mixed["sql_login_allowed"], mixed["sql_elevated"]), (2, 1))
        self.assertEqual(len(mixed["warnings"]), 2)
        self.assertIn("1 row of the SQL Server access file", mixed["warnings"][0])

    def test_a_login_that_succeeded_without_a_role_answer_is_not_counted_as_not_elevated(self):
        row = "10.50.0.1,sql01.hq.test,1433,,hq.test,Success,,HQ\\jdoe,{sysadmin},,,,,,,,,,,\n"
        values = self.derive(database_artifacts(access={"HQ": SQL_ACCESS_HEADER + row.format(sysadmin="Unknown")}))
        self.assertEqual(values["sql_login_allowed"], 1)
        self.assertIsNone(values["sql_elevated"])
        self.assertEqual(len(values["warnings"]), 1)
        self.assertIn("sysadmin", values["warnings"][0])

    def test_sql_access_outside_the_scope_warns_about_nothing(self):
        row = "10.50.0.1,sql01.hq.test,1433,,hq.test,Error,,,,,,,,,,,,,,\n"
        artifacts = database_artifacts(access={"HQ": SQL_ACCESS_HEADER + row})
        values = self.derive(artifacts, ctx=context(internal_sql__user_access=False))
        self.assertEqual(values["warnings"], [])
        self.assertIsNone(values["sql_login_allowed"])

    def test_a_stores_file_beside_an_inventory_that_does_not_say_is_not_a_disagreement(self):
        artifacts = database_artifacts(
            inventory={"HQ": INVENTORY_HEADER + inventory_row("10.50.0.4", 6379, "redis", unauth="Unknown")},
            stores={"HQ": STORES_HQ},
        )
        values = self.derive(artifacts)
        self.assertEqual(values["open_data_stores"], 1)
        self.assertEqual(values["warnings"], [])

    def test_the_card_lists_the_rows_the_counts_leave_out(self):
        sections = database.DEFINITIONS[0].card["sections"]
        self.assertIn(("warnings", "warnings"), [(section["type"], section.get("path")) for section in sections])

    def test_the_inventory_is_refused_for_an_answer_it_does_not_use(self):
        put({}, database.OPTION_ID, database.DB_INVENTORY, INVENTORY_HQ, scope="HQ")
        for change, column in (
            ({"unauth": "Open"}, "UnauthAccess"),
            ({"unauth": ""}, "UnauthAccess"),
            ({"eol": "Soon"}, "EndOfSupport"),
            ({"eol": ""}, "EndOfSupport"),
            ({"ip": ""}, "IP"),
            ({"engine": ""}, "Engine"),
        ):
            values = {"ip": "10.50.0.1", "port": 1433, "engine": "mssql"}
            values.update(change)
            refused(
                self,
                database.OPTION_ID,
                database.DB_INVENTORY,
                INVENTORY_HEADER + inventory_row(**values),
                column,
                leaked=("Open", "Soon"),
            )

    def test_the_other_files_are_refused_for_a_blank_cell_the_tool_always_writes(self):
        cases = (
            (database.DB_OPEN_DATA_STORES, STORES_HEADER + ",db.hq.test,6379,redis,7.0,Plain,2,340,,\n", "IP"),
            (database.DB_OPEN_DATA_STORES, STORES_HEADER + "10.50.0.4,db.hq.test,6379,,7.0,Plain,2,340,,\n", "Engine"),
            (
                database.DB_AD_RECONCILE,
                "Source,Host,Port,Instance,ServiceAccount,AccountType,Result\n,sql01.hq.test,1433,,,User,Not in AD\n",
                "Source",
            ),
            (
                database.DB_AD_RECONCILE,
                "Source,Host,Port,Instance,ServiceAccount,AccountType,Result\nAD,sql01.hq.test,1433,,,User,\n",
                "Result",
            ),
            (
                database.DB_SQL_ACCESS,
                SQL_ACCESS_HEADER + "10.50.0.1,sql01.hq.test,1433,,hq.test,,,,,,,,,,,,,,,\n",
                "LoginResult",
            ),
        )
        for spec, text, column in cases:
            refused(self, database.OPTION_ID, spec, text, column)


# ---------------------------------------------------------------------------
# Through the project page: upload, rebuild, save
# ---------------------------------------------------------------------------


class Section7ViewTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = MgrFactory(password=PASSWORD)

    def setUp(self):
        self.client_auth = Client()
        self.assertTrue(self.client_auth.login(username=self.user.username, password=PASSWORD))

    def url(self, project):
        return reverse("rolodex:project_workbook_data_update", kwargs={"pk": project.pk})

    def upload(self, project, option, key, text, scope=None, encoding="utf-8"):
        upload = SimpleUploadedFile("upload.csv", text.encode(encoding), content_type="text/csv")
        data = {"option_upload": upload, "option": option, "upload_key": key}
        if scope:
            data["scope"] = scope
        return self.client_auth.post(self.url(project), data)

    def post_json(self, project, payload):
        return self.client_auth.post(self.url(project), json.dumps(payload), content_type="application/json")

    def test_internal_nexpose_files_reach_the_workbook_and_the_rows_stay_off_the_page(self):
        project = ca_project(depth="express")
        with registered(*ALL_DEFINITIONS):
            self.assertEqual(
                self.upload(project, "internal.nexpose", "sample_selection", SELECTION_HQ).status_code, 400
            )
            for key, text in (
                ("sample_selection", SELECTION_HQ),
                ("sample_summary", SUMMARY_HQ),
                ("sample_exclusions", EXCLUSIONS_HQ),
                ("access_report", access_file(full=1, failed=3)),
            ):
                response = self.upload(project, "internal.nexpose", key, text, scope="HQ")
                self.assertEqual(response.status_code, 200, response.content)
        body = response.json()
        self.assertNotIn("internal_sample_selection", body["data_artifacts"])
        self.assertNotIn("internal_access_report", body["data_artifacts"])
        area = body["workbook_data"]["internal_nexpose"]
        self.assertEqual(area["sample"]["hosts_discovered"], 52)
        self.assertEqual(area["sample"]["hosts_selected"], 4)
        self.assertEqual(area["sample"]["sites"][0]["seed"], "CW-TEST-001")
        self.assertEqual((area["access_full"], area["access_failed"]), (1, 3))
        self.assertEqual(len(area["warnings"]), 1)
        self.assertIn("1 of 4 scanned hosts", area["warnings"][0])

        project.refresh_from_db()
        self.assertEqual(project.data_artifacts["internal_sample_selection"]["summary"]["HQ"], SUMMARY_HQ)

    def test_host_rows_are_tagged_on_the_rebuild_and_typed_fields_are_saved(self):
        project = ca_project()
        project.workbook_data = {
            "internal_nexpose": {
                "host_counts": [{"host": "10.20.0.1 (dc1.hq.test)", "high": 1, "med": 0, "low": 0}],
                "top_hosts": [
                    {"host": "10.20.0.1 (dc1.hq.test)", "high": 1, "med": 0, "low": 0, "total": 1, "score": 3},
                    {"host": "10.99.0.7", "high": 0, "med": 1, "low": 0, "total": 1, "score": 2},
                ],
            }
        }
        project.save()
        with registered(*ALL_DEFINITIONS):
            response = self.upload(project, "internal.nexpose", "sample_selection", SELECTION_HQ, scope="HQ")
            self.assertEqual(response.status_code, 200, response.content)
            area = response.json()["workbook_data"]["internal_nexpose"]
            self.assertEqual([row["bucket"] for row in area["top_hosts"]], ["required", None])
            self.assertEqual(area["host_counts"][0]["bucket"], "required")

            response = self.post_json(
                project,
                {
                    "areas": {
                        "internal_nexpose": {
                            "sample": {"hosts_discovered_typed": 75},
                            "validated_tested": 6,
                            "validated_exploitable": 1,
                            "validated_exploitable_rows": [
                                {"host": "10.20.0.1", "vulnerability": "Example flaw", "how_confirmed": "By hand"}
                            ],
                        }
                    }
                },
            )
        self.assertEqual(response.status_code, 200, response.content)
        area = response.json()["workbook_data"]["internal_nexpose"]
        self.assertEqual(area["sample"]["hosts_discovered_typed"], 75)
        self.assertEqual(area["sample"]["hosts_discovered"], 75)
        self.assertEqual(area["sample"]["hosts_selected"], 4)
        self.assertEqual(area["top_hosts"][0]["bucket"], "required")
        # Validation by hand is in a Comprehensive Hybrid scope.
        self.assertEqual((area["validated_tested"], area["validated_exploitable"]), (6, 1))
        self.assertEqual(
            area["validated_exploitable_rows"],
            [{"host": "10.20.0.1", "vulnerability": "Example flaw", "how_confirmed": "By hand"}],
        )

    def test_validation_fields_are_not_taken_on_an_express(self):
        project = ca_project(depth="express")
        with registered(*ALL_DEFINITIONS):
            response = self.post_json(
                project,
                {"areas": {"internal_nexpose": {"validated_tested": 6, "sample": {"hosts_eligible_typed": 30}}}},
            )
        self.assertEqual(response.status_code, 200, response.content)
        area = response.json()["workbook_data"]["internal_nexpose"]
        self.assertIsNone(area["validated_tested"])
        self.assertEqual(area["sample"]["hosts_eligible"], 30)
        # An Express scan covers a sample, and no selection file is uploaded yet.
        self.assertEqual(len(area["warnings"]), 1)
        self.assertIn("no sample selection file", area["warnings"][0])

    def test_endpoint_values_survive_the_card_being_saved(self):
        project = ca_project()
        domain = {"domain": "hq.test", "total_computers": 10, "audited_computers": 8, "systems_ood": 2, "open_wifi": 1}
        with registered(*ALL_DEFINITIONS):
            response = self.upload(
                project, "internal.endpoint", "endpoint_cloud", CLOUD_FILE, encoding="utf-16"
            )
            self.assertEqual(response.status_code, 200, response.content)
            area = response.json()["workbook_data"]["endpoint"]
            # A Hybrid client's endpoints are assessed through Active Directory.
            self.assertEqual(area["endpoint_mode"], "ad")
            self.assertEqual(area["cloud"], EMPTY_CLOUD)

            # The page saves the Endpoint card whole: the domains and the mode.
            response = self.post_json(
                project, {"areas": {"endpoint": {"domains": [domain], "endpoint_mode": "cloud"}}}
            )
            self.assertEqual(response.status_code, 200, response.content)
            area = response.json()["workbook_data"]["endpoint"]
            self.assertEqual(area["endpoint_mode"], "cloud")
            self.assertEqual(area["cloud"], EXPECTED_CLOUD)
            # Open wireless history is not collected in cloud mode, so the
            # figure typed in AD mode is no total there. The row keeps it.
            self.assertEqual(
                area["endpoint_totals"],
                {"total_computers": 10, "audited_computers": 8, "systems_ood": 2, "open_wifi": None},
            )
            self.assertEqual(area["domains"][0]["domain"], "hq.test")
            self.assertEqual(area["domains"][0]["open_wifi"], 1)

            response = self.post_json(project, {"areas": {"endpoint": {"domains": [domain], "endpoint_mode": "ad"}}})
            area = response.json()["workbook_data"]["endpoint"]
            self.assertEqual(area["endpoint_mode"], "ad")
            self.assertEqual(area["cloud"], EMPTY_CLOUD)
            self.assertEqual(
                area["endpoint_totals"],
                {"total_computers": 10, "audited_computers": 8, "systems_ood": 2, "open_wifi": 1},
            )

    def test_a_cloud_native_scope_fills_the_cloud_mode(self):
        project = ca_project(preset="Cloud-Native")
        with registered(*ALL_DEFINITIONS):
            response = self.upload(
                project, "internal.endpoint", "endpoint_cloud", CLOUD_FILE, encoding="utf-16"
            )
        self.assertEqual(response.status_code, 200, response.content)
        area = response.json()["workbook_data"]["endpoint"]
        self.assertEqual(area["endpoint_mode"], "cloud")
        self.assertEqual(area["cloud"], EXPECTED_CLOUD)
        self.assertNotIn("endpoint_cloud", response.json()["data_artifacts"])

    def test_the_sql_access_file_is_refused_on_an_express(self):
        express = ca_project(depth="express")
        comprehensive = ca_project()
        with registered(*ALL_DEFINITIONS):
            refused = self.upload(express, "internal.sql", "db_sql_access", SQL_ACCESS_HQ, scope="HQ")
            allowed = self.upload(comprehensive, "internal.sql", "db_sql_access", SQL_ACCESS_HQ, scope="HQ")
        self.assertEqual(refused.status_code, 400)
        self.assertEqual(allowed.status_code, 200, allowed.content)
        area = allowed.json()["workbook_data"]["sql"]
        self.assertEqual((area["sql_login_allowed"], area["sql_elevated"]), (2, 1))
        self.assertIsNone(area["listeners"])

    def test_database_files_fill_the_counts_and_leave_typed_fields_alone(self):
        project = ca_project()
        with registered(*ALL_DEFINITIONS):
            self.post_json(project, {"areas": {"sql": {"total_open": 11, "weak_creds": 4, "db_types": "MSSQL only"}}})
            response = self.upload(project, "internal.sql", "db_inventory", INVENTORY_HQ, scope="HQ")
            self.assertEqual(response.status_code, 200, response.content)
            response = self.upload(
                project, "internal.sql", "ad_sql_instances", AD_SQL_INSTANCES, encoding="utf-16"
            )
            self.assertEqual(response.status_code, 200, response.content)
        area = response.json()["workbook_data"]["sql"]
        self.assertEqual((area["listeners"], area["unsupported"], area["open_data_stores"]), (6, 2, 1))
        self.assertIsNone(area["not_in_ad"])
        self.assertEqual((area["total_open"], area["weak_creds"], area["db_types"]), (11, 4, "MSSQL only"))
        self.assertEqual(area["unsupported_dbs"], {"confirm": "Yes", "count": 2})
        self.assertNotIn("database", response.json()["data_artifacts"])

    def test_the_page_draws_the_three_cards(self):
        project = ca_project()
        with registered(*ALL_DEFINITIONS):
            response = self.client_auth.get(reverse("rolodex:project_detail", kwargs={"pk": project.pk}))
        self.assertEqual(response.status_code, 200)
        cards = response.context["option_cards_json"]
        for option_id in ("internal.nexpose", "internal.endpoint", "internal.sql"):
            self.assertIn(option_id, cards)
            self.assertFalse(cards[option_id]["scored"])
        self.assertEqual(
            [upload["key"] for upload in cards["internal.nexpose"]["uploads"]],
            [
                "sample_selection",
                "sample_summary",
                "sample_exclusions",
                "build_selection",
                "full_summary",
                "access_report",
                "validation_results",
                "ad_comparison",
            ],
        )
