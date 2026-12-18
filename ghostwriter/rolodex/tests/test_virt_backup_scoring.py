"""Tests for the Internal option "Virtualization & Backup" (``internal.virt_backup``).

The cases are the test table of ``Virt_Backup_Internal_Scoring_Spec.md``
(section 12) and the management-plane rows of
``Virt_Backup_Layers1-2_Scoring_Spec.md`` (section 9). Every fixture is
synthetic. The backup questionnaire module is replaced by a stand-in, so
these tests do not depend on it.
"""

# Standard Libraries
import csv
import io
import json
import sys
from copy import deepcopy
from types import SimpleNamespace
from unittest import mock

# Django Imports
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client, SimpleTestCase, TestCase
from django.urls import reverse

# Ghostwriter Libraries
import ghostwriter.rolodex as rolodex_package
from ghostwriter.factories import MgrFactory
from ghostwriter.rolodex import option_cards, option_uploads
from ghostwriter.rolodex.scoring import virt_backup as vb
from ghostwriter.rolodex.scoring import virt_backup_rules as rules
from ghostwriter.rolodex.scoring.context import refresh_cross_option_facts
from ghostwriter.rolodex.tests.test_scoring_registry import ca_project, registered

PASSWORD = "SuperNaturalReporting!"
DEFINITION = vb.DEFINITIONS[0]

INVENTORY_COLUMNS = [
    "IP",
    "Hostname",
    "Roles",
    "Product",
    "Confidence",
    "MatchedOn",
    "OS",
    "DomainJoined",
    "OpenMgmtServices",
    "KEVCount",
    "ExploitableCount",
    "CriticalCount",
    "Obsolete",
    "ScannerZone",
]
EXPOSURE_COLUMNS = ["IP", "Hostname", "Roles", "Port", "Protocol", "Service", "Reason", "ScannerZone"]
VULNS_COLUMNS = [
    "IP",
    "Hostname",
    "Roles",
    "Product",
    "VulnID",
    "Title",
    "CVEs",
    "Severity",
    "CVSS",
    "KEV",
    "KEVRansomwareUse",
    "KEVDateAdded",
    "Exploits",
    "MalwareKits",
    "Obsolete",
]
SIGNED = {"mgmt_plane": {"signed_off": True, "signed_off_by": "Test Assessor", "signed_off_date": "2026-12-01"}}
CONSOLE = "Management console reachable"
SHELL = "Interactive management shell reachable"
IPMI = "IPMI reachable (authentication weaknesses are protocol-level)"


# ---------------------------------------------------------------------------
# Fixture builders
# ---------------------------------------------------------------------------


def delimited(columns, rows, delimiter=","):
    handle = io.StringIO()
    writer = csv.writer(handle, delimiter=delimiter, lineterminator="\n")
    writer.writerow(columns)
    for row in rows:
        writer.writerow([row.get(column, "") for column in columns])
    return handle.getvalue()


def asset(ip="10.20.0.11", roles="Hypervisor", **values):
    row = {"IP": ip, "Roles": roles, "Confidence": "high", "Product": "Test product", "ScannerZone": "User VLAN"}
    row.update(values)
    return row


def inventory(*rows):
    return delimited(INVENTORY_COLUMNS, rows)


def exposure(*reasons):
    return delimited(
        EXPOSURE_COLUMNS,
        [{"IP": f"10.20.0.{index + 11}", "Reason": reason, "Port": "443"} for index, reason in enumerate(reasons)],
    )


def vulns(*rows):
    return delimited(VULNS_COLUMNS, rows)


def vsphere_audit(statuses=None, default="Compliant", only=None, details="1 host checked", source="Broadcom KB 369707"):
    """A vSphere results file: tab-separated, the two text columns in double quotes."""

    statuses = statuses or {}
    lines = ["Check\tStatus\tDetails\tSource"]
    for check_id, (title, _score) in rules.VSPHERE_CHECKS.items():
        if only is not None and check_id not in only:
            continue
        lines.append(f'{check_id} {title}\t{statuses.get(check_id, default)}\t"{details}"\t"{source}"')
    return "\n".join(lines) + "\n"


def vsphere_hosts(*rows):
    columns = [
        "Host",
        "Version",
        "Build",
        "Domain",
        "MembershipStatus",
        "esxAdminsGroup",
        "esxAdminsGroupAutoAdd",
        "authValidateInterval",
    ]
    filled = []
    for index, row in enumerate(rows):
        values = {
            "Host": f"esx{index + 1}.test.invalid",
            "Version": "8.0.3",
            "Build": "24022510",
            "Domain": "",
            "esxAdminsGroup": "",
            "esxAdminsGroupAutoAdd": "false",
            "authValidateInterval": "90",
        }
        values.update(row)
        filled.append(values)
    return delimited(columns, filled, delimiter="\t")


def vsphere_permissions(*principals):
    columns = ["Principal", "IsGroup", "Domain", "Role", "Entity", "EntityType", "Propagate"]
    rows = [
        {
            "Principal": principal,
            "IsGroup": "True",
            "Domain": principal.split("\\")[0],
            "Role": "Admin",
            "Entity": "Datacenters",
            "EntityType": "Folder",
            "Propagate": "True",
        }
        for principal in principals
    ]
    return delimited(columns, rows, delimiter="\t")


def hyperv_audit(hosts, default="Compliant"):
    """A Hyper-V results file. ``hosts`` maps a host to ``"unreachable"`` or to its checks.

    A check's value is a status or ``(status, details)``; ``no_module`` adds
    the ``HV-00b`` row.
    """

    columns = ["Host", "ID", "Check", "Status", "Details", "Source"]
    rows = []
    for host, checks in hosts.items():
        if checks == "unreachable":
            rows.append({"Host": host, "ID": "HV-00", "Check": "Host assessed", "Status": "Unknown"})
            continue
        checks = dict(checks)
        if checks.pop("no_module", False):
            rows.append({"Host": host, "ID": "HV-00b", "Check": "Hyper-V module", "Status": "Unknown"})
        for check_id, (title, _score) in rules.HYPERV_CHECKS.items():
            value = checks.get(check_id, default)
            status, details = value if isinstance(value, tuple) else (value, "")
            rows.append(
                {
                    "Host": host,
                    "ID": check_id,
                    "Check": title,
                    "Status": status,
                    "Details": details,
                    "Source": "ecfirst practice",
                }
            )
    return delimited(columns, rows, delimiter="\t")


def upload_file(text, name="rows.csv", encoding="utf-8"):
    return SimpleUploadedFile(name, text.encode(encoding), content_type="text/csv")


def store(artifacts, spec, text, encoding="utf-8"):
    """Put a file through the real upload path and keep it, as the upload view does."""

    parsed = option_uploads.read_upload(upload_file(text, encoding=encoding), spec)
    option_uploads.store_upload(artifacts, vb.OPTION_ID, spec, parsed, file_name=f"{spec.key}.csv")
    return parsed


def make_context(depth="comprehensive", platform_review=True, has_ad=True, has_m365=True, package=None, in_ad=0):
    is_express = depth == "express"
    return {
        "is_ca_model": True,
        "depth": depth,
        "is_express": is_express,
        "option_flags": {
            vb.OPTION_ID: {
                "virtualization": True,
                "platform_review": platform_review and not is_express,
                "backup_evidence": "self_reported" if is_express else "reviewed",
            }
        },
        "package_answers": package or {},
        "facts": {"has_ad": has_ad, "has_m365": has_m365, "virt_backup_in_ad": in_ad},
    }


def rebuild(artifacts=None, area=None, context=None):
    """Run ``derive``, ``late_derive`` and ``score`` the way a data rebuild does."""

    artifacts = artifacts if artifacts is not None else {}
    context = context or make_context()
    area = deepcopy(area) if area else {}
    area.update(vb.derive(deepcopy(area), artifacts, context))
    area.update(vb.late_derive(deepcopy(area), artifacts, context))
    return area, vb.score(area, artifacts, context)


def signed(area=None):
    """The given area values with block A signed off."""

    merged = deepcopy(area or {})
    block = dict(merged.get("mgmt_plane") or {})
    block.update(SIGNED["mgmt_plane"])
    merged["mgmt_plane"] = block
    return merged


def outcomes(**controls):
    """Block D with the given outcomes, for example ``outcomes(bk_02="Does not meet")``."""

    block = {}
    for key, value in controls.items():
        if len(key) == 5 and key.startswith("bk_"):
            block[f"{key}_outcome"] = value
        else:
            block[key] = value
    return {"backup": block}


# Which control each stand-in question decides.
STUB_CONTROLS = {
    "BKQ-02": "bk_16",
    "BKQ-03": "bk_01",
    "BKQ-04": "bk_02",
    "BKQ-05": "bk_03",
    "BKQ-10": "bk_08",
    "BKQ-12": "bk_10",
    "BKQ-14": "bk_12",
}


def _stub_clean(obj):
    if not isinstance(obj, dict):
        return {}
    return {
        key: {"says": value["says"]}
        for key, value in obj.items()
        if key in STUB_CONTROLS and isinstance(value, dict) and value.get("says")
    }


def _stub_outcomes(answers, has_ad, has_m365):
    result = {STUB_CONTROLS[key]: value["says"] for key, value in _stub_clean(answers).items()}
    if not has_ad:
        result["bk_12"] = "N/A"
    if not has_m365:
        result["bk_16"] = "N/A"
    return result


QUESTIONNAIRE_STUB = SimpleNamespace(
    clean_answers=_stub_clean,
    outcomes_from_answers=_stub_outcomes,
    context_rows=lambda answers: [
        {"question": key, "label": "Asked", "value": value["says"]} for key, value in _stub_clean(answers).items()
    ],
    card_sections=lambda base_path: [
        {
            "type": "fields",
            "title": "Stand-in question",
            "fields": [{"path": f"{base_path}.BKQ-04.says", "label": "Says", "type": "text"}],
        }
    ],
    answers_from_package=lambda package: _stub_clean(package),
)


def says(**answers):
    """Stand-in answers: ``says(BKQ_04="Does not meet")``."""

    return {key.replace("_", "-"): {"says": value} for key, value in answers.items()}


class VirtBackupCase(SimpleTestCase):
    """Runs with no questionnaire module unless a test supplies the stand-in."""

    questionnaire = None

    def setUp(self):
        patcher = mock.patch.object(vb, "_questionnaire_module", return_value=self.questionnaire)
        patcher.start()
        self.addCleanup(patcher.stop)

    def scores_for(self, artifacts=None, area=None, context=None):
        return rebuild(artifacts, area, context)[1].metric_scores


# ---------------------------------------------------------------------------
# The definition
# ---------------------------------------------------------------------------


class DefinitionTests(VirtBackupCase):
    def test_one_definition_for_the_internal_option(self):
        self.assertEqual(len(vb.DEFINITIONS), 1)
        self.assertEqual(
            (DEFINITION.area, DEFINITION.option, DEFINITION.workbook_key, DEFINITION.cap_section, DEFINITION.label),
            ("internal", "virt_backup", "virt_backup", "virt_backup", "Virtualization & Backup"),
        )
        self.assertEqual(DEFINITION.option_id, "internal.virt_backup")

    def test_every_metric_key_is_unique_and_labelled(self):
        keys = DEFINITION.metric_keys
        self.assertEqual(len(keys), len(set(keys)))
        self.assertEqual(set(keys), set(DEFINITION.metric_labels))
        for expected in ("mgmt_exposure", "vs_a2", "vc_13", "vs_eol", "hv_02", "hv_19", "bk_01", "bk_15", "bk_16"):
            self.assertIn(expected, keys)
        # Checks that are never scored are not metrics.
        for never in ("vs_a1", "vc_01", "vc_02", "vc_04", "vc_05", "hv_01", "hv_03", "hv_12", "hv_20"):
            self.assertNotIn(never, keys)
        self.assertEqual(len(keys), 5 + 12 + 13 + 16)

    def test_uploads_are_kept_under_the_spec_keys(self):
        self.assertEqual(
            [spec.key for spec in DEFINITION.uploads],
            [
                "inventory",
                "exposure",
                "vulns",
                "vsphere_audit",
                "vsphere_hosts",
                "vsphere_permissions",
                "vsphere_baseline",
                "hyperv_audit",
                "hyperv_hosts",
                "hyperv_vms",
            ],
        )
        for spec in DEFINITION.uploads:
            self.assertEqual((spec.artifact_key, spec.artifact_subkey), ("virt_backup", spec.key))
            platform = spec.key.startswith(("vsphere", "hyperv"))
            self.assertEqual((spec.comprehensive_only, spec.flag), (platform, "platform_review" if platform else None))
        self.assertEqual(vb.VSPHERE_AUDIT.fmt, "quoted-tsv")
        self.assertIn("not a CIS assessment", vb.VSPHERE_BASELINE.label)

    def test_each_block_has_a_scores_section_and_together_they_cover_every_metric(self):
        sections = [section for section in DEFINITION.card["sections"] if section["type"] == "scores"]
        self.assertEqual(len(sections), 4)
        covered = [key for section in sections for key in section["metric_keys"]]
        self.assertEqual(sorted(covered), sorted(DEFINITION.metric_keys))

    def test_the_secrets_sentence_sits_above_the_notes(self):
        sections = DEFINITION.card["sections"]
        grid = next(index for index, section in enumerate(sections) if section["type"] == "grid")
        notice = sections[grid - 1]
        self.assertEqual(notice["type"], "notice")
        self.assertEqual(
            notice["text"], "Never record backup encryption passwords, stored credentials or keys here."
        )
        self.assertEqual(
            [row["key"] for row in sections[grid]["rows"]],
            [f"bk_{number:02d}" for number in list(range(1, 15)) + [16]],
        )
        outcome = sections[grid]["columns"][0]
        self.assertEqual(outcome["choices"], ["Meets", "Does not meet", "Not sure", "Not assessed", "N/A"])

    def test_the_analyzer_export_is_named_and_not_uploaded(self):
        self.assertNotIn("analyzer_file", [spec.key for spec in DEFINITION.uploads])
        fields = [
            field
            for section in DEFINITION.card["sections"]
            if section["type"] == "fields"
            for field in section["fields"]
        ]
        analyzer = next(field for field in fields if field["path"] == "backup.analyzer_file")
        self.assertEqual(analyzer["type"], "text")

    def test_unsupported_releases_are_one_constant(self):
        self.assertEqual(vb.ESXI_UNSUPPORTED_RELEASES, ("6.5", "6.7", "7.0"))
        self.assertIs(vb.ESXI_UNSUPPORTED_RELEASES, rules.ESXI_UNSUPPORTED_RELEASES)

    def test_express_card_has_no_platform_review_and_no_evidence_fields(self):
        express = option_cards.filtered_sections(DEFINITION, make_context("express"))
        full = option_cards.filtered_sections(DEFINITION, make_context())
        self.assertEqual(len([section for section in express if section["type"] == "scores"]), 2)
        self.assertEqual(len([section for section in full if section["type"] == "scores"]), 4)
        express_grid = next(section for section in express if section["type"] == "grid")
        full_grid = next(section for section in full if section["type"] == "grid")
        self.assertEqual([column["suffix"] for column in express_grid["columns"]], ["_outcome", "_note"])
        self.assertEqual(
            [column["suffix"] for column in full_grid["columns"]],
            ["_outcome", "_evidence_date", "_supplied_by", "_note"],
        )
        for spec in DEFINITION.uploads:
            platform = spec.key.startswith(("vsphere", "hyperv"))
            self.assertEqual(option_cards.upload_allowed(spec, DEFINITION, make_context("express")), not platform)
            self.assertTrue(option_cards.upload_allowed(spec, DEFINITION, make_context()))
        no_review = make_context(platform_review=False)
        self.assertFalse(option_cards.upload_allowed(vb.HYPERV_AUDIT, DEFINITION, no_review))

    def test_card_saves_typed_values_and_refuses_evidence_fields_on_an_express(self):
        payload = {
            "mgmt_plane": {"signed_off": True, "signed_off_by": " A. Assessor ", "signed_off_date": "2026-12-01"},
            "backup": {
                "product_family": "Veeam",
                "bk_02_outcome": "Does not meet",
                "bk_02_evidence_date": "2026-11-30",
                "bk_03_outcome": "Invented",
                "bk_15_outcome": "Meets",
                "backup_controls_met": 99,
            },
            "coverage": {"esxi_cis_status": "Snapshot only", "audit_accounts_removal_requested": "yes"},
            "bk_02_score_override": 3,
        }
        express = option_cards.normalize_card_payload(DEFINITION, payload, {}, make_context("express"))
        full = option_cards.normalize_card_payload(DEFINITION, payload, {}, make_context())
        self.assertEqual(
            express["backup"], {"product_family": "Veeam", "bk_02_outcome": "Does not meet", "bk_03_outcome": None}
        )
        self.assertEqual(full["backup"]["bk_02_evidence_date"], "2026-11-30")
        self.assertEqual(full["mgmt_plane"]["signed_off_by"], "A. Assessor")
        self.assertEqual(full["coverage"]["audit_accounts_removal_requested"], "Yes")
        self.assertEqual(full["bk_02_score_override"], 3)


# ---------------------------------------------------------------------------
# Status handling (spec 9.1)
# ---------------------------------------------------------------------------


class StatusHandlingTests(VirtBackupCase):
    def all_meets(self):
        block = {f"{key}_outcome": "Meets" for key in rules.BACKUP_CONTROLS}
        block.update({"product_family": "Veeam", "analyzer_status": "Run", "analyzer_total": 30, "analyzer_failed": 0})
        return {"backup": block}

    def test_everything_compliant_and_met_scores_one_throughout(self):
        artifacts = {}
        store(
            artifacts,
            vb.INVENTORY,
            inventory(asset(DomainJoined="No", KEVCount="0", ExploitableCount="0", CriticalCount="0", Obsolete="No")),
        )
        store(artifacts, vb.EXPOSURE, exposure())
        store(artifacts, vb.VULNS, vulns())
        store(artifacts, vb.VSPHERE_AUDIT, vsphere_audit(), encoding="utf-16")
        store(artifacts, vb.VSPHERE_HOSTS, vsphere_hosts({}), encoding="utf-16")
        store(artifacts, vb.HYPERV_AUDIT, hyperv_audit({"hv1.test.invalid": {}}), encoding="utf-16")
        area, result = rebuild(artifacts, signed(self.all_meets()))
        self.assertEqual(set(result.metric_scores.values()), {1})
        self.assertEqual(result.aggregate, 1.0)
        self.assertEqual(result.not_assessed, [])
        self.assertEqual(
            result.extra["block_scores"], {"mgmt_plane": 1, "vsphere": 1, "hyperv": 1, "backup": 1}
        )
        self.assertEqual(vb.cap(area, result, artifacts, make_context()), [])
        for key in DEFINITION.metric_keys:
            self.assertTrue(result.explanations.get(key), key)

    def test_everything_unknown_and_not_assessed_gives_no_score(self):
        artifacts = {}
        store(artifacts, vb.VSPHERE_AUDIT, vsphere_audit(default="Unknown"))
        store(artifacts, vb.HYPERV_AUDIT, hyperv_audit({"hv1.test.invalid": {}}, default="Unknown"), encoding="utf-16")
        block = {f"{key}_outcome": "Not assessed" for key in rules.BACKUP_CONTROLS}
        block.update({f"{key}_note": "Client declined" for key in rules.BACKUP_CONTROLS})
        area, result = rebuild(artifacts, {"backup": block})
        self.assertIsNone(result.aggregate)
        self.assertEqual(set(result.metric_scores.values()), {None})
        self.assertEqual(area["vsphere"]["vsphere_unknown"], 18)
        self.assertEqual(area["backup"]["backup_controls_not_assessed"], 15)
        self.assertEqual(area["backup"]["warnings"], [])

    def test_info_and_manual_rows_only_give_no_score(self):
        artifacts = {}
        statuses = {check_id: "Manual" for check_id in ("VC-05", "VC-06", "VC-07")}
        store(artifacts, vb.VSPHERE_AUDIT, vsphere_audit(statuses, default="Info"))
        store(
            artifacts,
            vb.HYPERV_AUDIT,
            hyperv_audit({"hv1.test.invalid": {"HV-01": "Manual", "HV-13": "Manual"}}, default="Info"),
            encoding="utf-16",
        )
        area, result = rebuild(artifacts)
        self.assertIsNone(result.aggregate)
        self.assertIn("vs_a2", result.not_scored)
        self.assertIn("hv_04", result.not_scored)
        self.assertNotIn("vs_a2", result.not_assessed)
        # Not scored and not assessed are counted apart.
        self.assertEqual(result.extra["items_scored"], 0)
        self.assertEqual(result.extra["items_not_scored"], len(result.not_scored))
        self.assertEqual(area["vsphere"]["vsphere_manual"], 3)

    def test_only_block_d_entered_scores_from_it_and_names_the_empty_blocks(self):
        area, result = rebuild(area=outcomes(bk_10="Does not meet", bk_01="Meets"))
        self.assertEqual(result.aggregate, 4.0)
        self.assertEqual(
            result.extra["block_scores"], {"mgmt_plane": None, "vsphere": None, "hyperv": None, "backup": 4}
        )
        self.assertEqual(area["blocks_with_data"], ["Backup resilience"])
        self.assertEqual(area["blocks_without_data"], ["Management plane", "vSphere", "Hyper-V"])
        flag = area["coverage_flags"][0]
        self.assertIn("one block only: Backup resilience", flag)
        for empty in ("Management plane", "vSphere", "Hyper-V"):
            self.assertIn(empty, flag)

    def test_nothing_entered_has_no_score_no_cap_and_no_warnings(self):
        area, result = rebuild()
        self.assertIsNone(result.aggregate)
        self.assertEqual(set(result.metric_scores.values()), {None})
        self.assertEqual(sorted(result.not_assessed), sorted(DEFINITION.metric_keys))
        self.assertEqual(
            result.extra["block_scores"], {"mgmt_plane": None, "vsphere": None, "hyperv": None, "backup": None}
        )
        self.assertEqual(vb.cap(area, result, {}, make_context()), [])
        self.assertEqual(area["coverage_flags"], [])
        self.assertEqual(area["blocks_with_data"], [])
        for block in ("mgmt_plane", "vsphere", "hyperv", "backup", "coverage"):
            self.assertEqual(area[block]["warnings"], [], block)
        # Nothing uploaded reads as nothing, never as zero.
        self.assertIsNone(area["mgmt_plane"]["assets_classified"])
        self.assertIsNone(area["vsphere"]["esxi_hosts"])
        self.assertIsNone(area["hyperv"]["hv_04_hosts"])
        self.assertEqual(area["vsphere"]["vsphere_uploaded"], "No")
        self.assertIs(area["vsphere"]["default_admin_group"], False)
        self.assertEqual(area["backup"]["backup_controls_not_assessed"], 15)

    def test_blocks_b_and_c_are_left_out_when_the_platform_review_is_not_in_scope(self):
        artifacts = {}
        store(artifacts, vb.VSPHERE_AUDIT, vsphere_audit({"VS-A2": "Not-Compliant"}))
        store(artifacts, vb.HYPERV_AUDIT, hyperv_audit({"hv1.test.invalid": {"HV-04": "Not-Compliant"}}))
        for context in (make_context("express"), make_context(platform_review=False)):
            area, result = rebuild(artifacts, context=context)
            self.assertIsNone(result.aggregate)
            self.assertEqual(area["vsphere"]["vsphere_uploaded"], "No")
            self.assertEqual(area["hyperv"]["hyperv_uploaded"], "No")
            self.assertEqual(area["blocks_without_data"], ["Management plane", "Backup resilience"])
            self.assertEqual(vb.cap(area, result, artifacts, context), [])
        self.assertEqual(self.scores_for(artifacts)["vs_a2"], 5)


# ---------------------------------------------------------------------------
# Block A: management plane
# ---------------------------------------------------------------------------


class ManagementPlaneTests(VirtBackupCase):
    def run_block(self, rows, exposure_text=None, vulns_text=None, area=None):
        artifacts = {}
        store(artifacts, vb.INVENTORY, inventory(*rows))
        if exposure_text is not None:
            store(artifacts, vb.EXPOSURE, exposure_text)
        if vulns_text is not None:
            store(artifacts, vb.VULNS, vulns_text)
        return rebuild(artifacts, signed(area))

    def metric(self, key, rows, **files):
        return self.run_block(rows, **files)[1].metric_scores[key]

    def test_known_exploited(self):
        clean = [asset(KEVCount="0"), asset("10.20.0.12", KEVCount="0")]
        self.assertEqual(self.metric("mgmt_known_exploited", clean), 1)
        one = [asset(KEVCount="2"), asset("10.20.0.12", KEVCount="0")]
        self.assertEqual(self.metric("mgmt_known_exploited", one), 5)
        ransomware = vulns({"IP": "10.20.0.11", "KEV": "Yes", "KEVRansomwareUse": "Known", "Severity": "Critical"})
        self.assertEqual(self.metric("mgmt_known_exploited", [asset(KEVCount="1")], vulns_text=ransomware), 6)
        three = [asset(f"10.20.0.{host}", KEVCount="1") for host in (11, 12, 13)]
        self.assertEqual(self.metric("mgmt_known_exploited", three), 6)

    def test_known_exploited_is_not_assessed_when_never_checked(self):
        area, result = self.run_block([asset(KEVCount="Not Checked"), asset("10.20.0.12", KEVCount="Not Checked")])
        self.assertIsNone(result.metric_scores["mgmt_known_exploited"])
        self.assertIn("mgmt_known_exploited", result.not_assessed)
        self.assertEqual(area["mgmt_plane"]["kev_checked"], "No")
        self.assertIsNone(area["mgmt_plane"]["kev_assets"])
        self.assertEqual(area["mgmt_plane"]["unrecognised_rows"], 0)

    def test_obsolete(self):
        self.assertEqual(self.metric("mgmt_obsolete", [asset(roles="OutOfBand", Obsolete="Yes", CriticalCount="0")]), 4)
        hypervisor = [asset(roles="Hypervisor", Obsolete="Yes", CriticalCount="0")]
        self.assertEqual(self.metric("mgmt_obsolete", hypervisor), 5)
        self.assertEqual(self.metric("mgmt_obsolete", [asset(Obsolete="No", CriticalCount="0")]), 1)
        self.assertIsNone(self.metric("mgmt_obsolete", [asset(), asset("10.20.0.12")]))

    def test_exploitable(self):
        self.assertEqual(self.metric("mgmt_exploitable", [asset(CriticalCount="1", ExploitableCount="0")]), 3)
        two = [asset(f"10.20.0.{host}", CriticalCount="0", ExploitableCount="1") for host in (11, 12)]
        self.assertEqual(self.metric("mgmt_exploitable", two), 4)
        three = two + [asset("10.20.0.13", CriticalCount="0", ExploitableCount="4")]
        self.assertEqual(self.metric("mgmt_exploitable", three), 5)
        self.assertEqual(self.metric("mgmt_exploitable", [asset(CriticalCount="0", ExploitableCount="0")]), 1)
        self.assertIsNone(self.metric("mgmt_exploitable", [asset()]))

    def test_domain_joined_scores_virtualization_management_only(self):
        self.assertEqual(self.metric("mgmt_domain_joined", [asset(roles="VirtMgmt", DomainJoined="Yes")]), 3)
        self.assertEqual(self.metric("mgmt_domain_joined", [asset(roles="VirtMgmt", DomainJoined="No")]), 1)
        self.assertIsNone(
            self.metric("mgmt_domain_joined", [asset(DomainJoined="Not Checked"), asset("10.20.0.12", DomainJoined="")])
        )

    def test_backup_server_in_the_domain_is_scored_once_as_bk_08(self):
        area, result = self.run_block([asset(roles="Backup", DomainJoined="Yes")])
        self.assertEqual(result.metric_scores["mgmt_domain_joined"], 1)
        self.assertEqual(area["mgmt_plane"]["backup_domain_joined"], 1)
        self.assertEqual(area["backup"]["bk_08_outcome"], "Does not meet")
        self.assertIn("management-plane inventory", area["backup"]["bk_08_note"])
        self.assertEqual(result.metric_scores["bk_08"], 4)
        raised = vb.cap(area, result, {}, make_context())
        self.assertEqual(raised, ["Backup or Virtualization Management Systems Are Joined to the Production Domain"])

    def test_low_confidence_backup_server_is_neither_scored_nor_pre_filled(self):
        area, result = self.run_block([asset(roles="Backup", DomainJoined="Yes", Confidence="low")])
        self.assertEqual(result.metric_scores["mgmt_domain_joined"], 1)
        self.assertEqual(area["mgmt_plane"]["assets_low_confidence"], 1)
        self.assertEqual(area["mgmt_plane"]["backup_domain_joined"], 0)
        self.assertIsNone(area["backup"]["bk_08_outcome"])
        self.assertIsNone(result.metric_scores["bk_08"])

    def test_backup_servers_all_outside_the_domain_pre_fill_meets(self):
        rows = [
            asset(roles="Backup", DomainJoined="No"),
            asset("10.20.0.12", roles="Backup; BackupStorage", DomainJoined="No"),
        ]
        area, result = self.run_block(rows)
        self.assertEqual(area["backup"]["bk_08_outcome"], "Meets")
        self.assertEqual(result.metric_scores["bk_08"], 1)
        mixed = rows + [asset("10.20.0.13", roles="Backup", DomainJoined="Unknown")]
        self.assertIsNone(self.run_block(mixed)[0]["backup"]["bk_08_outcome"])

    def test_the_analyst_can_change_the_pre_filled_bk_08(self):
        artifacts = {}
        store(artifacts, vb.INVENTORY, inventory(asset(roles="Backup", DomainJoined="Yes")))
        area, _result = rebuild(artifacts, signed())
        area["backup"]["bk_08_outcome"] = "Meets"
        area["backup"]["bk_08_note"] = "The server left the domain on 2026-11-20; checked on site."
        area, result = rebuild(artifacts, area)
        self.assertEqual(area["backup"]["bk_08_outcome"], "Meets")
        self.assertEqual(result.metric_scores["bk_08"], 1)
        self.assertTrue(any("BK-08 reads Meets" in warning for warning in area["backup"]["warnings"]))

    def test_pre_fill_follows_the_inventory_until_the_analyst_changes_it(self):
        artifacts = {}
        store(artifacts, vb.INVENTORY, inventory(asset(roles="Backup", DomainJoined="Yes")))
        area, _result = rebuild(artifacts, signed())
        self.assertEqual(area["backup"]["bk_08_outcome"], "Does not meet")
        store(artifacts, vb.INVENTORY, inventory(asset(roles="Backup", DomainJoined="No")))
        area, _result = rebuild(artifacts, area)
        self.assertEqual(area["backup"]["bk_08_outcome"], "Meets")
        option_uploads.remove_upload(artifacts, vb.OPTION_ID, vb.INVENTORY)
        area, result = rebuild(artifacts, area)
        self.assertIsNone(area["backup"]["bk_08_outcome"])
        self.assertIsNone(area["backup"]["bk_08_note"])
        self.assertIsNone(result.aggregate)

    def test_exposure(self):
        self.assertEqual(self.metric("mgmt_exposure", [asset()], exposure_text=exposure(CONSOLE, CONSOLE)), 2)
        self.assertEqual(self.metric("mgmt_exposure", [asset()], exposure_text=exposure(CONSOLE, SHELL)), 3)
        self.assertEqual(self.metric("mgmt_exposure", [asset()], exposure_text=exposure(IPMI)), 4)
        self.assertEqual(self.metric("mgmt_exposure", [asset()], exposure_text=exposure()), 1)
        self.assertIsNone(self.metric("mgmt_exposure", [asset()]))

    def test_every_documented_exposure_reason_has_its_score(self):
        self.assertEqual(len(rules.MGMT_EXPOSURE_REASONS), 9)
        self.assertEqual(sorted(score for _reason, score in rules.MGMT_EXPOSURE_REASONS), [2, 2, 3, 3, 3, 4, 4, 4, 4])
        for reason, expected in rules.MGMT_EXPOSURE_REASONS:
            self.assertEqual(self.metric("mgmt_exposure", [asset()], exposure_text=exposure(reason)), expected, reason)

    def test_two_sub_metrics_at_five_add_the_half_point(self):
        rows = [asset(KEVCount="1", Obsolete="Yes", CriticalCount="1", ExploitableCount="0")]
        _area, result = self.run_block(rows)
        self.assertEqual(result.metric_scores["mgmt_known_exploited"], 5)
        self.assertEqual(result.metric_scores["mgmt_obsolete"], 5)
        self.assertEqual(result.aggregate, 5.5)

    def test_inventory_alone_with_nothing_checked_has_no_score(self):
        area, result = self.run_block([asset(), asset("10.20.0.12", roles="Backup")])
        self.assertIsNone(result.aggregate)
        for key in rules.MGMT_METRIC_KEYS:
            self.assertIn(key, result.not_assessed)
        self.assertTrue(any("Not run, so not assessed" in warning for warning in area["mgmt_plane"]["warnings"]))

    def test_empty_inventory_with_all_three_files_scores_one(self):
        area, result = self.run_block([], exposure_text=exposure(), vulns_text=vulns())
        self.assertEqual(result.aggregate, 1.0)
        self.assertEqual(area["mgmt_plane"]["assets_classified"], 0)
        self.assertIn(
            "No virtualization or backup systems were identified in the scan data.", area["mgmt_plane"]["warnings"]
        )

    def test_override_on_a_sub_metric_wins(self):
        area = {"mgmt_exposure_score_override": 1}
        _area, result = self.run_block([asset()], exposure_text=exposure(IPMI), area=area)
        self.assertEqual(result.metric_scores["mgmt_exposure"], 1)
        self.assertEqual(result.aggregate, 1.0)
        self.assertIn("assessor", result.explanations["mgmt_exposure"])

    def test_missing_inventory_column_is_refused_and_named(self):
        columns = [column for column in INVENTORY_COLUMNS if column != "DomainJoined"]
        with self.assertRaises(option_uploads.UploadError) as raised:
            option_uploads.read_upload(upload_file(delimited(columns, [asset()])), vb.INVENTORY)
        self.assertIn("DomainJoined", str(raised.exception))
        self.assertNotIn("KEVCount", str(raised.exception))

    def test_values_match_whatever_their_case_and_spacing(self):
        rows = [
            asset(
                roles=" virtmgmt ;  BACKUP",
                Confidence=" HIGH ",
                DomainJoined=" yes ",
                KEVCount=" 2 ",
                Obsolete="YES",
                CriticalCount="1",
            ),
        ]
        vulns_text = vulns({"IP": "10.20.0.11", "KEV": " yes", "KEVRansomwareUse": "KNOWN "})
        exposure_text = exposure("  ipmi REACHABLE (authentication weaknesses are protocol-level) ")
        area, result = self.run_block(rows, exposure_text=exposure_text, vulns_text=vulns_text)
        block = area["mgmt_plane"]
        self.assertEqual((block["virt_mgmt"], block["backup"], block["unrecognised_rows"]), (1, 1, 0))
        self.assertEqual(result.metric_scores["mgmt_domain_joined"], 3)
        self.assertEqual(result.metric_scores["mgmt_known_exploited"], 6)
        self.assertEqual(result.metric_scores["mgmt_obsolete"], 5)
        self.assertEqual(result.metric_scores["mgmt_exposure"], 4)

    def test_unrecognised_values_are_kept_counted_and_left_out_of_scoring(self):
        rows = [
            asset(roles="Mainframe", KEVCount="4", DomainJoined="Yes", Obsolete="Yes", CriticalCount="2"),
            asset(
                "10.20.0.12", KEVCount="0", DomainJoined="No", Obsolete="No", CriticalCount="0", ExploitableCount="0"
            ),
            asset("10.20.0.13", Confidence="certain", KEVCount="5"),
            asset("10.20.0.14", Obsolete="Maybe"),
        ]
        artifacts = {}
        store(artifacts, vb.INVENTORY, inventory(*rows))
        store(artifacts, vb.EXPOSURE, exposure(CONSOLE, "Printer reachable"))
        area, result = rebuild(artifacts, signed())
        block = area["mgmt_plane"]
        self.assertEqual(len(artifacts["virt_backup"]["inventory"]), 4)
        self.assertEqual(block["assets_classified"], 4)
        self.assertEqual(block["unrecognised_rows"], 4)
        self.assertEqual((block["kev_assets"], block["obsolete_assets"]), (0, 0))
        self.assertEqual(result.metric_scores["mgmt_known_exploited"], 1)
        self.assertEqual(result.metric_scores["mgmt_exposure"], 2)
        self.assertTrue(any("4 rows held a value outside" in warning for warning in block["warnings"]))

    def test_an_asset_with_two_roles_counts_in_both(self):
        rows = [asset(roles="Backup; BackupStorage"), asset("10.20.0.12", roles="Storage; OutOfBand")]
        area, _result = self.run_block(rows)
        block = area["mgmt_plane"]
        self.assertEqual(
            [
                block[field]
                for field in ("hypervisors", "virt_mgmt", "backup", "backup_storage", "storage", "out_of_band")
            ],
            [0, 0, 1, 1, 1, 1],
        )
        self.assertEqual(block["scanner_zone"], "User VLAN")

    def test_nothing_is_inferred_from_a_blank(self):
        blank = asset(KEVCount="", DomainJoined="", Obsolete="", CriticalCount="", ExploitableCount="")
        area, result = self.run_block([blank])
        block = area["mgmt_plane"]
        self.assertEqual(
            [block[field] for field in ("domain_join_checked", "kev_checked", "vulns_checked", "exposure_checked")],
            ["No", "No", "No", "No"],
        )
        self.assertEqual(block["unrecognised_rows"], 0)
        for field in ("kev_assets", "obsolete_assets", "exploitable_assets", "critical_assets", "exposure_rows"):
            self.assertIsNone(block[field], field)
        self.assertIsNone(result.aggregate)

    def test_ransomware_assets_are_counted_once_per_address(self):
        vulns_text = vulns(
            {"IP": "10.20.0.11", "KEV": "Yes", "KEVRansomwareUse": "Known"},
            {"IP": "10.20.0.11", "KEV": "Yes", "KEVRansomwareUse": "Known"},
            {"IP": "10.20.0.12", "KEV": "Yes", "KEVRansomwareUse": "Unknown"},
            {"IP": "10.20.0.13", "KEV": "Not Checked", "KEVRansomwareUse": "Not Checked"},
            {"IP": "10.20.0.14", "KEV": "Perhaps", "KEVRansomwareUse": "Known"},
        )
        area, _result = self.run_block([asset(KEVCount="1")], vulns_text=vulns_text)
        self.assertEqual(area["mgmt_plane"]["kev_ransomware_assets"], 1)
        self.assertEqual(area["mgmt_plane"]["unrecognised_rows"], 1)


class SignOffTests(VirtBackupCase):
    def setUp(self):
        super().setUp()
        self.artifacts = {}
        store(
            self.artifacts,
            vb.INVENTORY,
            inventory(asset(roles="VirtMgmt", KEVCount="1", DomainJoined="Yes", Obsolete="Yes", CriticalCount="1")),
        )
        store(self.artifacts, vb.EXPOSURE, exposure(IPMI))

    def test_until_signed_off_the_metrics_show_and_block_a_is_not_scored(self):
        for sign_off in (
            {},
            {"signed_off": True},
            {"signed_off": True, "signed_off_by": "Test Assessor"},
            {"signed_off": False, "signed_off_by": "Test Assessor", "signed_off_date": "2026-12-01"},
            {"signed_off": "yes", "signed_off_by": "Test Assessor", "signed_off_date": "2026-12-01"},
        ):
            area, result = rebuild(self.artifacts, {"mgmt_plane": sign_off})
            block = area["mgmt_plane"]
            self.assertEqual(block["sign_off_given"], "No", sign_off)
            self.assertEqual((block["kev_assets"], block["exposure_rows"], block["virt_mgmt"]), (1, 1, 1))
            self.assertIsNone(result.aggregate, sign_off)
            for key in rules.MGMT_METRIC_KEYS:
                self.assertIsNone(result.metric_scores[key])
                self.assertIn("signs off", result.explanations[key])
            self.assertEqual(vb.cap(area, result, self.artifacts, make_context()), [])
            self.assertTrue(any("not scored until the assessor signs it off" in item for item in block["warnings"]))
            self.assertEqual(area["blocks_with_data"], ["Management plane"])

    def test_once_signed_off_block_a_is_scored_and_raises_its_entries(self):
        area, result = rebuild(self.artifacts, signed())
        self.assertEqual(area["mgmt_plane"]["sign_off_given"], "Yes")
        self.assertEqual(
            [result.metric_scores[key] for key in rules.MGMT_METRIC_KEYS], [5, 5, 3, 3, 4]
        )
        self.assertEqual(result.aggregate, 5.5)
        self.assertEqual(
            vb.cap(area, result, self.artifacts, make_context()),
            [
                "Virtualization or Backup Systems Have Vulnerabilities That Are Being Actively Exploited",
                "Virtualization or Backup Systems Run Unsupported Software",
                "Virtualization or Backup Systems Have Critical or Exploitable Vulnerabilities",
                "Backup or Virtualization Management Systems Are Joined to the Production Domain",
                "Management Interfaces of Virtualization, Backup and Storage Systems Are Reachable from General "
                "Network Segments",
            ],
        )

    def test_sign_off_does_not_pre_fill_bk_08_before_it_is_given(self):
        artifacts = {}
        store(artifacts, vb.INVENTORY, inventory(asset(roles="Backup", DomainJoined="Yes")))
        area, _result = rebuild(artifacts)
        self.assertIsNone(area["backup"]["bk_08_outcome"])
        area, _result = rebuild(artifacts, signed(area))
        self.assertEqual(area["backup"]["bk_08_outcome"], "Does not meet")

    def test_exposure_without_the_inventory_is_not_a_block(self):
        artifacts = {}
        store(artifacts, vb.EXPOSURE, exposure(IPMI))
        area, result = rebuild(artifacts, signed())
        self.assertIsNone(result.aggregate)
        self.assertEqual(area["mgmt_plane"]["inventory_uploaded"], "No")
        self.assertIsNone(area["mgmt_plane"]["exposure_rows"])
        self.assertTrue(any("inventory file is required" in item for item in area["mgmt_plane"]["warnings"]))


# ---------------------------------------------------------------------------
# Block B: vSphere
# ---------------------------------------------------------------------------


class VSphereTests(VirtBackupCase):
    def run_block(self, statuses=None, hosts=None, permissions=None, area=None, **audit):
        artifacts = {}
        store(artifacts, vb.VSPHERE_AUDIT, vsphere_audit(statuses, **audit), encoding="utf-16")
        if hosts is not None:
            store(artifacts, vb.VSPHERE_HOSTS, vsphere_hosts(*hosts), encoding="utf-16")
        if permissions is not None:
            store(artifacts, vb.VSPHERE_PERMISSIONS, vsphere_permissions(*permissions), encoding="utf-16")
        return rebuild(artifacts, area)

    def test_vs_a2_not_compliant_scores_five(self):
        area, result = self.run_block({"VS-A2": "Not-Compliant"})
        self.assertEqual(result.metric_scores["vs_a2"], 5)
        self.assertEqual(result.metric_scores["vs_a3"], 1)
        self.assertEqual(area["vsphere"]["vsphere_not_compliant"], 1)

    def test_vs_a2_info_is_not_scored(self):
        _area, result = self.run_block({"VS-A2": "Info"})
        self.assertIsNone(result.metric_scores["vs_a2"])
        self.assertIn("vs_a2", result.not_scored)
        self.assertNotIn("vs_a2", result.not_assessed)

    def test_vs_a4_not_compliant_scores_three(self):
        self.assertEqual(self.run_block({"VS-A4": "Not-Compliant"})[1].metric_scores["vs_a4"], 3)

    def test_vs_a5_depends_on_whether_a_host_is_joined(self):
        failing = {"VS-A5": "Not-Compliant"}
        joined = [{"Domain": "corp.test.invalid", "Version": "8.0.1"}, {"Version": "8.0.1"}]
        self.assertEqual(self.run_block(failing, hosts=joined)[1].metric_scores["vs_a5"], 4)
        not_joined = [{"Domain": "", "Version": "8.0.1"}, {"Domain": "Unknown", "esxAdminsGroup": "Unknown"}]
        area, result = self.run_block(failing, hosts=not_joined)
        self.assertEqual(result.metric_scores["vs_a5"], 3)
        self.assertEqual(
            [
                area["vsphere"][field]
                for field in ("esxi_hosts", "esxi_hosts_joined", "esxi_hosts_unread", "esxi_hosts_unfixed")
            ],
            [2, 0, 1, 1],
        )
        self.assertEqual(self.run_block(failing)[1].metric_scores["vs_a5"], 4)
        self.assertEqual(self.run_block(failing, hosts=[])[1].metric_scores["vs_a5"], 4)

    def test_the_esxi_combination_rule_takes_vs_a3_to_six(self):
        statuses = {"VS-A2": "Not-Compliant", "VS-A3": "Not-Compliant", "VS-A5": "Not-Compliant"}
        _area, result = self.run_block(statuses)
        self.assertEqual((result.metric_scores["vs_a2"], result.metric_scores["vs_a3"]), (5, 6))
        self.assertEqual(result.aggregate, 6.0)
        self.assertIn("CVE-2024-37085", result.explanations["vs_a3"])
        two = {"VS-A2": "Not-Compliant", "VS-A3": "Not-Compliant"}
        self.assertEqual(self.run_block(two)[1].metric_scores["vs_a3"], 5)

    def test_a_host_on_a_release_past_support_scores_vs_eol_five(self):
        area, result = self.run_block(hosts=[{"Version": "6.7.0"}, {"Version": "8.0.3"}])
        self.assertEqual(result.metric_scores["vs_eol"], 5)
        self.assertEqual(area["vsphere"]["esxi_hosts_unsupported"], 1)
        for version in ("6.5.0", "7.0.3"):
            self.assertEqual(self.run_block(hosts=[{"Version": version}])[1].metric_scores["vs_eol"], 5)
        for version in ("8.0.2", "9.0.0"):
            self.assertEqual(self.run_block(hosts=[{"Version": version}])[1].metric_scores["vs_eol"], 1)

    def test_vs_eol_is_not_assessed_without_the_host_file_or_a_readable_version(self):
        _area, result = self.run_block()
        self.assertIsNone(result.metric_scores["vs_eol"])
        self.assertIn("vs_eol", result.not_assessed)
        self.assertIsNone(self.run_block(hosts=[{"Version": "Unknown"}])[1].metric_scores["vs_eol"])

    def test_vc_03_scores_by_the_class_of_principal(self):
        failing = {"VC-03": "Not-Compliant"}
        sso = "VSPHERE.LOCAL\\Administrators"
        _area, result = self.run_block(failing, permissions=[sso, "CORP\\Domain Admins"])
        self.assertEqual(result.metric_scores["vc_03"], 5)
        area, result = self.run_block(failing, permissions=[sso, "CORP\\Domain Admins", "corp\\domain users"])
        self.assertEqual(result.metric_scores["vc_03"], 6)
        self.assertEqual(
            [
                area["vsphere"][field]
                for field in (
                    "vc_admin_assignments",
                    "vc_ad_admin_principals",
                    "vc_broad_principals",
                    "vc_ad_wide_principals",
                )
            ],
            [3, 2, 1, 1],
        )
        self.assertEqual(self.run_block(failing)[1].metric_scores["vc_03"], 5)
        self.assertEqual(self.run_block(failing, permissions=["CORP\\vSphere Team"])[1].metric_scores["vc_03"], 5)
        # A broad group in the file does not score while the check itself is Compliant.
        self.assertEqual(self.run_block(permissions=["CORP\\Everyone"])[1].metric_scores["vc_03"], 1)

    def test_every_vc_03_principal_class_is_matched_at_the_end_of_the_name(self):
        for name in ("Domain Users", "Domain Computers", "Authenticated Users", "Everyone"):
            self.assertTrue(rules.VC_03_BROAD_RE.search(f"CORP\\{name}"), name)
        for name in ("Domain Admins", "Enterprise Admins", "ESX Admins"):
            self.assertTrue(rules.VC_03_AD_WIDE_RE.search(f"corp\\{name.upper()}"), name)
        self.assertFalse(rules.VC_03_BROAD_RE.search("CORP\\Everyone Else"))
        self.assertFalse(rules.VC_03_AD_WIDE_RE.search("CORP\\Not Domain Admins Really"))

    def test_appliance_checks(self):
        statuses = {check_id: "Not-Compliant" for check_id in ("VC-08", "VC-09", "VC-10", "VC-11", "VC-12", "VC-13")}
        _area, result = self.run_block(statuses)
        self.assertEqual(
            [result.metric_scores[key] for key in ("vc_08", "vc_09", "vc_10", "vc_11", "vc_12", "vc_13")],
            [3, 3, 4, 3, 2, 2],
        )
        self.assertEqual(result.aggregate, 4.0)

    def test_vc_08_unknown_is_not_assessed(self):
        area, result = self.run_block({"VC-08": "Unknown"})
        self.assertIsNone(result.metric_scores["vc_08"])
        self.assertIn("vc_08", result.not_assessed)
        self.assertEqual(area["vsphere"]["vsphere_unknown"], 1)
        self.assertTrue(any("SystemConfiguration.ReadOnly" in item for item in area["vsphere"]["warnings"]))

    def test_standalone_run_has_no_vcenter_score(self):
        statuses = {check_id: "N/A" for check_id in rules.VSPHERE_CHECKS if check_id.startswith("VC-")}
        statuses["VS-A2"] = "Not-Compliant"
        area, result = self.run_block(statuses)
        self.assertEqual(area["vsphere"]["vsphere_mode"], "standalone")
        for key in rules.VSPHERE_METRIC_KEYS:
            if key.startswith("vc_"):
                self.assertIsNone(result.metric_scores[key], key)
        self.assertEqual(result.metric_scores["vs_a2"], 5)
        self.assertEqual(self.run_block()[0]["vsphere"]["vsphere_mode"], "vcenter")

    def test_default_admin_group_is_set_for_the_iam_rule_to_read(self):
        self.assertIs(self.run_block()[0]["vsphere"]["default_admin_group"], False)
        area, _result = self.run_block({"VS-A2": "Not-Compliant"})
        self.assertIs(area["vsphere"]["default_admin_group"], True)
        context = {"scoping": {}, "facts": {}}
        refresh_cross_option_facts(context, {"virt_backup": area}, {})
        self.assertIs(context["facts"]["vsphere_default_admin_group"], True)
        # A host that is not joined makes the check Info: the group grants nothing there.
        info = self.run_block({"VS-A2": "Info"}, hosts=[{"esxAdminsGroup": "ESX Admins"}])
        self.assertIs(info[0]["vsphere"]["default_admin_group"], False)
        joined = self.run_block(
            {"VS-A2": "Unknown"}, hosts=[{"Domain": "corp.test.invalid", "esxAdminsGroup": "esx admins"}]
        )
        self.assertIs(joined[0]["vsphere"]["default_admin_group"], True)

    def test_host_names_and_principals_never_reach_the_workbook_values_or_explanations(self):
        area, result = self.run_block(
            {"VS-A5": "Not-Compliant", "VC-03": "Not-Compliant"},
            hosts=[{"Host": "esx-secret-name.test.invalid", "Domain": "corp.test.invalid", "Version": "6.7.0"}],
            permissions=["CORP\\Domain Users"],
        )
        text = json.dumps(area) + json.dumps(result.explanations)
        for private in ("esx-secret-name", "corp.test.invalid", "Domain Users", "CORP\\\\"):
            self.assertNotIn(private, text)


class VSphereParserTests(VirtBackupCase):
    def test_details_spanning_five_lines_parse_as_one_row(self):
        details = "\n".join(f"esx{number}.test.invalid: esxAdminsGroup = 'ESX Admins'" for number in range(1, 6))
        text = vsphere_audit({"VS-A2": "Not-Compliant"}, details=details)
        artifacts = {}
        parsed = store(artifacts, vb.VSPHERE_AUDIT, text, encoding="utf-16")
        self.assertEqual(len(parsed["rows"]), 18)
        self.assertEqual(parsed["unparsed"], 0)
        self.assertEqual(parsed["rows"][1]["Details"].count("\n"), 4)
        area, result = rebuild(artifacts)
        self.assertEqual(result.metric_scores["vs_a2"], 5)
        self.assertEqual(area["vsphere"]["vsphere_unparsed_rows"], 0)
        self.assertEqual(len(area["vsphere"]["checks"]), 18)
        # The details stay with the uploaded rows: host names do not reach the workbook values.
        self.assertNotIn("test.invalid", json.dumps(area) + json.dumps(result.explanations))

    def test_a_row_with_an_unbalanced_quote_keeps_its_id_and_status_and_is_counted(self):
        lines = vsphere_audit().splitlines()
        broken = 'VC-08 Appliance SSH access disabled\tNot-Compliant\t"The server said: connection reset\t"vSphere API"'
        lines = [broken if line.startswith("VC-08 ") else line for line in lines]
        artifacts = {}
        parsed = store(artifacts, vb.VSPHERE_AUDIT, "\n".join(lines) + "\n")
        self.assertEqual(parsed["unparsed"], 1)
        row = next(row for row in parsed["rows"] if row.get("_unparsed"))
        self.assertEqual((row["Check"].split()[0], row["Status"]), ("VC-08", "Not-Compliant"))
        area, result = rebuild(artifacts)
        self.assertEqual(area["vsphere"]["vsphere_unparsed_rows"], 1)
        self.assertEqual(result.metric_scores["vc_08"], 3)
        self.assertEqual(result.metric_scores["vc_09"], 1)
        self.assertEqual(len(area["vsphere"]["checks"]), 18)
        self.assertTrue(any("could not be read whole" in item for item in area["vsphere"]["warnings"]))

    def test_unparsed_count_also_covers_rows_the_upload_path_dropped(self):
        artifacts = {}
        store(artifacts, vb.VSPHERE_AUDIT, vsphere_audit())
        artifacts[option_uploads.OPTION_UPLOAD_FILES_KEY][vb.OPTION_ID]["vsphere_audit"]["unparsed"] = 2
        self.assertEqual(rebuild(artifacts)[0]["vsphere"]["vsphere_unparsed_rows"], 2)

    def test_a_preview_file_is_flagged_and_scores_only_the_checks_present(self):
        present = ("VS-A2", "VS-A5", "VC-03", "VC-08", "VC-10", "VC-11", "VC-12", "VC-01", "VC-05")
        text = vsphere_audit(
            {"VS-A2": "Not-Compliant", "VC-10": "Not-Compliant", "VC-01": "Info", "VC-05": "Manual"},
            only=present,
            details=rules.PREVIEW_TEXT,
            source=rules.PREVIEW_TEXT,
        )
        artifacts = {}
        parsed = store(artifacts, vb.VSPHERE_AUDIT, text, encoding="utf-16")
        self.assertEqual({row["Details"] for row in parsed["rows"]}, {"Information available with full report"})
        area, result = rebuild(artifacts)
        self.assertEqual(area["vsphere"]["vsphere_preview"], "Yes")
        scored = {key for key in rules.VSPHERE_METRIC_KEYS if result.metric_scores[key] is not None}
        self.assertEqual(scored, {"vs_a2", "vs_a5", "vc_03", "vc_08", "vc_10", "vc_11", "vc_12"})
        self.assertEqual((result.metric_scores["vs_a2"], result.metric_scores["vc_10"]), (5, 4))
        for missing in ("vs_a3", "vs_a4", "vc_09", "vc_13"):
            self.assertIn(missing, result.not_assessed)
        self.assertTrue(any("-Preview run" in item for item in area["vsphere"]["warnings"]))
        self.assertEqual(rebuild({})[0]["vsphere"]["vsphere_preview"], None)

    def test_a_full_run_is_not_a_preview(self):
        artifacts = {}
        store(artifacts, vb.VSPHERE_AUDIT, vsphere_audit())
        self.assertEqual(rebuild(artifacts)[0]["vsphere"]["vsphere_preview"], "No")

    def test_see_external_results_parses_normally(self):
        artifacts = {}
        parsed = store(
            artifacts, vb.VSPHERE_AUDIT, vsphere_audit({"VC-03": "Not-Compliant"}, details="See external results")
        )
        self.assertEqual((len(parsed["rows"]), parsed["unparsed"]), (18, 0))
        area, result = rebuild(artifacts)
        self.assertEqual(result.metric_scores["vc_03"], 5)
        self.assertEqual(area["vsphere"]["vsphere_preview"], "No")

    def test_the_baseline_banner_is_skipped_and_its_rows_are_stored_but_never_scored(self):
        columns = [
            "Host",
            "LockdownMode",
            "SSHRunning",
            "SSHPolicy",
            "ShellRunning",
            "ShellPolicy",
            "SyslogTarget",
            "NTPServers",
            "NTPRunning",
        ]
        body = delimited(
            columns,
            [
                {"Host": "esx1.test.invalid", "LockdownMode": "lockdownDisabled", "SSHRunning": "True"},
                {"Host": "esx2.test.invalid", "LockdownMode": "lockdownNormal", "SSHRunning": "False"},
            ],
            delimiter="\t",
        )
        text = "NOT A CIS ASSESSMENT - host configuration snapshot taken with -HostBaseline\n" + body
        artifacts = {}
        parsed = store(artifacts, vb.VSPHERE_BASELINE, text, encoding="utf-16")
        self.assertEqual([row["Host"] for row in parsed["rows"]], ["esx1.test.invalid", "esx2.test.invalid"])
        self.assertEqual(len(artifacts["virt_backup"]["vsphere_baseline"]), 2)
        area, result = rebuild(artifacts)
        self.assertIsNone(result.aggregate)
        self.assertEqual(vb.cap(area, result, artifacts, make_context()), [])
        self.assertEqual(area["vsphere"]["baseline_hosts"], 2)
        self.assertEqual(area["vsphere"]["baseline_label"], "host configuration snapshot; not a CIS assessment")
        self.assertTrue(
            any("host configuration snapshot; not a CIS assessment" in item for item in area["vsphere"]["warnings"])
        )
        # The snapshot by itself is not block B evidence.
        self.assertEqual(area["blocks_with_data"], [])

    def test_unknown_check_ids_and_statuses_are_counted_and_not_scored(self):
        text = vsphere_audit() + 'VX-99 Something new\tNot-Compliant\t"x"\t"y"\nVC-13 Root expiry\tBroken\t"x"\t"y"\n'
        artifacts = {}
        store(artifacts, vb.VSPHERE_AUDIT, text)
        area, result = rebuild(artifacts)
        self.assertEqual(area["vsphere"]["vsphere_unrecognised_rows"], 2)
        self.assertEqual(result.metric_scores["vc_13"], 1)
        self.assertEqual(result.aggregate, 1.0)


# ---------------------------------------------------------------------------
# Block C: Hyper-V
# ---------------------------------------------------------------------------


class HyperVTests(VirtBackupCase):
    def run_block(self, hosts, default="Compliant", hosts_file=None, vms_file=None):
        artifacts = {}
        store(artifacts, vb.HYPERV_AUDIT, hyperv_audit(hosts, default), encoding="utf-16")
        if hosts_file is not None:
            store(artifacts, vb.HYPERV_HOSTS, hosts_file, encoding="utf-16")
        if vms_file is not None:
            store(artifacts, vb.HYPERV_VMS, vms_file, encoding="utf-16")
        return rebuild(artifacts)

    def one(self, check_id, value):
        return self.run_block({"hv1.test.invalid": {check_id: value}})[1].metric_scores[rules.item_key(check_id)]

    def test_hv_04_on_one_of_three_hosts_scores_six(self):
        hosts = {"hv1.test.invalid": {}, "hv2.test.invalid": {"HV-04": "Not-Compliant"}, "hv3.test.invalid": {}}
        area, result = self.run_block(hosts)
        self.assertEqual(result.metric_scores["hv_04"], 6)
        block = area["hyperv"]
        self.assertEqual((block["hv_04_hosts"], block["hv_05_hosts"]), (1, 0))
        self.assertEqual(
            [
                block[field]
                for field in ("hyperv_hosts_attempted", "hyperv_hosts_assessed", "hyperv_not_compliant_hosts")
            ],
            [3, 3, 1],
        )
        self.assertIn("1 of 3 assessed hosts", result.explanations["hv_04"])
        self.assertNotIn("test.invalid", json.dumps(area) + json.dumps(result.explanations))
        self.assertEqual(self.one("HV-05", "Not-Compliant"), 6)

    def test_hv_02_scores_higher_when_the_host_is_a_domain_controller(self):
        self.assertEqual(self.one("HV-02", ("Not-Compliant", "Additional roles: DNS Server")), 3)
        self.assertEqual(
            self.one("HV-02", ("Not-Compliant", "Additional roles: DNS Server; Active Directory Domain Services")), 4
        )

    def test_hv_07_scores_higher_when_any_authenticated_server_may_replicate(self):
        self.assertEqual(self.one("HV-07", ("Not-Compliant", "Replica authentication: Kerberos (HTTP) only")), 3)
        self.assertEqual(
            self.one("HV-07", ("Not-Compliant", "Replication allowed from any authenticated server")), 4
        )

    def test_hv_09_on_every_host_still_scores_two(self):
        hosts = {f"hv{number}.test.invalid": {"HV-09": "Not-Compliant"} for number in (1, 2, 3)}
        area, result = self.run_block(hosts)
        self.assertEqual(result.metric_scores["hv_09"], 2)
        self.assertEqual(area["hyperv"]["hv_09_hosts"], 3)
        self.assertEqual(result.aggregate, 2.0)

    def test_the_other_check_scores(self):
        expected = {"HV-06": 3, "HV-08": 3, "HV-10": 2, "HV-11": 2, "HV-15": 3, "HV-16": 2, "HV-17": 2, "HV-19": 4}
        for check_id, score in expected.items():
            self.assertEqual(self.one(check_id, "Not-Compliant"), score, check_id)

    def test_checks_that_are_never_scored_stay_out_of_the_score(self):
        never_scored = ("HV-01", "HV-03", "HV-12", "HV-13", "HV-14", "HV-18", "HV-20")
        never = {check_id: "Not-Compliant" for check_id in never_scored}
        area, result = self.run_block({"hv1.test.invalid": never})
        self.assertEqual(result.aggregate, 1.0)
        self.assertEqual(area["hyperv"]["hv_14_hosts"], 1)
        self.assertEqual(vb.cap(area, result, {}, make_context()), [])

    def test_an_unreachable_host_is_counted_and_contributes_no_score(self):
        hosts = {"hv1.test.invalid": "unreachable"}
        area, result = self.run_block(hosts)
        block = area["hyperv"]
        self.assertEqual((block["hyperv_hosts_unreachable"], block["hyperv_hosts_assessed"]), (1, 0))
        self.assertIsNone(result.aggregate)
        hosts["hv2.test.invalid"] = {"HV-08": "Not-Compliant"}
        area, result = self.run_block(hosts)
        block = area["hyperv"]
        self.assertEqual(
            (block["hyperv_hosts_unreachable"], block["hyperv_hosts_assessed"], block["hyperv_hosts_attempted"]),
            (1, 1, 2),
        )
        self.assertEqual(result.metric_scores["hv_08"], 3)
        self.assertTrue(any("HV-00" in item for item in block["warnings"]))

    def test_a_host_without_the_module_has_its_unknown_rows_left_out_and_the_rest_scored(self):
        checks = {
            "no_module": True,
            "HV-06": "Unknown",
            "HV-07": "Unknown",
            "HV-15": "Unknown",
            "HV-08": "Not-Compliant",
        }
        area, result = self.run_block({"hv1.test.invalid": checks})
        block = area["hyperv"]
        self.assertEqual((block["hyperv_hosts_no_module"], block["hyperv_hosts_assessed"]), (1, 1))
        self.assertEqual(block["hyperv_unknown"], 3)
        for key in ("hv_06", "hv_07", "hv_15"):
            self.assertIsNone(result.metric_scores[key])
            self.assertIn(key, result.not_assessed)
        self.assertEqual((result.metric_scores["hv_08"], result.metric_scores["hv_09"]), (3, 1))

    def test_a_check_unknown_on_one_host_is_judged_on_the_hosts_that_answered(self):
        hosts = {"hv1.test.invalid": {"HV-19": "Unknown"}, "hv2.test.invalid": {"HV-19": "Compliant"}}
        self.assertEqual(self.run_block(hosts)[1].metric_scores["hv_19"], 1)
        hosts["hv3.test.invalid"] = {"HV-19": "Not-Compliant"}
        self.assertEqual(self.run_block(hosts)[1].metric_scores["hv_19"], 4)

    def test_hosts_and_virtual_machine_files_give_the_counts(self):
        hosts_file = delimited(
            ["Host", "Reachable", "HyperVModule", "OS", "InstallationType", "Domain", "Clustered", "VMCount", "Error"],
            [
                {"Host": "hv1.test.invalid", "Reachable": "Yes", "Error": "do not keep this"},
                {"Host": "hv2.test.invalid", "Reachable": "No"},
                {"Host": "hv3.test.invalid", "Reachable": "No"},
            ],
            delimiter="\t",
        )
        vm_columns = [
            "Host",
            "VM",
            "State",
            "Generation",
            "SecureBoot",
            "TpmEnabled",
            "Shielded",
            "EncryptMigrationTraffic",
            "NestedVirtualization",
            "AssignableDevices",
        ]
        vms_file = delimited(
            vm_columns,
            [
                {"Host": "hv1.test.invalid", "VM": "vm-a", "Generation": "1", "SecureBoot": "N/A"},
                {"Host": "hv1.test.invalid", "VM": "vm-b", "Generation": "2", "SecureBoot": "Off"},
                {"Host": "hv1.test.invalid", "VM": "vm-c", "Generation": "2", "SecureBoot": "On"},
            ],
            delimiter="\t",
        )
        artifacts = {}
        store(artifacts, vb.HYPERV_HOSTS, hosts_file, encoding="utf-16")
        self.assertNotIn("Error", artifacts["virt_backup"]["hyperv_hosts"][0])
        area, _result = self.run_block({"hv1.test.invalid": {}}, hosts_file=hosts_file, vms_file=vms_file)
        block = area["hyperv"]
        self.assertEqual(
            [
                block[field]
                for field in ("hyperv_hosts_attempted", "hyperv_vms", "hyperv_vms_gen1", "hyperv_vms_secureboot_off")
            ],
            [3, 3, 1, 1],
        )

    def test_hyperv_only_takes_the_highest_item(self):
        _area, result = self.run_block({"hv1.test.invalid": {"HV-08": "Not-Compliant", "HV-09": "Not-Compliant"}})
        self.assertEqual((result.metric_scores["hv_08"], result.metric_scores["hv_09"]), (3, 2))
        self.assertEqual(result.aggregate, 3.0)
        self.assertEqual(result.extra["block_scores"]["hyperv"], 3)


# ---------------------------------------------------------------------------
# Block D: backup resilience
# ---------------------------------------------------------------------------


class BackupTests(VirtBackupCase):
    def test_bk_02_alone_scores_five(self):
        _area, result = rebuild(area=outcomes(bk_02="Does not meet", bk_03="Meets"))
        self.assertEqual((result.metric_scores["bk_02"], result.metric_scores["bk_03"]), (5, 1))
        self.assertEqual(result.aggregate, 5.0)

    def test_no_surviving_copy_takes_bk_02_to_six(self):
        area, result = rebuild(area=outcomes(bk_02="Does not meet", bk_03="Does not meet"))
        self.assertEqual((result.metric_scores["bk_02"], result.metric_scores["bk_03"]), (6, 5))
        self.assertEqual(result.aggregate, 6.0)
        self.assertEqual(
            vb.cap(area, result, {}, make_context()),
            ["Backups Are Not Protected Against Deletion or Loss of the Primary Site"],
        )

    def test_two_not_sure_answers_do_not_trigger_the_no_surviving_copy_rule(self):
        area, result = rebuild(area=outcomes(bk_02="Not sure", bk_03="Not sure"))
        self.assertEqual((result.metric_scores["bk_02"], result.metric_scores["bk_03"]), (3, 3))
        self.assertEqual(result.aggregate, 3.0)
        self.assertEqual(vb.cap(area, result, {}, make_context()), [])
        _area, result = rebuild(area=outcomes(bk_02="Does not meet", bk_03="Not sure"))
        self.assertEqual((result.metric_scores["bk_02"], result.metric_scores["bk_03"]), (5, 3))

    def test_every_control_scores_as_the_spec_table_says(self):
        expected = {
            "bk_01": 4,
            "bk_02": 5,
            "bk_03": 5,
            "bk_04": 3,
            "bk_05": 3,
            "bk_06": 4,
            "bk_07": 5,
            "bk_08": 4,
            "bk_09": 5,
            "bk_10": 4,
            "bk_11": 3,
            "bk_12": 4,
            "bk_13": 4,
            "bk_14": 3,
            "bk_16": 4,
        }
        for key, score in expected.items():
            scores = self.scores_for(area=outcomes(**{key: "Does not meet"}))
            self.assertEqual(scores[key], score, key)
            self.assertEqual(self.scores_for(area=outcomes(**{key: "Not sure"}))[key], 3, key)
            self.assertEqual(self.scores_for(area=outcomes(**{key: "Meets"}))[key], 1, key)

    def test_na_and_not_assessed_are_not_assessed(self):
        typed = outcomes(bk_13="N/A", bk_16="N/A", bk_05="Not assessed", bk_05_note="Product too old")
        area, result = rebuild(area=typed)
        for key in ("bk_13", "bk_16", "bk_05"):
            self.assertIsNone(result.metric_scores[key])
            self.assertIn(key, result.not_assessed)
        self.assertIsNone(result.aggregate)
        self.assertEqual(area["backup"]["backup_controls_na"], 2)
        self.assertEqual(area["backup"]["backup_controls_not_assessed"], 13)

    def test_a_control_saved_as_not_assessed_needs_its_note(self):
        area, _result = rebuild(area=outcomes(bk_03="Not assessed", bk_07="Not assessed", bk_07_note="No credential"))
        warnings = area["backup"]["warnings"]
        self.assertIn("A note giving the reason is required for a control that is Not assessed: BK-03.", warnings)
        area["backup"]["bk_03_note"] = "Client declined"
        area, _result = rebuild(area=area)
        self.assertFalse(any("is required" in item for item in area["backup"]["warnings"]))

    def test_controls_with_no_outcome_are_reported_as_not_assessed(self):
        area, _result = rebuild(area=outcomes(bk_01="Meets"))
        block = area["backup"]
        self.assertEqual((block["backup_controls_met"], block["backup_controls_not_assessed"]), (1, 14))
        self.assertTrue(any(item.startswith("14 controls have no outcome yet") for item in block["warnings"]))
        rows = {row["key"]: row for row in block["controls"]}
        self.assertEqual(len(rows), 15)
        self.assertEqual((rows["bk_01"]["outcome"], rows["bk_01"]["source"]), ("Meets", "Assessor"))
        self.assertEqual((rows["bk_02"]["outcome"], rows["bk_02"]["source"]), ("Not assessed", ""))

    def test_analyzer_findings(self):
        for failed, expected in ((0, 1), (3, 3), (5, 3), (6, 4), (9, 4)):
            area = outcomes(analyzer_status="Run", analyzer_total=40, analyzer_failed=failed)
            derived, result = rebuild(area=area)
            self.assertEqual(result.metric_scores["bk_15"], expected, failed)
            raised = vb.cap(derived, result, {}, make_context())
            self.assertEqual(
                raised, ["The Backup Product's Security Analyzer Reports Unresolved Items"] if failed else []
            )
        for status in ("Not available", "Not run", None):
            scores = self.scores_for(area=outcomes(analyzer_status=status, analyzer_failed=9))
            self.assertIsNone(scores["bk_15"], status)
        area, result = rebuild(area=outcomes(analyzer_status="Run"))
        self.assertIsNone(result.metric_scores["bk_15"])
        self.assertTrue(any("number of failed items is blank" in item for item in area["backup"]["warnings"]))

    def test_none_identified_sets_every_control_to_not_assessed(self):
        typed = outcomes(
            product_family="None identified",
            bk_02="Does not meet",
            bk_07="Meets",
            analyzer_status="Run",
            analyzer_failed=7,
        )
        area, result = rebuild(area=typed)
        block = area["backup"]
        for key in rules.NONE_IDENTIFIED_CONTROLS:
            self.assertEqual(block[f"{key}_outcome"], "Not assessed", key)
        self.assertIsNone(result.aggregate)
        self.assertEqual(result.extra["block_scores"]["backup"], None)
        self.assertIn("No backup product was identified.", block["warnings"])
        self.assertFalse(any("is required" in item for item in block["warnings"]))
        self.assertEqual(vb.cap(area, result, {}, make_context()), [])

    def test_bk_16_still_applies_when_no_product_was_identified(self):
        area, result = rebuild(area=outcomes(product_family="None identified", bk_16="Does not meet"))
        self.assertEqual(area["backup"]["bk_16_outcome"], "Does not meet")
        self.assertEqual(result.metric_scores["bk_16"], 4)
        self.assertEqual(vb.cap(area, result, {}, make_context()), ["Microsoft 365 Data Is Not Backed Up"])

    def test_leaving_none_identified_hands_the_controls_back(self):
        area, _result = rebuild(area=outcomes(product_family="None identified"))
        area["backup"]["product_family"] = "Veeam"
        area["backup"]["bk_03_note"] = "Not requested"
        area, _result = rebuild(area=area)
        block = area["backup"]
        self.assertIsNone(block["bk_02_outcome"])
        self.assertEqual(block["bk_03_outcome"], "Not assessed")

    def test_product_family_defaults(self):
        veeam = rebuild(area=outcomes(product_family="Veeam"))[0]["backup"]
        rows = {row["key"]: row["outcome"] for row in veeam["controls"]}
        self.assertEqual((rows["bk_13"], rows["bk_05"]), ("N/A", "Not assessed"))
        self.assertIsNone(veeam["bk_13_outcome"])
        other = rebuild(area=outcomes(product_family="Other"))[0]["backup"]
        rows = {row["key"]: row["outcome"] for row in other["controls"]}
        self.assertEqual((rows["bk_05"], rows["bk_13"]), ("N/A", "Not assessed"))
        self.assertEqual(other["backup_controls_na"], 1)
        # The default gives way to what the assessor records.
        scores = self.scores_for(area=outcomes(product_family="Veeam", bk_13="Does not meet"))
        self.assertEqual(scores["bk_13"], 4)

    def test_typed_values_are_kept_and_nothing_else_is(self):
        typed = outcomes(
            product="Test Backup 12.1",
            other_products="A second product for laptops",
            analyzer_file="analyzer.html, held in the evidence folder",
            bk_04="Meets",
            bk_04_supplied_by="IT manager",
            bk_04_evidence_date="2026-11-30",
            bk_04_note="Screenshot V4",
            stray="x",
        )
        block = rebuild(area=typed)[0]["backup"]
        for field in (
            "product",
            "other_products",
            "analyzer_file",
            "bk_04_supplied_by",
            "bk_04_evidence_date",
            "bk_04_note",
        ):
            self.assertEqual(block[field], typed["backup"][field], field)
        self.assertNotIn("stray", block)

    def test_backup_evidence_is_recorded_from_the_scope(self):
        self.assertEqual(rebuild(context=make_context("express"))[0]["backup"]["backup_evidence"], "self_reported")
        self.assertEqual(rebuild(context=make_context())[0]["backup"]["backup_evidence"], "reviewed")


class QuestionnaireTests(VirtBackupCase):
    questionnaire = QUESTIONNAIRE_STUB

    def test_package_answers_are_taken_when_none_were_typed(self):
        package = says(BKQ_04="Does not meet", BKQ_05="Meets", BKQ_12="Not sure")
        area, result = rebuild(context=make_context("express", package=package))
        block = area["backup"]
        self.assertEqual(block["questionnaire"]["source"], "package")
        self.assertEqual(block["questionnaire"]["answers"], package)
        self.assertEqual(
            block["questionnaire"]["client_outcomes"], {"bk_02": "Does not meet", "bk_03": "Meets", "bk_10": "Not sure"}
        )
        self.assertEqual(len(block["questionnaire"]["context"]), 3)
        self.assertEqual(
            (block["bk_02_outcome"], block["bk_03_outcome"], block["bk_10_outcome"]),
            ("Does not meet", "Meets", "Not sure"),
        )
        rows = {row["key"]: row["source"] for row in block["controls"]}
        self.assertEqual(rows["bk_03"], "Client's answer")
        # Express: a client-stated Meets scores 1 and Not sure scores 3.
        self.assertEqual(
            (result.metric_scores["bk_02"], result.metric_scores["bk_03"], result.metric_scores["bk_10"]), (5, 1, 3)
        )
        self.assertIn("as stated by the client", result.explanations["bk_03"])

    def test_typed_answers_stand_over_the_package(self):
        typed = {"backup": {"questionnaire": {"answers": says(BKQ_04="Meets")}}}
        context = make_context("express", package=says(BKQ_04="Does not meet"))
        block = rebuild(area=typed, context=context)[0]["backup"]
        self.assertEqual(block["questionnaire"]["source"], "typed")
        self.assertEqual(block["bk_02_outcome"], "Meets")

    def test_no_active_directory_and_no_microsoft_365_make_their_controls_not_applicable(self):
        context = make_context("express", has_ad=False, has_m365=False, package=says(BKQ_04="Meets"))
        area, result = rebuild(context=context)
        self.assertEqual((area["backup"]["bk_12_outcome"], area["backup"]["bk_16_outcome"]), ("N/A", "N/A"))
        self.assertIsNone(result.metric_scores["bk_16"])
        self.assertIn("bk_16", result.not_assessed)
        with_m365 = make_context("express", package=says(BKQ_04="Meets", BKQ_02="Does not meet"))
        self.assertEqual(self.scores_for(context=with_m365)["bk_16"], 4)

    def test_a_changed_answer_flows_through_until_the_assessor_makes_the_outcome_their_own(self):
        context = make_context("express", package=says(BKQ_04="Not sure", BKQ_05="Meets", BKQ_12="Meets"))
        area, _result = rebuild(context=context)
        self.assertEqual(area["backup"]["bk_02_outcome"], "Not sure")

        # The assessor makes two outcomes their own: one with a note, one by changing it.
        area["backup"]["bk_03_note"] = "Read with the client on the call"
        area["backup"]["bk_10_outcome"] = "Does not meet"
        changed = make_context("express", package=says(BKQ_04="Meets", BKQ_05="Does not meet", BKQ_12="Not sure"))
        area["backup"]["questionnaire"]["answers"] = {}
        area, _result = rebuild(area=area, context=changed)
        block = area["backup"]
        self.assertEqual(block["bk_02_outcome"], "Meets")
        self.assertEqual(block["bk_03_outcome"], "Meets")
        self.assertEqual(block["bk_10_outcome"], "Does not meet")
        self.assertEqual(block["questionnaire"]["client_outcomes"]["bk_03"], "Does not meet")
        rows = {row["key"]: row["source"] for row in block["controls"]}
        self.assertEqual((rows["bk_02"], rows["bk_03"], rows["bk_10"]), ("Client's answer", "Assessor", "Assessor"))

    def test_a_withdrawn_answer_clears_an_outcome_nobody_reviewed(self):
        typed = {"backup": {"questionnaire": {"answers": says(BKQ_04="Does not meet", BKQ_05="Meets")}}}
        area, _result = rebuild(area=typed, context=make_context("express"))
        area["backup"]["questionnaire"]["answers"] = says(BKQ_05="Meets")
        area, _result = rebuild(area=area, context=make_context("express"))
        self.assertIsNone(area["backup"]["bk_02_outcome"])
        self.assertEqual(area["backup"]["bk_03_outcome"], "Meets")

    def test_an_evidence_date_also_makes_the_outcome_the_assessors(self):
        typed = {"backup": {"questionnaire": {"answers": says(BKQ_04="Meets")}}}
        area, _result = rebuild(area=typed)
        area["backup"]["bk_02_evidence_date"] = "2026-11-30"
        area["backup"]["questionnaire"]["answers"] = says(BKQ_04="Does not meet")
        area, result = rebuild(area=area)
        self.assertEqual(area["backup"]["bk_02_outcome"], "Meets")
        self.assertEqual(result.metric_scores["bk_02"], 1)

    def test_express_and_comprehensive_treat_a_client_stated_meets_differently(self):
        package = says(BKQ_04="Meets", BKQ_05="Does not meet", BKQ_12="Not sure")
        _area, express = rebuild(context=make_context("express", package=package))
        self.assertEqual(
            (express.metric_scores["bk_02"], express.metric_scores["bk_03"], express.metric_scores["bk_10"]), (1, 5, 3)
        )
        area, full = rebuild(context=make_context(package=package))
        self.assertEqual(area["backup"]["bk_02_outcome"], "Meets")
        self.assertIsNone(full.metric_scores["bk_02"])
        self.assertIn("bk_02", full.not_assessed)
        self.assertEqual((full.metric_scores["bk_03"], full.metric_scores["bk_10"]), (5, 3))
        warnings = area["backup"]["warnings"]
        self.assertTrue(any("Still only the client's answer" in item and "BK-02" in item for item in warnings))
        # Once the assessor records the evidence, the control scores.
        area["backup"]["bk_02_evidence_date"] = "2026-11-30"
        area, full = rebuild(area=area, context=make_context(package=package))
        self.assertEqual(full.metric_scores["bk_02"], 1)
        self.assertFalse(any("Still only the client's answer" in item for item in area["backup"]["warnings"]))

    def test_a_meets_the_assessor_typed_scores_one_at_either_depth(self):
        for depth in ("express", "comprehensive"):
            self.assertEqual(self.scores_for(area=outcomes(bk_02="Meets"), context=make_context(depth))["bk_02"], 1)

    def test_at_comprehensive_a_client_not_sure_is_used_only_without_evidence(self):
        package = says(BKQ_04="Not sure", BKQ_05="Not sure")
        typed = outcomes(bk_03_evidence_date="2026-11-30")
        area, result = rebuild(area=typed, context=make_context(package=package))
        self.assertEqual(area["backup"]["bk_02_outcome"], "Not sure")
        self.assertEqual(result.metric_scores["bk_02"], 3)
        self.assertIsNone(area["backup"]["bk_03_outcome"])
        self.assertIsNone(result.metric_scores["bk_03"])
        # On an Express the answer is all there is, so it is used.
        express, result = rebuild(area=typed, context=make_context("express", package=package))
        self.assertEqual(express["backup"]["bk_03_outcome"], "Not sure")
        self.assertEqual(result.metric_scores["bk_03"], 3)

    def test_the_inventory_outranks_an_unreviewed_answer_that_the_backup_server_is_outside_the_domain(self):
        artifacts = {}
        store(artifacts, vb.INVENTORY, inventory(asset(roles="Backup", DomainJoined="Yes")))
        context = make_context("express", package=says(BKQ_10="Meets"))
        area, _result = rebuild(artifacts, context=context)
        self.assertEqual(area["backup"]["bk_08_outcome"], "Meets")
        area, result = rebuild(artifacts, signed(area), context)
        self.assertEqual(area["backup"]["bk_08_outcome"], "Does not meet")
        self.assertEqual(result.metric_scores["bk_08"], 4)
        rows = {row["key"]: row["source"] for row in area["backup"]["controls"]}
        self.assertEqual(rows["bk_08"], "Management-plane inventory")

    def test_the_inventory_never_replaces_a_client_who_says_the_backups_are_in_the_domain(self):
        artifacts = {}
        store(artifacts, vb.INVENTORY, inventory(asset(roles="Backup", DomainJoined="No")))
        context = make_context("express", package=says(BKQ_10="Does not meet"))
        area, result = rebuild(artifacts, signed(), context)
        self.assertEqual(area["backup"]["bk_08_outcome"], "Does not meet")
        self.assertEqual(result.metric_scores["bk_08"], 4)

    def test_card_holds_the_questionnaire_sections_under_the_backup_block(self):
        sections = vb._backup_sections()
        paths = [field["path"] for section in sections if section["type"] == "fields" for field in section["fields"]]
        self.assertIn("backup.questionnaire.answers.BKQ-04.says", paths)
        context_table = next(section for section in sections if section.get("path") == "backup.questionnaire.context")
        self.assertEqual([column["key"] for column in context_table["columns"]], ["question", "label", "value"])


class QuestionnaireMissingTests(VirtBackupCase):
    def test_without_the_module_the_card_has_no_questionnaire_section_and_stored_answers_stand(self):
        self.assertEqual(vb._questionnaire_sections(), [])
        paths = [section.get("path") for section in vb._backup_sections()]
        self.assertNotIn("backup.questionnaire.context", paths)
        stored = {
            "backup": {
                "bk_02_outcome": "Does not meet",
                "questionnaire": {
                    "answers": says(BKQ_04="Does not meet"),
                    "source": "package",
                    "client_outcomes": {"bk_02": "Does not meet", "bk_99": "Meets", "bk_03": "Invented"},
                },
            }
        }
        area, result = rebuild(area=stored, context=make_context("express", package=says(BKQ_04="Meets")))
        questionnaire = area["backup"]["questionnaire"]
        self.assertEqual(questionnaire["answers"], says(BKQ_04="Does not meet"))
        self.assertEqual(questionnaire["client_outcomes"], {"bk_02": "Does not meet"})
        self.assertEqual(area["backup"]["bk_02_outcome"], "Does not meet")
        self.assertEqual(result.metric_scores["bk_02"], 5)

    def test_a_missing_module_is_an_import_error_that_is_swallowed(self):
        name = "ghostwriter.rolodex.backup_questionnaire"
        self.addCleanup(mock.patch.stopall)
        mock.patch.stopall()
        held = getattr(rolodex_package, "backup_questionnaire", None)
        if held is not None:
            delattr(rolodex_package, "backup_questionnaire")
        try:
            with mock.patch.dict(sys.modules, {name: None}):
                self.assertIsNone(vb._questionnaire_module())
                self.assertEqual(vb._questionnaire_sections(), [])
        finally:
            if held is not None:
                setattr(rolodex_package, "backup_questionnaire", held)


# ---------------------------------------------------------------------------
# Block E: coverage
# ---------------------------------------------------------------------------


class CoverageTests(VirtBackupCase):
    def baseline(self):
        artifacts = {}
        text = "NOT A CIS ASSESSMENT\nHost\tLockdownMode\nesx1.test.invalid\tlockdownDisabled\n"
        store(artifacts, vb.VSPHERE_BASELINE, text)
        return artifacts

    def test_baseline_file_pre_fills_snapshot_only(self):
        area, result = rebuild(self.baseline())
        block = area["coverage"]
        self.assertEqual(block["esxi_cis_status"], "Snapshot only")
        self.assertEqual(block["snapshot_label"], "host configuration snapshot; not a CIS assessment")
        self.assertIn(
            "A note giving the reason is required when the ESXi CIS status is Snapshot only.", block["warnings"]
        )
        self.assertIn("ESXi CIS benchmark: Snapshot only.", area["coverage_flags"])
        self.assertIsNone(result.aggregate)

    def test_a_status_the_analyst_chose_is_not_replaced(self):
        typed = {"coverage": {"esxi_cis_status": "Policy scan run", "esxi_cis_policy": "8.0 Level 1 v1.2.0"}}
        block = rebuild(self.baseline(), typed)[0]["coverage"]
        self.assertEqual(block["esxi_cis_status"], "Policy scan run")
        self.assertEqual(block["esxi_cis_policy"], "8.0 Level 1 v1.2.0")
        self.assertEqual(block["warnings"], [])

    def test_no_baseline_means_no_pre_fill(self):
        block = rebuild()[0]["coverage"]
        self.assertIsNone(block["esxi_cis_status"])
        self.assertIsNone(block["snapshot_label"])

    def test_required_notes(self):
        typed = {"coverage": {"esxi_cis_status": "Not assessed", "hyperv_hosts_in_benchmark": "No"}}
        block = rebuild(area=typed)[0]["coverage"]
        self.assertEqual(
            block["warnings"],
            [
                "A note giving the reason is required when the ESXi CIS status is Not assessed.",
                "A note giving the reason is required when the Hyper-V hosts were not in the benchmark.",
            ],
        )
        typed["coverage"].update(
            {"esxi_cis_note": "No matching policy for ESXi 9.0", "hyperv_benchmark_note": "Client declined"}
        )
        self.assertEqual(rebuild(area=typed)[0]["coverage"]["warnings"], [])
        fine = {
            "coverage": {
                "esxi_cis_status": "N/A",
                "hyperv_hosts_in_benchmark": "Yes",
                "audit_accounts_removal_requested": "Yes",
                "audit_accounts_removal_date": "2026-12-05",
            }
        }
        block = rebuild(area=fine)[0]["coverage"]
        self.assertEqual(block["warnings"], [])
        self.assertEqual(block["audit_accounts_removal_date"], "2026-12-05")

    def test_block_e_is_never_scored(self):
        typed = {"coverage": {"esxi_cis_status": "Not assessed", "hyperv_hosts_in_benchmark": "No"}}
        area, result = rebuild(area=typed)
        self.assertIsNone(result.aggregate)
        self.assertEqual(vb.cap(area, result, {}, make_context()), [])
        self.assertEqual(area["blocks_with_data"], [])

    def test_completeness_warning_when_active_directory_shows_systems_and_nothing_was_entered(self):
        sentence = (
            "Virtualization or backup systems were found in Active Directory but no Virtualization & Backup "
            "evidence has been entered."
        )
        self.assertEqual(rebuild(context=make_context(in_ad=3))[0]["coverage_flags"], [sentence])
        self.assertEqual(rebuild(context=make_context(in_ad=0))[0]["coverage_flags"], [])
        entered = rebuild(area=outcomes(bk_01="Meets"), context=make_context(in_ad=3))[0]
        self.assertNotIn(sentence, entered["coverage_flags"])
        # The flags are refreshed at the end of the rebuild, when the AD figures are in.
        late = vb.late_derive(rebuild()[0], {}, make_context(in_ad=2))
        self.assertEqual(late["coverage_flags"], [sentence])


# ---------------------------------------------------------------------------
# The aggregate across blocks, and overrides
# ---------------------------------------------------------------------------


class AggregateTests(VirtBackupCase):
    def test_vs_a2_five_and_vc_03_six_cap_at_six(self):
        artifacts = {}
        store(artifacts, vb.VSPHERE_AUDIT, vsphere_audit({"VS-A2": "Not-Compliant", "VC-03": "Not-Compliant"}))
        store(artifacts, vb.VSPHERE_PERMISSIONS, vsphere_permissions("CORP\\Domain Users"), encoding="utf-16")
        _area, result = rebuild(artifacts)
        self.assertEqual((result.metric_scores["vs_a2"], result.metric_scores["vc_03"]), (5, 6))
        self.assertEqual(result.aggregate, 6.0)

    def test_vs_a2_five_and_bk_09_five_add_the_half_point(self):
        artifacts = {}
        store(artifacts, vb.VSPHERE_AUDIT, vsphere_audit({"VS-A2": "Not-Compliant"}))
        _area, result = rebuild(artifacts, outcomes(bk_09="Does not meet"))
        self.assertEqual((result.metric_scores["vs_a2"], result.metric_scores["bk_09"]), (5, 5))
        self.assertEqual(result.aggregate, 5.5)
        self.assertEqual(result.extra["block_scores"], {"mgmt_plane": None, "vsphere": 5, "hyperv": None, "backup": 5})

    def test_known_exploited_five_and_bk_02_five_add_the_half_point(self):
        artifacts = {}
        store(artifacts, vb.INVENTORY, inventory(asset(KEVCount="1")))
        _area, result = rebuild(artifacts, signed(outcomes(bk_02="Does not meet")))
        self.assertEqual((result.metric_scores["mgmt_known_exploited"], result.metric_scores["bk_02"]), (5, 5))
        self.assertEqual(result.aggregate, 5.5)

    def test_an_override_on_one_item_wins(self):
        artifacts = {}
        store(artifacts, vb.VSPHERE_AUDIT, vsphere_audit({"VS-A2": "Not-Compliant"}))
        area = outcomes(bk_09="Does not meet")
        area.update({"vs_a2_score_override": 2, "vs_a2_score_override_note": "Group is empty and monitored"})
        derived, result = rebuild(artifacts, area)
        self.assertEqual(result.metric_scores["vs_a2"], 2)
        self.assertEqual(result.aggregate, 5.0)
        self.assertEqual(result.extra["block_scores"]["vsphere"], 2)
        self.assertEqual(derived["vs_a2_score_override"], 2)

    def test_an_override_can_score_an_item_that_was_information_only(self):
        artifacts = {}
        store(artifacts, vb.VSPHERE_AUDIT, vsphere_audit({"VS-A2": "Info"}, only=("VS-A2",)))
        derived, result = rebuild(artifacts, {"vs_a2_score_override": 4})
        self.assertEqual(result.metric_scores["vs_a2"], 4)
        self.assertNotIn("vs_a2", result.not_scored)
        self.assertEqual(result.aggregate, 4.0)
        self.assertEqual(
            vb.cap(derived, result, artifacts, make_context()),
            ["ESXi Hosts Grant Administration to an Active Directory Group by Default"],
        )


# ---------------------------------------------------------------------------
# CAP entries (spec section 10)
# ---------------------------------------------------------------------------


class CapTests(VirtBackupCase):
    def test_twenty_eight_grouped_entries_with_the_spec_scores(self):
        issues = vb.VIRT_BACKUP_CAP_ISSUES
        self.assertEqual(len(issues), 28)
        self.assertIs(DEFINITION.cap_defaults, issues)
        self.assertEqual(
            [entry["score"] for entry in issues.values()],
            [10, 10, 10, 9, 9, 9, 8, 8, 8, 7, 7, 7, 7, 7, 7, 7, 6, 6, 6, 5, 7, 5, 5, 5, 5, 5, 4, 3],
        )
        for issue, entry in issues.items():
            self.assertTrue(entry["recommendation"].endswith("."), issue)
            self.assertTrue(0 < len(entry["short_action"]) <= 140, issue)
            self.assertNotIn("`", entry["recommendation"])
        self.assertEqual(
            issues["Microsoft 365 Data Is Not Backed Up"],
            {
                "recommendation": (
                    "Back up Exchange Online, SharePoint and OneDrive data with a service that keeps point-in-time "
                    "copies beyond the retention Microsoft 365 provides by itself, and test a restore from it."
                ),
                "score": 7,
                "short_action": issues["Microsoft 365 Data Is Not Backed Up"]["short_action"],
            },
        )
        self.assertEqual(
            issues["vCenter Logs Are Not Forwarded"]["short_action"],
            "Forward vCenter Server appliance logs to a central log server.",
        )

    def test_every_scored_item_raises_exactly_one_entry(self):
        raised_by = [key for items in vb.VIRT_BACKUP_CAP_ITEMS.values() for key in items]
        self.assertEqual(sorted(raised_by), sorted(DEFINITION.metric_keys))

    def test_the_unsupported_software_entry_is_raised_once_for_both_of_its_items(self):
        artifacts = {}
        store(artifacts, vb.INVENTORY, inventory(asset(Obsolete="Yes", CriticalCount="0")))
        store(artifacts, vb.VSPHERE_AUDIT, vsphere_audit())
        store(artifacts, vb.VSPHERE_HOSTS, vsphere_hosts({"Version": "6.7.0"}), encoding="utf-16")
        area, result = rebuild(artifacts, signed())
        self.assertEqual((result.metric_scores["mgmt_obsolete"], result.metric_scores["vs_eol"]), (5, 5))
        raised = vb.cap(area, result, artifacts, make_context())
        self.assertEqual(raised, ["Virtualization or Backup Systems Run Unsupported Software"])
        only_host = {}
        store(only_host, vb.VSPHERE_HOSTS, vsphere_hosts({"Version": "7.0.3"}), encoding="utf-16")
        area, result = rebuild(only_host)
        self.assertEqual(result.metric_scores["vs_eol"], 5)
        self.assertEqual(vb.cap(area, result, only_host, make_context()), raised)

    def test_grouped_items_raise_their_entry_once_and_in_the_spec_order(self):
        artifacts = {}
        store(
            artifacts,
            vb.VSPHERE_AUDIT,
            vsphere_audit(
                {
                    check_id: "Not-Compliant"
                    for check_id in ("VS-A2", "VS-A3", "VS-A4", "VC-08", "VC-09", "VC-12")
                }
            ),
        )
        store(
            artifacts,
            vb.HYPERV_AUDIT,
            hyperv_audit(
                {
                    "hv1.test.invalid": {
                        check_id: "Not-Compliant" for check_id in ("HV-06", "HV-19", "HV-09", "HV-15")
                    }
                }
            ),
            encoding="utf-16",
        )
        area = outcomes(bk_04="Does not meet", bk_14="Does not meet", bk_10="Does not meet", bk_12="Not sure")
        derived, result = rebuild(artifacts, area)
        self.assertEqual(
            vb.cap(derived, result, artifacts, make_context()),
            [
                "ESXi Hosts Grant Administration to an Active Directory Group by Default",
                "Backup Restores Are Not Tested Against Defined Recovery Objectives",
                "Hyper-V Migration, Replica or Cluster Traffic Is Not Protected",
                "Backup Encryption, Configuration Backup or Alerting Is Incomplete",
                "Shell Access to the vCenter Appliance Is Enabled",
                "Virtual Machine Security Features Are Not Applied Consistently",
                "Hyper-V Host Hardening Is Incomplete",
                "vCenter Appliance Time and Account Settings Are Not Hardened",
            ],
        )

    def test_every_entry_can_be_raised_and_has_a_default(self):
        artifacts = {}
        store(
            artifacts,
            vb.INVENTORY,
            inventory(
                asset(
                    roles="VirtMgmt",
                    KEVCount="1",
                    DomainJoined="Yes",
                    Obsolete="Yes",
                    CriticalCount="1",
                    ExploitableCount="1",
                )
            ),
        )
        store(artifacts, vb.EXPOSURE, exposure(CONSOLE))
        store(artifacts, vb.VSPHERE_AUDIT, vsphere_audit(default="Not-Compliant"))
        failing = hyperv_audit({"hv1.test.invalid": {}}, default="Not-Compliant")
        store(artifacts, vb.HYPERV_AUDIT, failing, encoding="utf-16")
        block = {f"{key}_outcome": "Does not meet" for key in rules.BACKUP_CONTROLS}
        block.update({"analyzer_status": "Run", "analyzer_failed": 2})
        area, result = rebuild(artifacts, signed({"backup": block}))
        raised = vb.cap(area, result, artifacts, make_context())
        self.assertEqual(raised, list(vb.VIRT_BACKUP_CAP_ISSUES))
        self.assertEqual(len(raised), len(set(raised)))
        self.assertEqual(result.aggregate, 6.0)

    def test_an_item_the_assessor_overrode_to_one_no_longer_raises_its_entry(self):
        artifacts = {}
        store(artifacts, vb.INVENTORY, inventory(asset()))
        store(artifacts, vb.EXPOSURE, exposure(IPMI))
        area = signed(
            {
                "mgmt_exposure_score_override": 1,
                "mgmt_exposure_score_override_note": "Scanner sat in the management network",
            }
        )
        derived, result = rebuild(artifacts, area)
        self.assertEqual(vb.cap(derived, result, artifacts, make_context()), [])

    def test_not_sure_and_not_assessed_raise_nothing(self):
        typed = outcomes(bk_07="Not sure", bk_09="Not assessed", bk_09_note="No credential", bk_01="N/A")
        area, result = rebuild(area=typed)
        self.assertEqual(vb.cap(area, result, {}, make_context()), [])


# ---------------------------------------------------------------------------
# Through the project page
# ---------------------------------------------------------------------------


class VirtBackupViewTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = MgrFactory(password=PASSWORD)

    def setUp(self):
        patcher = mock.patch.object(vb, "_questionnaire_module", return_value=None)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.client_auth = Client()
        self.assertTrue(self.client_auth.login(username=self.user.username, password=PASSWORD))
        self.project = ca_project()
        self.url = reverse("rolodex:project_workbook_data_update", kwargs={"pk": self.project.pk})

    def upload(self, key, text, encoding="utf-8", url=None):
        data = {"option_upload": upload_file(text, encoding=encoding), "option": vb.OPTION_ID, "upload_key": key}
        return self.client_auth.post(url or self.url, data)

    def save(self, values):
        return self.client_auth.post(
            self.url, json.dumps({"areas": {"virt_backup": values}}), content_type="application/json"
        )

    def grade(self):
        self.project.refresh_from_db()
        return self.project.workbook_data["external_internal_grades"]["internal"]["virt_backup"]

    def test_block_a_is_scored_only_after_the_sign_off_is_saved(self):
        with registered(*vb.DEFINITIONS):
            response = self.upload("inventory", inventory(asset(roles="Backup", KEVCount="1", DomainJoined="Yes")))
            self.assertEqual(response.status_code, 200, response.content)
            area = response.json()["workbook_data"]["virt_backup"]
            self.assertEqual(area["mgmt_plane"]["kev_assets"], 1)
            self.assertIsNone(self.grade()["score"])
            self.assertNotIn("virt_backup", self.project.cap or {})

            response = self.save(deepcopy(SIGNED))
            self.assertEqual(response.status_code, 200, response.content)
            area = response.json()["workbook_data"]["virt_backup"]
            self.assertEqual(area["mgmt_plane"]["sign_off_given"], "Yes")
            self.assertEqual(area["backup"]["bk_08_outcome"], "Does not meet")
            grade = self.grade()
            self.assertEqual(grade["metric_scores"]["mgmt_known_exploited"], 5)
            self.assertEqual(grade["metric_scores"]["bk_08"], 4)
            self.assertEqual(grade["score"], 5.0)
            self.assertEqual(grade["details"]["block_scores"]["backup"], 4)
            cap_map = self.project.cap["virt_backup"]["virt_backup_cap_map"]
            exploited = "Virtualization or Backup Systems Have Vulnerabilities That Are Being Actively Exploited"
            joined = "Backup or Virtualization Management Systems Are Joined to the Production Domain"
            self.assertEqual(sorted(cap_map), sorted([exploited, joined]))
            self.assertEqual((cap_map[exploited]["score"], cap_map[joined]["score"]), (10, 7))
            self.assertIn("bk_08_risk_string", self.project.data_responses["virt_backup"])

    def test_vsphere_files_are_read_through_the_upload_view_on_a_comprehensive(self):
        details = "esx1.test.invalid: group\nesx2.test.invalid: group"
        with registered(*vb.DEFINITIONS):
            response = self.upload(
                "vsphere_audit", vsphere_audit({"VS-A2": "Not-Compliant"}, details=details), encoding="utf-16"
            )
            self.assertEqual(response.status_code, 200, response.content)
            body = response.json()
            self.assertNotIn("virt_backup", body["data_artifacts"])
            meta = body["data_artifacts"]["option_upload_files"][vb.OPTION_ID]["vsphere_audit"]
            self.assertEqual((meta["rows"], meta["unparsed"]), (18, 0))
            area = body["workbook_data"]["virt_backup"]
            self.assertIs(area["vsphere"]["default_admin_group"], True)
            self.assertEqual(self.grade()["metric_scores"]["vs_a2"], 5)

            banner = "NOT A CIS ASSESSMENT\nHost\tLockdownMode\nesx1.test.invalid\tlockdownDisabled\n"
            response = self.upload("vsphere_baseline", banner, encoding="utf-16")
            self.assertEqual(response.status_code, 200, response.content)
            area = response.json()["workbook_data"]["virt_backup"]
            self.assertEqual(area["coverage"]["esxi_cis_status"], "Snapshot only")
            self.assertEqual(self.grade()["score"], 5.0)

    def test_the_card_is_built_for_the_project_page_and_names_no_missing_upload(self):
        with registered(*vb.DEFINITIONS):
            cards = option_cards.build_option_cards(self.project)
            self.assertEqual(option_cards.missing_required_uploads(self.project), [])
        text = json.dumps(cards)
        self.assertIn(vb.OPTION_ID, text)
        self.assertIn("Never record backup encryption passwords, stored credentials or keys here.", text)
        self.assertIn("host configuration snapshot; not a CIS assessment", text)

    def test_platform_review_files_are_refused_on_an_express(self):
        express = ca_project(depth="express")
        url = reverse("rolodex:project_workbook_data_update", kwargs={"pk": express.pk})
        with registered(*vb.DEFINITIONS):
            self.assertEqual(self.upload("vsphere_audit", vsphere_audit(), url=url).status_code, 400)
            hyperv = hyperv_audit({"hv1.test.invalid": {}})
            self.assertEqual(self.upload("hyperv_audit", hyperv, url=url).status_code, 400)
            self.assertEqual(self.upload("inventory", inventory(asset()), url=url).status_code, 200)

    def test_typed_backup_outcomes_are_saved_scored_and_overridden_from_the_card(self):
        with registered(*vb.DEFINITIONS):
            response = self.save(
                {
                    "backup": {
                        "product_family": "Other",
                        "bk_02_outcome": "Does not meet",
                        "bk_03_outcome": "Does not meet",
                    }
                }
            )
            self.assertEqual(response.status_code, 200, response.content)
            grade = self.grade()
            self.assertEqual((grade["metric_scores"]["bk_02"], grade["metric_scores"]["bk_03"]), (6, 5))
            self.assertEqual(grade["score"], 6.0)

            response = self.save(
                {"bk_02_score_override": 4, "bk_02_score_override_note": "Tape copy confirmed on site"}
            )
            self.assertEqual(response.status_code, 200, response.content)
            area = response.json()["workbook_data"]["virt_backup"]
            self.assertEqual(area["bk_02_score_override_by"], self.user.username)
            self.assertEqual(area["backup"]["bk_02_outcome"], "Does not meet")
            grade = self.grade()
            self.assertEqual(grade["metric_scores"]["bk_02"], 4)
            self.assertEqual(grade["score"], 5.0)
