"""The Internal option "Virtualization & Backup" (``internal.virt_backup``).

``Virt_Backup_Internal_Scoring_Spec.md`` is the contract. The option is made
of five blocks, each a nested mapping in ``workbook_data["virt_backup"]``:

``mgmt_plane``  block A: the Nexpose management-plane review (three CSV files)
``vsphere``     block B: ``vsphere_audit.ps1`` (up to four files)
``hyperv``      block C: ``hyperv_audit.ps1`` (up to three files)
``backup``      block D: backup resilience controls BK-01 to BK-16 (typed)
``coverage``    block E: benchmark coverage and engagement records (typed, not scored)

Any block can be supplied alone. Every scored item of every block is on the
1 to 6 scale and they are aggregated together; an item that was not assessed
never scores 1. The rule tables and the CAP entries are in
:mod:`ghostwriter.rolodex.scoring.virt_backup_rules`.

Raw rows stay in ``data_artifacts["virt_backup"][<upload key>]``. Host names,
principals and detail text are never copied into the workbook values, an
explanation or a CAP entry: only counts and statuses are.
"""

from __future__ import annotations

from collections import OrderedDict
from typing import Any, Dict, List, Mapping, Optional, Set, Tuple

from ghostwriter.rolodex.option_uploads import OPTION_UPLOAD_FILES_KEY, upload_present, upload_rows
from ghostwriter.rolodex.scoring import virt_backup_rules as rules
from ghostwriter.rolodex.scoring.common import as_int, finalize, norm
from ghostwriter.rolodex.scoring.context import option_flag
from ghostwriter.rolodex.scoring.overrides import score_override
from ghostwriter.rolodex.scoring.types import OptionDefinition, OptionScore, UploadSpec
from ghostwriter.rolodex.scoring.virt_backup_rules import (
    ESXI_UNSUPPORTED_RELEASES,
    VIRT_BACKUP_CAP_ISSUES,
    VIRT_BACKUP_CAP_ITEMS,
)

__all__ = [
    "DEFINITIONS",
    "ESXI_UNSUPPORTED_RELEASES",
    "VIRT_BACKUP_CAP_ISSUES",
    "VIRT_BACKUP_CAP_ITEMS",
    "cap",
    "derive",
    "effective_outcome",
    "late_derive",
    "score",
]

AREA = "internal"
OPTION = "virt_backup"
OPTION_ID = f"{AREA}.{OPTION}"
WORKBOOK_KEY = "virt_backup"
ARTIFACT_KEY = "virt_backup"
LABEL = "Virtualization & Backup"
PLATFORM_REVIEW_FLAG = "platform_review"

BLOCK_MGMT = "mgmt_plane"
BLOCK_VSPHERE = "vsphere"
BLOCK_HYPERV = "hyperv"
BLOCK_BACKUP = "backup"
BLOCK_COVERAGE = "coverage"
QUESTIONNAIRE_BASE_PATH = f"{BLOCK_BACKUP}.questionnaire.answers"

# On a Comprehensive the assessor sets each outcome from the evidence, so a
# "Meets" that is still only the client's answer (no note, no evidence date)
# is not scored 1. On an Express a client-stated "Meets" scores 1.
CLIENT_MEETS_NEEDS_EVIDENCE_AT_COMPREHENSIVE = True

YES = "Yes"
NO = "No"


# ---------------------------------------------------------------------------
# Uploads
# ---------------------------------------------------------------------------


def _upload(
    key: str, label: str, required: Tuple[str, ...], optional: Tuple[str, ...] = (), **extra: Any
) -> UploadSpec:
    return UploadSpec(
        key=key,
        label=label,
        artifact_key=ARTIFACT_KEY,
        artifact_subkey=key,
        required_headers=required,
        optional_headers=optional,
        **extra,
    )


def _platform_upload(
    key: str, label: str, required: Tuple[str, ...], optional: Tuple[str, ...] = (), **extra: Any
) -> UploadSpec:
    """A file of the Comprehensive platform review (blocks B and C)."""

    return _upload(key, label, required, optional, comprehensive_only=True, flag=PLATFORM_REVIEW_FLAG, **extra)


INVENTORY = _upload(
    "inventory",
    "Management-plane inventory",
    (
        "IP",
        "Roles",
        "Confidence",
        "DomainJoined",
        "KEVCount",
        "ExploitableCount",
        "CriticalCount",
        "Obsolete",
        "ScannerZone",
    ),
    ("Hostname", "Product", "MatchedOn", "OS", "OpenMgmtServices"),
    file_hint="<site>_MgmtPlane-Inventory.csv",
    help_text="Required for block A. One row per classified asset.",
)
EXPOSURE = _upload(
    "exposure",
    "Management-plane exposure",
    ("IP", "Reason"),
    ("Hostname", "Roles", "Port", "Protocol", "Service", "ScannerZone"),
    file_hint="<site>_MgmtPlane-Exposure.csv",
    help_text="One row per exposed service per reason.",
)
VULNS = _upload(
    "vulns",
    "Management-plane vulnerabilities",
    ("IP", "KEV", "KEVRansomwareUse"),
    (
        "Hostname",
        "Roles",
        "Product",
        "VulnID",
        "Title",
        "CVEs",
        "Severity",
        "CVSS",
        "KEVDateAdded",
        "Exploits",
        "MalwareKits",
        "Obsolete",
    ),
    file_hint="<site>_MgmtPlane-Vulns.csv",
    help_text="One row per asset per vulnerability.",
)
VSPHERE_AUDIT = _platform_upload(
    "vsphere_audit",
    "vSphere results",
    ("Check", "Status"),
    ("Details", "Source"),
    fmt="quoted-tsv",
    file_hint="<server>_vSphere_Audit.csv",
    help_text="Required for block B. One row per check.",
)
VSPHERE_HOSTS = _platform_upload(
    "vsphere_hosts",
    "ESXi host Active Directory settings",
    ("Host", "Version", "Domain", "esxAdminsGroup"),
    ("Build", "MembershipStatus", "esxAdminsGroupAutoAdd", "authValidateInterval"),
    file_hint="<server>_vSphere_Host-AD-Settings.csv",
)
VSPHERE_PERMISSIONS = _platform_upload(
    "vsphere_permissions",
    "vCenter Administrator role assignments",
    ("Principal", "Domain"),
    ("IsGroup", "Role", "Entity", "EntityType", "Propagate"),
    file_hint="<server>_vSphere_Admin-Permissions.csv",
)
VSPHERE_BASELINE = _platform_upload(
    "vsphere_baseline",
    f"ESXi host baseline ({rules.BASELINE_LABEL})",
    ("Host",),
    (
        "LockdownMode",
        "SSHRunning",
        "SSHPolicy",
        "ShellRunning",
        "ShellPolicy",
        "SyslogTarget",
        "NTPServers",
        "NTPRunning",
    ),
    file_hint="<server>_vSphere_Host-Baseline.csv",
    skip_line_prefixes=(rules.BASELINE_BANNER, f'"{rules.BASELINE_BANNER}'),
    help_text=f"Stored for the analyst and never scored: {rules.BASELINE_LABEL}.",
)
HYPERV_AUDIT = _platform_upload(
    "hyperv_audit",
    "Hyper-V results",
    ("Host", "ID", "Status"),
    ("Check", "Details", "Source"),
    file_hint="<label>_HyperV_Audit.csv",
    help_text="Required for block C. One row per host per check.",
)
HYPERV_HOSTS = _platform_upload(
    "hyperv_hosts",
    "Hyper-V hosts attempted",
    ("Host",),
    ("Reachable", "HyperVModule", "OS", "InstallationType", "Domain", "Clustered", "VMCount"),
    file_hint="<label>_HyperV_Hosts.csv",
)
HYPERV_VMS = _platform_upload(
    "hyperv_vms",
    "Hyper-V virtual machines",
    ("Host", "VM", "Generation", "SecureBoot"),
    (
        "State",
        "TpmEnabled",
        "Shielded",
        "EncryptMigrationTraffic",
        "NestedVirtualization",
        "AssignableDevices",
    ),
    file_hint="<label>_HyperV_VMs.csv",
)

UPLOADS: Tuple[UploadSpec, ...] = (
    INVENTORY,
    EXPOSURE,
    VULNS,
    VSPHERE_AUDIT,
    VSPHERE_HOSTS,
    VSPHERE_PERMISSIONS,
    VSPHERE_BASELINE,
    HYPERV_AUDIT,
    HYPERV_HOSTS,
    HYPERV_VMS,
)


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _text(value: Any) -> str:
    if value is None or isinstance(value, (bool, dict, list, tuple)):
        return ""
    return str(value).strip()


def _yes_no(flag: bool) -> str:
    return YES if flag else NO


def _count(value: Any) -> int:
    return as_int(value, 0)


def _plural(count: int, one: str, many: Optional[str] = None) -> str:
    return f"{count} {one if count == 1 else (many or one + 's')}"


def _blank(value: Any) -> bool:
    """True when ``value`` holds nothing an analyst or a client entered."""

    if value is None or value is False or value == "":
        return True
    if isinstance(value, Mapping):
        return all(_blank(item) for item in value.values())
    if isinstance(value, (list, tuple)):
        return all(_blank(item) for item in value)
    return False


def _plain(value: Any) -> Any:
    """Return nested mappings and lists as plain ones, so two answer sets compare by content."""

    if isinstance(value, Mapping):
        return {str(key): _plain(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(item) for item in value]
    return value


def _platform_review_in_scope(context: Mapping[str, Any]) -> bool:
    """Blocks B and C belong to a Comprehensive whose scope holds the platform review."""

    if not context.get("is_ca_model"):
        return True
    return not context.get("is_express") and bool(option_flag(context, OPTION_ID, PLATFORM_REVIEW_FLAG))


def _unparsed_in_file(artifacts: Any, spec: UploadSpec) -> int:
    """Return how many rows the upload path could not read whole, as it recorded them."""

    files = _mapping(_mapping(artifacts).get(OPTION_UPLOAD_FILES_KEY))
    meta = _mapping(_mapping(files.get(OPTION_ID)).get(spec.key))
    return _count(meta.get("unparsed"))


def _questionnaire_module() -> Any:
    """Return the backup questionnaire module, or ``None`` while it is not there."""

    try:
        from ghostwriter.rolodex import backup_questionnaire
    except ImportError:
        return None
    return backup_questionnaire


# ---------------------------------------------------------------------------
# Block A: management plane
# ---------------------------------------------------------------------------

SIGN_OFF_FIELDS = ("signed_off", "signed_off_by", "signed_off_date")
_MGMT_DERIVED_FIELDS = (
    "assets_classified",
    "assets_low_confidence",
    "hypervisors",
    "virt_mgmt",
    "backup",
    "backup_storage",
    "storage",
    "out_of_band",
    "scanner_zone",
    "domain_join_checked",
    "backup_domain_joined",
    "backup_not_domain_joined",
    "virt_mgmt_domain_joined",
    "vulns_checked",
    "kev_checked",
    "kev_assets",
    "kev_ransomware_assets",
    "obsolete_assets",
    "obsolete_core_assets",
    "exploitable_assets",
    "critical_assets",
    "exposure_checked",
    "exposure_rows",
    "exposed_assets",
    "exposure_max_score",
    "unrecognised_rows",
)
_JOINED_WORDS = ("", "yes", "no", "unknown", "notchecked")
_SCANNER_ZONE_MAX = 200


def _read_inventory_row(row: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
    """Return an inventory row's values, or ``None`` when one is outside the documented set."""

    confidence = norm(row.get("Confidence"))
    roles = [rules.MGMT_ROLE_WORDS.get(norm(role)) for role in rules.split_list(row.get("Roles"))]
    joined = norm(row.get("DomainJoined"))
    obsolete = norm(row.get("Obsolete"))
    if confidence not in rules.MGMT_CONFIDENCE_WORDS or not roles or None in roles:
        return None
    if joined not in _JOINED_WORDS or obsolete not in ("", "yes", "no"):
        return None
    counts: Dict[str, Optional[int]] = {}
    for column, allow_not_checked in (("KEVCount", True), ("ExploitableCount", False), ("CriticalCount", False)):
        word = norm(row.get(column))
        number = rules.whole_number(row.get(column))
        if number is None and word and not (allow_not_checked and word == "notchecked"):
            return None
        counts[column] = number
    return {
        "confident": confidence in rules.MGMT_CONFIDENT,
        "roles": set(roles),
        "joined": joined,
        "obsolete": obsolete,
        "kev": counts["KEVCount"],
        "exploitable": counts["ExploitableCount"],
        "critical": counts["CriticalCount"],
    }


def _sign_off_given(block: Mapping[str, Any]) -> bool:
    return (
        block.get("signed_off") is True
        and bool(_text(block.get("signed_off_by")))
        and bool(_text(block.get("signed_off_date")))
    )


def _derive_mgmt_plane(block: Mapping[str, Any], artifacts: Any) -> Dict[str, Any]:
    """Block A's workbook metrics (Layers 1-2 spec, section 5.3) beside the typed sign-off."""

    out: Dict[str, Any] = {field: block.get(field) for field in SIGN_OFF_FIELDS}
    out.update({field: None for field in _MGMT_DERIVED_FIELDS})
    inventory_present = upload_present(artifacts, INVENTORY)
    exposure_present = upload_present(artifacts, EXPOSURE)
    vulns_present = upload_present(artifacts, VULNS)
    out["inventory_uploaded"] = _yes_no(inventory_present)
    out["sign_off_given"] = _yes_no(inventory_present and _sign_off_given(block))
    warnings: List[str] = []
    out["warnings"] = warnings
    if not inventory_present:
        if exposure_present or vulns_present:
            warnings.append("The inventory file is required for block A: upload it to have this block assessed.")
        return out

    rows = upload_rows(artifacts, INVENTORY)
    unrecognised = 0
    read: List[Dict[str, Any]] = []
    for row in rows:
        values = _read_inventory_row(row)
        if values is None:
            unrecognised += 1
        else:
            read.append(values)
    confident = [values for values in read if values["confident"]]

    out["assets_classified"] = len(rows)
    out["assets_low_confidence"] = sum(1 for row in rows if norm(row.get("Confidence")) == "low")
    for role, field in rules.MGMT_ROLES.items():
        out[field] = sum(1 for values in confident if role in values["roles"])
    out["scanner_zone"] = (_text(rows[0].get("ScannerZone"))[:_SCANNER_ZONE_MAX] or None) if rows else None

    join_checked = any(values["joined"] in ("yes", "no") for values in read)
    out["domain_join_checked"] = _yes_no(join_checked)
    if join_checked:
        backups = [values for values in confident if "Backup" in values["roles"]]
        out["backup_domain_joined"] = sum(1 for values in backups if values["joined"] == "yes")
        out["backup_not_domain_joined"] = sum(1 for values in backups if values["joined"] == "no")
        out["virt_mgmt_domain_joined"] = sum(
            1 for values in confident if "VirtMgmt" in values["roles"] and values["joined"] == "yes"
        )

    kev_checked = any(values["kev"] is not None for values in read)
    out["kev_checked"] = _yes_no(kev_checked)
    if kev_checked:
        out["kev_assets"] = sum(1 for values in confident if (values["kev"] or 0) > 0)

    vulns_checked = vulns_present or any(values["critical"] is not None for values in read)
    out["vulns_checked"] = _yes_no(vulns_checked)
    if vulns_checked:
        out["exploitable_assets"] = sum(1 for values in confident if (values["exploitable"] or 0) > 0)
        out["critical_assets"] = sum(1 for values in confident if (values["critical"] or 0) > 0)
    # An explicit Yes or No in Obsolete shows the step ran, whatever the counts say.
    if vulns_checked or any(values["obsolete"] for values in read):
        obsolete = [values for values in confident if values["obsolete"] == "yes"]
        out["obsolete_assets"] = len(obsolete)
        out["obsolete_core_assets"] = sum(1 for values in obsolete if values["roles"] - {"OutOfBand"})

    if vulns_present:
        ransomware: Set[str] = set()
        for row in upload_rows(artifacts, VULNS):
            kev = norm(row.get("KEV"))
            use = norm(row.get("KEVRansomwareUse"))
            severity = norm(row.get("Severity"))
            if (
                kev not in ("yes", "no", "notchecked")
                or use not in ("", "known", "unknown", "notchecked")
                or severity not in ("", "critical", "severe", "moderate")
                or norm(row.get("Obsolete")) not in ("", "yes", "no")
            ):
                unrecognised += 1
                continue
            if kev == "yes" and use == "known" and _text(row.get("IP")):
                ransomware.add(_text(row.get("IP")))
        out["kev_ransomware_assets"] = len(ransomware)

    out["exposure_checked"] = _yes_no(exposure_present)
    if exposure_present:
        exposure_rows = upload_rows(artifacts, EXPOSURE)
        row_scores: List[int] = []
        for row in exposure_rows:
            row_score = rules.MGMT_EXPOSURE_SCORES.get(norm(row.get("Reason")))
            if row_score is None:
                unrecognised += 1
            else:
                row_scores.append(row_score)
        out["exposure_rows"] = len(exposure_rows)
        out["exposed_assets"] = len({_text(row.get("IP")) for row in exposure_rows if _text(row.get("IP"))})
        out["exposure_max_score"] = max(row_scores) if row_scores else None
    out["unrecognised_rows"] = unrecognised

    warnings.append(rules.ASSISTED_REVIEW_NOTE)
    if out["sign_off_given"] != YES:
        warnings.append(
            "Block A is not scored until the assessor signs it off: tick the box and give a name and a date."
        )
    if not rows:
        warnings.append(rules.NO_SYSTEMS_NOTE)
    if out["assets_low_confidence"]:
        warnings.append(
            f"{_plural(out['assets_low_confidence'], 'asset')} matched at low confidence and "
            f"{'is' if out['assets_low_confidence'] == 1 else 'are'} not scored; review before relying on them."
        )
    if unrecognised:
        warnings.append(
            f"{_plural(unrecognised, 'row')} held a value outside the documented set and "
            f"{'was' if unrecognised == 1 else 'were'} left out of scoring."
        )
    not_run = [
        label
        for field, label in (
            ("domain_join_checked", "the domain-joined lookup"),
            ("kev_checked", "the known exploited vulnerability check"),
            ("vulns_checked", "the vulnerability review"),
            ("exposure_checked", "the exposure review"),
        )
        if out[field] == NO
    ]
    if not_run:
        warnings.append("Not run, so not assessed: " + ", ".join(not_run) + ".")
    return out


def _score_mgmt_plane(block: Mapping[str, Any], scores: Dict[str, Optional[int]], notes: Dict[str, str]) -> None:
    """Block A's five sub-metrics (Layers 1-2 spec 6.2; Internal spec 9.2)."""

    if block.get("inventory_uploaded") != YES:
        return
    if block.get("sign_off_given") != YES:
        for key in rules.MGMT_METRIC_KEYS:
            notes[key] = "Not scored until the assessor signs off the management-plane review."
        return

    if block.get("kev_checked") == YES:
        kev = _count(block.get("kev_assets"))
        ransomware = _count(block.get("kev_ransomware_assets"))
        if ransomware >= 1 or kev >= 3:
            scores["mgmt_known_exploited"] = 6
        elif kev >= 1:
            scores["mgmt_known_exploited"] = 5
        else:
            scores["mgmt_known_exploited"] = 1
        notes["mgmt_known_exploited"] = (
            f"{_plural(kev, 'management-plane system')} with a known exploited vulnerability; "
            f"{ransomware} with one used by ransomware."
        )
    else:
        notes["mgmt_known_exploited"] = "The known exploited vulnerability check was not run."

    if block.get("obsolete_assets") is not None:
        obsolete = _count(block.get("obsolete_assets"))
        core = _count(block.get("obsolete_core_assets"))
        scores["mgmt_obsolete"] = 5 if core >= 1 else (4 if obsolete >= 1 else 1)
        notes["mgmt_obsolete"] = (
            f"{_plural(obsolete, 'system')} on unsupported software, {core} of them other than an "
            "out-of-band controller."
        )
    else:
        notes["mgmt_obsolete"] = "The vulnerability review was not run."

    if block.get("vulns_checked") == YES:
        exploitable = _count(block.get("exploitable_assets"))
        critical = _count(block.get("critical_assets"))
        if exploitable >= 3:
            scores["mgmt_exploitable"] = 5
        elif exploitable >= 1:
            scores["mgmt_exploitable"] = 4
        elif critical >= 1:
            scores["mgmt_exploitable"] = 3
        else:
            scores["mgmt_exploitable"] = 1
        notes["mgmt_exploitable"] = (
            f"{_plural(exploitable, 'system')} with an exploitable vulnerability and {critical} with a critical one."
        )
    else:
        notes["mgmt_exploitable"] = "The vulnerability review was not run."

    if block.get("domain_join_checked") == YES:
        joined = _count(block.get("virt_mgmt_domain_joined"))
        scores["mgmt_domain_joined"] = 3 if joined >= 1 else 1
        notes["mgmt_domain_joined"] = (
            f"{_plural(joined, 'virtualization management server')} joined to the production domain; "
            "a backup server is scored once, as BK-08."
        )
    else:
        notes["mgmt_domain_joined"] = "The domain-joined lookup was not run."

    if block.get("exposure_checked") == YES:
        exposure_rows = _count(block.get("exposure_rows"))
        highest = block.get("exposure_max_score")
        if exposure_rows == 0:
            scores["mgmt_exposure"] = 1
            notes["mgmt_exposure"] = "No management or data-path interface was reachable from the scanner zone."
        elif isinstance(highest, int) and not isinstance(highest, bool):
            scores["mgmt_exposure"] = highest
            notes["mgmt_exposure"] = (
                f"{_plural(exposure_rows, 'exposed service')} on "
                f"{_plural(_count(block.get('exposed_assets')), 'system')}; the most serious reason scores {highest}. "
                "Read it against the scanner zone."
            )
        else:
            notes["mgmt_exposure"] = "No exposure row gave a reason from the documented list."
    else:
        notes["mgmt_exposure"] = "The exposure review was not run."


# ---------------------------------------------------------------------------
# Block B: vSphere
# ---------------------------------------------------------------------------

_VSPHERE_DERIVED_FIELDS = (
    "vsphere_mode",
    "vsphere_preview",
    "vsphere_not_compliant",
    "vsphere_unknown",
    "vsphere_manual",
    "vsphere_unparsed_rows",
    "vsphere_unrecognised_rows",
    "esxi_hosts",
    "esxi_hosts_joined",
    "esxi_hosts_unread",
    "esxi_hosts_unfixed",
    "esxi_hosts_unsupported",
    "esxi_versions_read",
    "vc_admin_assignments",
    "vc_ad_admin_principals",
    "vc_broad_principals",
    "vc_ad_wide_principals",
    "baseline_hosts",
    "baseline_label",
)


def _host_joined(row: Mapping[str, Any]) -> bool:
    return norm(row.get("Domain")) not in ("", "unknown")


def _derive_vsphere(artifacts: Any, in_scope: bool) -> Dict[str, Any]:
    """Block B's workbook metrics (spec 9.6) and each check's status."""

    out: Dict[str, Any] = {field: None for field in _VSPHERE_DERIVED_FIELDS}
    audit_present = in_scope and upload_present(artifacts, VSPHERE_AUDIT)
    hosts_present = in_scope and upload_present(artifacts, VSPHERE_HOSTS)
    permissions_present = in_scope and upload_present(artifacts, VSPHERE_PERMISSIONS)
    baseline_present = in_scope and upload_present(artifacts, VSPHERE_BASELINE)
    out["vsphere_uploaded"] = _yes_no(audit_present)
    out["hosts_uploaded"] = _yes_no(hosts_present)
    out["permissions_uploaded"] = _yes_no(permissions_present)
    out["baseline_uploaded"] = _yes_no(baseline_present)
    out["default_admin_group"] = False
    status: Dict[str, str] = OrderedDict()
    checks: List[Dict[str, Any]] = []
    warnings: List[str] = []
    out["status"] = status
    out["checks"] = checks
    out["warnings"] = warnings

    if audit_present:
        counts = {rules.STATUS_NOT_COMPLIANT: 0, rules.STATUS_UNKNOWN: 0, rules.STATUS_MANUAL: 0}
        unparsed = 0
        unrecognised = 0
        preview = False
        preview_words = norm(rules.PREVIEW_TEXT)
        for row in upload_rows(artifacts, VSPHERE_AUDIT):
            tokens = _text(row.get("Check")).split()
            check_id = tokens[0].upper() if tokens else ""
            row_status = rules.canonical_status(row.get("Status"))
            if row.get("_unparsed"):
                # The ID and status are kept; whatever was read of the details is not used.
                unparsed += 1
            elif preview_words in norm(row.get("Details")) or preview_words in norm(row.get("Source")):
                preview = True
            if check_id not in rules.VSPHERE_CHECKS or row_status is None:
                unrecognised += 1
                continue
            if row_status in counts:
                counts[row_status] += 1
            key = rules.item_key(check_id)
            status[key] = rules.stronger_status(status.get(key), row_status) or row_status
        vcenter = [value for key, value in status.items() if key.startswith("vc_")]
        out["vsphere_mode"] = (
            "standalone" if vcenter and all(value == rules.STATUS_NA for value in vcenter) else "vcenter"
        )
        out["vsphere_preview"] = _yes_no(preview)
        out["vsphere_not_compliant"] = counts[rules.STATUS_NOT_COMPLIANT]
        out["vsphere_unknown"] = counts[rules.STATUS_UNKNOWN]
        out["vsphere_manual"] = counts[rules.STATUS_MANUAL]
        out["vsphere_unparsed_rows"] = max(unparsed, _unparsed_in_file(artifacts, VSPHERE_AUDIT))
        out["vsphere_unrecognised_rows"] = unrecognised
        for check_id, (title, _score) in rules.VSPHERE_CHECKS.items():
            key = rules.item_key(check_id)
            if key in status:
                checks.append({"id": check_id, "check": title, "status": status[key]})

    joined_default_group = False
    if hosts_present:
        host_rows = upload_rows(artifacts, VSPHERE_HOSTS)
        versions = [rules.parse_version(row.get("Version")) for row in host_rows]
        out["esxi_hosts"] = len(host_rows)
        out["esxi_hosts_joined"] = sum(1 for row in host_rows if _host_joined(row))
        out["esxi_hosts_unread"] = sum(1 for row in host_rows if norm(row.get("esxAdminsGroup")) == "unknown")
        out["esxi_versions_read"] = sum(1 for version in versions if version is not None)
        out["esxi_hosts_unfixed"] = sum(
            1 for version in versions if version is not None and version < rules.ESXI_FIXED_RELEASE
        )
        out["esxi_hosts_unsupported"] = sum(1 for version in versions if rules.release_unsupported(version))
        joined_default_group = any(
            _host_joined(row) and norm(row.get("esxAdminsGroup")) == norm(rules.DEFAULT_ESX_ADMIN_GROUP)
            for row in host_rows
        )
    # VS-A2 is Not-Compliant only when a host joined to Active Directory uses the default group.
    out["default_admin_group"] = bool(
        status.get("vs_a2") == rules.STATUS_NOT_COMPLIANT or joined_default_group
    )

    if permissions_present:
        permission_rows = upload_rows(artifacts, VSPHERE_PERMISSIONS)
        principals = {
            _text(row.get("Principal")).lower(): row for row in permission_rows if _text(row.get("Principal"))
        }
        out["vc_admin_assignments"] = len(permission_rows)
        out["vc_ad_admin_principals"] = sum(
            1 for row in principals.values() if norm(row.get("Domain")) != norm(rules.SSO_DEFAULT_DOMAIN)
        )
        out["vc_broad_principals"] = sum(1 for name in principals if rules.VC_03_BROAD_RE.search(name))
        out["vc_ad_wide_principals"] = sum(1 for name in principals if rules.VC_03_AD_WIDE_RE.search(name))

    if baseline_present:
        out["baseline_hosts"] = len(upload_rows(artifacts, VSPHERE_BASELINE))
        out["baseline_label"] = rules.BASELINE_LABEL
        warnings.append(
            f"The ESXi host baseline file is a {rules.BASELINE_LABEL}. It is stored for the analyst and is not scored."
        )

    if audit_present:
        if out["vsphere_mode"] == "standalone":
            warnings.append("Standalone run against ESXi hosts: no vCenter check was assessed.")
        if out["vsphere_preview"] == YES:
            warnings.append(
                "The results file is from a -Preview run: about half the checks are missing and are not assessed."
            )
        if out["vsphere_unparsed_rows"]:
            warnings.append(
                f"{_plural(out['vsphere_unparsed_rows'], 'row')} of the results file could not be read whole; "
                "the check and status were kept where they could be read and the details dropped."
            )
        if out["vsphere_unknown"]:
            warnings.append(
                f"{_plural(out['vsphere_unknown'], 'check')} reported Unknown. {rules.APPLIANCE_UNKNOWN_HINT}"
            )
        if out["vsphere_manual"]:
            warnings.append(
                f"{_plural(out['vsphere_manual'], 'check')} reported Manual: evidence the analyst still has to collect."
            )
    elif hosts_present or permissions_present:
        warnings.append("The vSphere results file is required for block B: upload it to have the checks assessed.")
    if out["esxi_hosts_unread"]:
        warnings.append(f"{_plural(out['esxi_hosts_unread'], 'ESXi host')} could not be read.")
    return out


def _score_checks(
    checks: Mapping[str, Tuple[str, Optional[int]]],
    status: Mapping[str, Any],
    scores: Dict[str, Optional[int]],
    notes: Dict[str, str],
    not_scored: List[str],
) -> None:
    """Apply the status table of spec 9.1 to the scored checks of a block."""

    for check_id, (_title, rule_score) in checks.items():
        if rule_score is None:
            continue
        key = rules.item_key(check_id)
        value = status.get(key)
        if value == rules.STATUS_COMPLIANT:
            scores[key] = 1
            notes[key] = f"{check_id} is Compliant."
        elif value == rules.STATUS_NOT_COMPLIANT:
            scores[key] = rule_score
            notes[key] = f"{check_id} is Not-Compliant."
        elif value == rules.STATUS_INFO:
            not_scored.append(key)
            notes[key] = f"{check_id} is reported for information and is not scored."
        elif value:
            notes[key] = f"{check_id} reads {value}: not assessed."


def _score_vsphere(
    block: Mapping[str, Any],
    scores: Dict[str, Optional[int]],
    notes: Dict[str, str],
    not_scored: List[str],
) -> None:
    """Block B (spec 9.3): the check table, the two special scores, the combination rule and ``vs_eol``."""

    status = _mapping(block.get("status"))
    _score_checks(rules.VSPHERE_CHECKS, status, scores, notes, not_scored)
    failing = {key for key, value in status.items() if value == rules.STATUS_NOT_COMPLIANT}

    if "vs_a5" in failing:
        hosts = _count(block.get("esxi_hosts"))
        if block.get("hosts_uploaded") == YES and hosts > 0 and _count(block.get("esxi_hosts_joined")) == 0:
            scores["vs_a5"] = rules.VS_A5_NO_JOINED_HOST_SCORE
            notes["vs_a5"] = "VS-A5 is Not-Compliant and no ESXi host is joined to Active Directory."
        elif block.get("hosts_uploaded") == YES and hosts > 0:
            notes["vs_a5"] = (
                f"VS-A5 is Not-Compliant and {_plural(_count(block.get('esxi_hosts_joined')), 'ESXi host')} "
                "joined to Active Directory."
            )
        else:
            notes["vs_a5"] = "VS-A5 is Not-Compliant; without the host settings file a joined host is assumed."

    if "vc_03" in failing:
        if block.get("permissions_uploaded") != YES:
            scores["vc_03"] = rules.VC_03_AD_WIDE_SCORE
            notes["vc_03"] = "VC-03 is Not-Compliant; the permissions file was not uploaded."
        elif _count(block.get("vc_broad_principals")) > 0:
            scores["vc_03"] = rules.VC_03_BROAD_SCORE
            notes["vc_03"] = (
                f"VC-03 is Not-Compliant: {_plural(_count(block.get('vc_broad_principals')), 'broad group')} "
                "that every domain account belongs to holds the Administrator role."
            )
        else:
            scores["vc_03"] = rules.VC_03_AD_WIDE_SCORE
            notes["vc_03"] = (
                f"VC-03 is Not-Compliant: {_plural(_count(block.get('vc_ad_wide_principals')), 'AD-wide group')} "
                "holds the Administrator role."
            )

    if {"vs_a2", "vs_a3", "vs_a5"} <= failing:
        scores["vs_a3"] = rules.VS_A3_COMBINED_SCORE
        notes["vs_a3"] = (
            "VS-A2, VS-A3 and VS-A5 are all Not-Compliant: the complete host-side condition for CVE-2024-37085."
        )

    if block.get("hosts_uploaded") == YES:
        unsupported = _count(block.get("esxi_hosts_unsupported"))
        if unsupported > 0:
            scores[rules.VS_EOL_KEY] = rules.VS_EOL_SCORE
            notes[rules.VS_EOL_KEY] = f"{_plural(unsupported, 'ESXi host')} on a release past vendor support."
        elif _count(block.get("esxi_versions_read")) > 0:
            scores[rules.VS_EOL_KEY] = 1
            notes[rules.VS_EOL_KEY] = "No ESXi host is on a release past vendor support."
        else:
            notes[rules.VS_EOL_KEY] = "No ESXi host version could be read."
    elif block.get("vsphere_uploaded") == YES:
        notes[rules.VS_EOL_KEY] = "The host settings file was not uploaded."


# ---------------------------------------------------------------------------
# Block C: Hyper-V
# ---------------------------------------------------------------------------

_HYPERV_DERIVED_FIELDS = (
    "hyperv_hosts_attempted",
    "hyperv_hosts_assessed",
    "hyperv_hosts_unreachable",
    "hyperv_hosts_no_module",
    "hyperv_not_compliant_hosts",
    "hyperv_unknown",
    "hyperv_manual",
    "hyperv_unrecognised_rows",
    "hyperv_vms",
    "hyperv_vms_gen1",
    "hyperv_vms_secureboot_off",
)
_HYPERV_HOST_FIELDS = tuple(f"{rules.item_key(check_id)}_hosts" for check_id in rules.HYPERV_CHECKS)
_HYPERV_DETAIL_FIELDS = tuple(field for _words, _score, field in rules.HYPERV_DETAIL_RULES.values())


def _derive_hyperv(artifacts: Any, in_scope: bool) -> Dict[str, Any]:
    """Block C's workbook metrics (spec 9.6): each check per host, the highest across hosts."""

    out: Dict[str, Any] = {
        field: None for field in _HYPERV_DERIVED_FIELDS + _HYPERV_HOST_FIELDS + _HYPERV_DETAIL_FIELDS
    }
    audit_present = in_scope and upload_present(artifacts, HYPERV_AUDIT)
    hosts_present = in_scope and upload_present(artifacts, HYPERV_HOSTS)
    vms_present = in_scope and upload_present(artifacts, HYPERV_VMS)
    out["hyperv_uploaded"] = _yes_no(audit_present)
    status: Dict[str, str] = OrderedDict()
    checks: List[Dict[str, Any]] = []
    warnings: List[str] = []
    out["status"] = status
    out["checks"] = checks
    out["warnings"] = warnings

    if hosts_present:
        out["hyperv_hosts_attempted"] = len(upload_rows(artifacts, HYPERV_HOSTS))
    if vms_present:
        vm_rows = upload_rows(artifacts, HYPERV_VMS)
        out["hyperv_vms"] = len(vm_rows)
        out["hyperv_vms_gen1"] = sum(1 for row in vm_rows if norm(row.get("Generation")) == "1")
        out["hyperv_vms_secureboot_off"] = sum(1 for row in vm_rows if norm(row.get("SecureBoot")) == "off")
    if not audit_present:
        if hosts_present or vms_present:
            warnings.append("The Hyper-V results file is required for block C: upload it to have the checks assessed.")
        return out

    hosts: Set[str] = set()
    unreachable: Set[str] = set()
    no_module: Set[str] = set()
    failing: Dict[str, Set[str]] = {rules.item_key(check_id): set() for check_id in rules.HYPERV_CHECKS}
    detail_hosts: Dict[str, Set[str]] = {key: set() for key in rules.HYPERV_DETAIL_RULES}
    unknown = manual = unrecognised = 0
    for row in upload_rows(artifacts, HYPERV_AUDIT):
        host = _text(row.get("Host")).lower()
        check_id = _text(row.get("ID")).upper()
        if not host:
            unrecognised += 1
            continue
        hosts.add(host)
        if check_id == rules.HV_UNREACHABLE_ID.upper():
            unreachable.add(host)
            continue
        if check_id == rules.HV_NO_MODULE_ID.upper():
            no_module.add(host)
            continue
        row_status = rules.canonical_status(row.get("Status"))
        if check_id not in rules.HYPERV_CHECKS or row_status is None:
            unrecognised += 1
            continue
        key = rules.item_key(check_id)
        status[key] = rules.stronger_status(status.get(key), row_status) or row_status
        if row_status == rules.STATUS_UNKNOWN:
            unknown += 1
        elif row_status == rules.STATUS_MANUAL:
            manual += 1
        elif row_status == rules.STATUS_NOT_COMPLIANT:
            failing[key].add(host)
            detail_rule = rules.HYPERV_DETAIL_RULES.get(key)
            if detail_rule and norm(detail_rule[0]) in norm(row.get("Details")):
                detail_hosts[key].add(host)

    if out["hyperv_hosts_attempted"] is None:
        out["hyperv_hosts_attempted"] = len(hosts)
    out["hyperv_hosts_assessed"] = len(hosts - unreachable)
    out["hyperv_hosts_unreachable"] = len(unreachable)
    out["hyperv_hosts_no_module"] = len(no_module)
    out["hyperv_not_compliant_hosts"] = len(set().union(*failing.values()))
    out["hyperv_unknown"] = unknown
    out["hyperv_manual"] = manual
    out["hyperv_unrecognised_rows"] = unrecognised
    for check_id, (title, _score) in rules.HYPERV_CHECKS.items():
        key = rules.item_key(check_id)
        out[f"{key}_hosts"] = len(failing[key])
        if key in status:
            checks.append({"id": check_id, "check": title, "status": status[key], "hosts": len(failing[key])})
    for key, (_words, _score, field) in rules.HYPERV_DETAIL_RULES.items():
        out[field] = len(detail_hosts[key])

    if unreachable:
        warnings.append(f"{_plural(len(unreachable), 'Hyper-V host')} could not be assessed (HV-00).")
    if no_module:
        warnings.append(
            f"{_plural(len(no_module), 'Hyper-V host')} did not have the Hyper-V PowerShell module (HV-00b); "
            "the checks that need it are not assessed there."
        )
    if unknown:
        warnings.append(f"{_plural(unknown, 'check result')} reported Unknown.")
    if manual:
        warnings.append(
            f"{_plural(manual, 'check result')} reported Manual: evidence the analyst still has to collect."
        )
    if unrecognised:
        warnings.append(f"{_plural(unrecognised, 'row')} of the results file could not be matched to a check.")
    return out


def _score_hyperv(
    block: Mapping[str, Any],
    scores: Dict[str, Optional[int]],
    notes: Dict[str, str],
    not_scored: List[str],
) -> None:
    """Block C (spec 9.4): a check scores when it is Not-Compliant on any host."""

    status = _mapping(block.get("status"))
    _score_checks(rules.HYPERV_CHECKS, status, scores, notes, not_scored)
    assessed = _count(block.get("hyperv_hosts_assessed"))
    for check_id, (_title, rule_score) in rules.HYPERV_CHECKS.items():
        key = rules.item_key(check_id)
        if rule_score is None or status.get(key) != rules.STATUS_NOT_COMPLIANT:
            continue
        failing = _count(block.get(f"{key}_hosts"))
        notes[key] = f"{check_id} is Not-Compliant on {failing} of {_plural(assessed, 'assessed host')}."
        detail_rule = rules.HYPERV_DETAIL_RULES.get(key)
        if detail_rule and _count(block.get(detail_rule[2])) > 0:
            scores[key] = detail_rule[1]
            notes[key] += (
                " On at least one the host is also a domain controller."
                if key == "hv_02"
                else " On at least one any authenticated server may replicate."
            )


# ---------------------------------------------------------------------------
# Block D: backup resilience
# ---------------------------------------------------------------------------

_CONTROL_SUFFIXES = ("_outcome", "_evidence_date", "_supplied_by", "_note")
_BACKUP_TYPED_FIELDS = (
    "product",
    "product_family",
    "other_products",
    "analyzer_status",
    "analyzer_total",
    "analyzer_failed",
    "analyzer_file",
) + tuple(f"{key}{suffix}" for key in rules.BACKUP_CONTROLS for suffix in _CONTROL_SUFFIXES)
BK_08_PREFILL_NOTES = {
    rules.OUTCOME_NOT_MET: (
        "Pre-filled from the management-plane inventory (block A): a backup server is joined to the domain."
    ),
    rules.OUTCOME_MEETS: (
        "Pre-filled from the management-plane inventory (block A): no backup server is joined to the domain."
    ),
}
SOURCE_ASSESSOR = "Assessor"
SOURCE_CLIENT = "Client's answer"
SOURCE_INVENTORY = "Management-plane inventory"
SOURCE_PACKAGE = "package"
SOURCE_TYPED = "typed"


def _stored_outcome(block: Mapping[str, Any], key: str) -> Optional[str]:
    value = block.get(f"{key}_outcome")
    return value if value in rules.OUTCOME_CHOICES else None


def effective_outcome(block: Mapping[str, Any], key: str) -> str:
    """Return a control's outcome as it is reported: an empty one reads ``Not assessed``.

    A control the product family leaves out reads ``N/A`` until the assessor
    gives it an outcome.
    """

    family = block.get("product_family")
    if family == rules.FAMILY_NONE and key in rules.NONE_IDENTIFIED_CONTROLS:
        return rules.OUTCOME_NOT_ASSESSED
    stored = _stored_outcome(block, key)
    if stored is not None:
        return stored
    if key in rules.FAMILY_DEFAULT_NA.get(family, ()):
        return rules.OUTCOME_NA
    return rules.OUTCOME_NOT_ASSESSED


def _client_outcomes(block: Mapping[str, Any]) -> Dict[str, str]:
    stored = _mapping(_mapping(block.get("questionnaire")).get("client_outcomes"))
    return {
        key: value for key, value in stored.items() if key in rules.BACKUP_CONTROLS and value in rules.CLIENT_OUTCOMES
    }


def _has_note_or_date(block: Mapping[str, Any], key: str) -> bool:
    return bool(_text(block.get(f"{key}_note")) or _text(block.get(f"{key}_evidence_date")))


def _client_stated(block: Mapping[str, Any], key: str, client: Mapping[str, str]) -> bool:
    """True while a control's outcome is the client's answer and the assessor has added nothing to it."""

    stored = _stored_outcome(block, key)
    return stored is not None and client.get(key) == stored and not _has_note_or_date(block, key)


def _inventory_prefilled(block: Mapping[str, Any]) -> bool:
    """True while BK-08 still reads as block A's inventory pre-filled it."""

    prefill = block.get("bk_08_prefill")
    return (
        prefill in BK_08_PREFILL_NOTES
        and _stored_outcome(block, "bk_08") == prefill
        and _text(block.get("bk_08_note")) == BK_08_PREFILL_NOTES[prefill]
        and not _text(block.get("bk_08_evidence_date"))
    )


def _backup_in_use(block: Mapping[str, Any]) -> bool:
    if any(_stored_outcome(block, key) for key in rules.BACKUP_CONTROLS):
        return True
    if any(not _blank(block.get(field)) for field in ("product", "product_family", "analyzer_status")):
        return True
    return not _blank(_mapping(block.get("questionnaire")).get("answers"))


def _derive_questionnaire(block: Mapping[str, Any], context: Mapping[str, Any]) -> Dict[str, Any]:
    """The client's answers, where they came from and the outcome they give each control."""

    stored = _mapping(block.get("questionnaire"))
    answers: Any = stored.get("answers") if isinstance(stored.get("answers"), Mapping) else {}
    rows = stored.get("context") if isinstance(stored.get("context"), list) else []
    source = stored.get("source") if stored.get("source") in (SOURCE_PACKAGE, SOURCE_TYPED) else None
    client = _client_outcomes(block)
    module = _questionnaire_module()
    if module is None:
        # Nothing can be worked out without the module: what is stored stands.
        return {"answers": answers, "context": rows, "source": source, "client_outcomes": client}

    cleaned = module.clean_answers(answers) or {}
    package = module.answers_from_package(_mapping(context.get("package_answers"))) or {}
    if _blank(cleaned):
        cleaned = package
        source = SOURCE_PACKAGE if not _blank(package) else None
    else:
        source = SOURCE_PACKAGE if _plain(cleaned) == _plain(package) else SOURCE_TYPED
    if _blank(cleaned):
        return {"answers": {}, "context": [], "source": None, "client_outcomes": {}}

    facts = _mapping(context.get("facts"))
    outcomes = module.outcomes_from_answers(cleaned, bool(facts.get("has_ad")), bool(facts.get("has_m365")))
    for_card = getattr(module, "answers_for_card", None)
    return {
        "answers": for_card(cleaned) if callable(for_card) else cleaned,
        "context": list(module.context_rows(cleaned) or []),
        "source": source,
        "client_outcomes": {
            key: value
            for key, value in _mapping(outcomes).items()
            if key in rules.BACKUP_CONTROLS and value in rules.CLIENT_OUTCOMES
        },
    }


def _prefill_bk_08(
    out: Dict[str, Any],
    mgmt: Mapping[str, Any],
    previous_client: Mapping[str, str],
    client: Mapping[str, str],
) -> Optional[str]:
    """Pre-fill BK-08 from block A's inventory (spec 7.3). Returns a warning when the two disagree.

    The inventory is used once the assessor has signed block A off. What it
    shows as joined to the domain outranks a client's answer nobody has
    reviewed; what it shows as not joined never replaces a client's "Does not
    meet" or "Not sure", because the scan does not see every repository.
    """

    found: Optional[str] = None
    if mgmt.get("sign_off_given") == YES:
        backups = _count(mgmt.get("backup"))
        if _count(mgmt.get("backup_domain_joined")) > 0:
            found = rules.OUTCOME_NOT_MET
        elif (
            backups > 0
            and _count(mgmt.get("backup_not_domain_joined")) == backups
            and client.get("bk_08") not in (rules.OUTCOME_NOT_MET, rules.OUTCOME_NOT_SURE)
        ):
            found = rules.OUTCOME_MEETS

    stored = _stored_outcome(out, "bk_08")
    still_prefilled = _inventory_prefilled(out)
    if found is None:
        if still_prefilled:
            # The inventory no longer says it: hand the control back.
            out["bk_08_outcome"] = None
            out["bk_08_note"] = None
        out["bk_08_prefill"] = None
        return None

    client_only = _client_stated(out, "bk_08", previous_client)
    if stored is None or still_prefilled or (client_only and found == rules.OUTCOME_NOT_MET):
        note = _text(out.get("bk_08_note"))
        out["bk_08_outcome"] = found
        if not note or note in BK_08_PREFILL_NOTES.values():
            out["bk_08_note"] = BK_08_PREFILL_NOTES[found]
        out["bk_08_prefill"] = found
        return None
    out["bk_08_prefill"] = None
    if found == rules.OUTCOME_NOT_MET and stored != rules.OUTCOME_NOT_MET:
        return (
            "Block A's inventory shows a backup server joined to the domain, but BK-08 reads "
            f"{stored}. A domain-joined backup server is scored only as BK-08."
        )
    return None


def _apply_client_outcomes(
    out: Dict[str, Any],
    previous: Mapping[str, str],
    current: Mapping[str, str],
    is_express: bool,
    skip: Set[str],
) -> None:
    """Carry the client's answers into the outcomes the assessor has not made their own."""

    for key in rules.BACKUP_CONTROLS:
        if key in skip:
            continue
        stored = _stored_outcome(out, key)
        new = current.get(key)
        if stored is not None and not _client_stated(out, key, previous):
            continue
        if new == stored:
            continue
        # At Comprehensive, where there is evidence the assessor sets the outcome from it.
        if new == rules.OUTCOME_NOT_SURE and not is_express and _text(out.get(f"{key}_evidence_date")):
            continue
        out[f"{key}_outcome"] = new


def _derive_backup(block: Mapping[str, Any], mgmt: Mapping[str, Any], context: Mapping[str, Any]) -> Dict[str, Any]:
    """Block D: the typed controls, the questionnaire behind them and the counts of spec 9.6."""

    out: Dict[str, Any] = {field: block.get(field) for field in _BACKUP_TYPED_FIELDS}
    out["bk_08_prefill"] = block.get("bk_08_prefill")
    out["backup_evidence"] = option_flag(context, OPTION_ID, "backup_evidence")
    is_express = bool(context.get("is_express"))
    warnings: List[str] = []
    none_identified = out.get("product_family") == rules.FAMILY_NONE

    previous_client = _client_outcomes(block)
    out["questionnaire"] = _derive_questionnaire(block, context)
    client = out["questionnaire"]["client_outcomes"]

    skip: Set[str] = set()
    if none_identified:
        # Spec 7.3: with no product identified every control reads Not assessed.
        for key in rules.NONE_IDENTIFIED_CONTROLS:
            out[f"{key}_outcome"] = rules.OUTCOME_NOT_ASSESSED
        out["bk_08_prefill"] = None
        out["outcomes_cleared"] = True
        skip.update(rules.NONE_IDENTIFIED_CONTROLS)
        warnings.append(rules.NO_PRODUCT_NOTE)
    else:
        if block.get("outcomes_cleared"):
            # The family was "None identified" and no longer is: give back what that rule set.
            for key in rules.NONE_IDENTIFIED_CONTROLS:
                if _stored_outcome(out, key) == rules.OUTCOME_NOT_ASSESSED and not _has_note_or_date(out, key):
                    out[f"{key}_outcome"] = None
        out["outcomes_cleared"] = False
        conflict = _prefill_bk_08(out, mgmt, previous_client, client)
        if conflict:
            warnings.append(conflict)
        if out.get("bk_08_prefill"):
            skip.add("bk_08")
    _apply_client_outcomes(out, previous_client, client, is_express, skip)

    counts = {outcome: 0 for outcome in rules.OUTCOME_CHOICES}
    controls: List[Dict[str, Any]] = []
    need_note: List[str] = []
    no_outcome: List[str] = []
    unconfirmed: List[str] = []
    not_sure_with_evidence: List[str] = []
    for key, (control_id, title, _score, _evidence, _meets) in rules.BACKUP_CONTROLS.items():
        outcome = effective_outcome(out, key)
        stored = _stored_outcome(out, key)
        counts[outcome] += 1
        forced = none_identified and key in rules.NONE_IDENTIFIED_CONTROLS
        if key == "bk_08" and out.get("bk_08_prefill"):
            source = SOURCE_INVENTORY
        elif stored is None or forced:
            source = ""
        elif _client_stated(out, key, client):
            source = SOURCE_CLIENT
        else:
            source = SOURCE_ASSESSOR
        if stored is None and outcome == rules.OUTCOME_NOT_ASSESSED:
            # A control the product family leaves out reads N/A, not missing.
            no_outcome.append(control_id)
        elif stored == rules.OUTCOME_NOT_ASSESSED and not forced and not _text(out.get(f"{key}_note")):
            need_note.append(control_id)
        if not is_express and source == SOURCE_CLIENT and stored == rules.OUTCOME_MEETS:
            unconfirmed.append(control_id)
        if not is_express and stored == rules.OUTCOME_NOT_SURE and _text(out.get(f"{key}_evidence_date")):
            not_sure_with_evidence.append(control_id)
        controls.append(
            {
                "id": control_id,
                "key": key,
                "control": title,
                "outcome": outcome,
                "source": source,
                "evidence_date": out.get(f"{key}_evidence_date"),
                "supplied_by": out.get(f"{key}_supplied_by"),
                "note": out.get(f"{key}_note"),
            }
        )
    out["controls"] = controls
    out["backup_controls_met"] = counts[rules.OUTCOME_MEETS]
    out["backup_controls_not_met"] = counts[rules.OUTCOME_NOT_MET]
    out["backup_controls_not_sure"] = counts[rules.OUTCOME_NOT_SURE]
    out["backup_controls_not_assessed"] = counts[rules.OUTCOME_NOT_ASSESSED]
    out["backup_controls_na"] = counts[rules.OUTCOME_NA]

    if need_note:
        warnings.append(
            "A note giving the reason is required for a control that is Not assessed: " + ", ".join(need_note) + "."
        )
    if no_outcome and not none_identified and _backup_in_use(out):
        warnings.append(
            f"{_plural(len(no_outcome), 'control has', 'controls have')} no outcome yet and "
            f"{'is' if len(no_outcome) == 1 else 'are'} reported as Not assessed: " + ", ".join(no_outcome) + "."
        )
    if unconfirmed and CLIENT_MEETS_NEEDS_EVIDENCE_AT_COMPREHENSIVE:
        warnings.append(
            "Still only the client's answer, so not scored until the evidence date or a note is recorded: "
            + ", ".join(unconfirmed)
            + "."
        )
    if not_sure_with_evidence:
        warnings.append(
            "Evidence was received, so set the outcome from it in place of Not sure: "
            + ", ".join(not_sure_with_evidence)
            + "."
        )
    if out.get("analyzer_status") == rules.ANALYZER_RUN and out.get("analyzer_failed") is None:
        warnings.append("The analyzer was run but the number of failed items is blank, so BK-15 is not assessed.")
    out["warnings"] = warnings
    return out


def _score_backup(
    block: Mapping[str, Any],
    scores: Dict[str, Optional[int]],
    notes: Dict[str, str],
    is_express: bool,
) -> None:
    """Block D (spec 9.5): the outcome table, the no-surviving-copy rule and the analyzer."""

    client = _client_outcomes(block)
    outcomes: Dict[str, str] = {}
    for key, (control_id, _title, rule_score, _evidence, _meets) in rules.BACKUP_CONTROLS.items():
        outcome = effective_outcome(block, key)
        outcomes[key] = outcome
        client_stated = _client_stated(block, key, client)
        if outcome == rules.OUTCOME_MEETS:
            if client_stated and not is_express and CLIENT_MEETS_NEEDS_EVIDENCE_AT_COMPREHENSIVE:
                notes[key] = (
                    f"{control_id} reads Meets from the client's answer alone; it is not scored until the "
                    "assessor records the evidence."
                )
                continue
            scores[key] = 1
            notes[key] = (
                f"{control_id} meets the expectation, as stated by the client."
                if client_stated
                else f"{control_id} meets the expectation."
            )
        elif outcome == rules.OUTCOME_NOT_MET:
            scores[key] = rule_score
            notes[key] = f"{control_id} does not meet the expectation."
        elif outcome == rules.OUTCOME_NOT_SURE:
            scores[key] = rules.NOT_SURE_SCORE
            notes[key] = f"The organization could not confirm {control_id}."
        elif _stored_outcome(block, key) is not None:
            notes[key] = f"{control_id} reads {outcome}: not assessed."

    if outcomes["bk_02"] == rules.OUTCOME_NOT_MET and outcomes["bk_03"] == rules.OUTCOME_NOT_MET:
        scores["bk_02"] = rules.BK_02_NO_SURVIVING_COPY_SCORE
        notes["bk_02"] = (
            "BK-02 and BK-03 both do not meet the expectation: no copy would survive an attacker who reaches "
            "the backup server."
        )

    family_none = block.get("product_family") == rules.FAMILY_NONE
    failed = block.get("analyzer_failed")
    if family_none or block.get("analyzer_status") != rules.ANALYZER_RUN:
        if block.get("analyzer_status"):
            notes[rules.BK_15_KEY] = "The vendor's security analyzer was not run."
    elif isinstance(failed, (int, float)) and not isinstance(failed, bool) and failed >= 0:
        scores[rules.BK_15_KEY] = rules.analyzer_score(int(failed))
        notes[rules.BK_15_KEY] = f"The vendor's security analyzer reports {_plural(int(failed), 'failed item')}."
    else:
        notes[rules.BK_15_KEY] = "The analyzer was run but the number of failed items was not recorded."


# ---------------------------------------------------------------------------
# Block E: benchmark coverage and engagement records (not scored)
# ---------------------------------------------------------------------------

_COVERAGE_TYPED_FIELDS = (
    "esxi_cis_status",
    "esxi_cis_policy",
    "esxi_cis_target",
    "esxi_cis_note",
    "hyperv_hosts_in_benchmark",
    "hyperv_benchmark_note",
    "audit_accounts_removal_requested",
    "audit_accounts_removal_date",
)


def _derive_coverage(block: Mapping[str, Any], vsphere: Mapping[str, Any]) -> Dict[str, Any]:
    """Block E (spec 8): the typed records, the one pre-fill and the notes still owed."""

    out: Dict[str, Any] = {field: block.get(field) for field in _COVERAGE_TYPED_FIELDS}
    baseline = vsphere.get("baseline_uploaded") == YES
    if baseline and _blank(out.get("esxi_cis_status")):
        out["esxi_cis_status"] = rules.CIS_SNAPSHOT_ONLY
    snapshot = out.get("esxi_cis_status") == rules.CIS_SNAPSHOT_ONLY
    out["snapshot_label"] = rules.BASELINE_LABEL if (snapshot or baseline) else None
    warnings: List[str] = []
    if snapshot:
        warnings.append(f"ESXi was reviewed from a {rules.BASELINE_LABEL}.")
    if out.get("esxi_cis_status") in (rules.CIS_SNAPSHOT_ONLY, rules.CIS_NOT_ASSESSED) and not _text(
        out.get("esxi_cis_note")
    ):
        warnings.append(
            f"A note giving the reason is required when the ESXi CIS status is {out['esxi_cis_status']}."
        )
    if out.get("hyperv_hosts_in_benchmark") == NO and not _text(out.get("hyperv_benchmark_note")):
        warnings.append("A note giving the reason is required when the Hyper-V hosts were not in the benchmark.")
    out["warnings"] = warnings
    return out


# ---------------------------------------------------------------------------
# The option as a whole
# ---------------------------------------------------------------------------


def _coverage_flags(values: Mapping[str, Any], context: Mapping[str, Any]) -> Dict[str, Any]:
    """Which blocks hold evidence, in words to show beside the score (spec 9.7)."""

    vsphere = _mapping(values.get(BLOCK_VSPHERE))
    has_data = {
        BLOCK_MGMT: _mapping(values.get(BLOCK_MGMT)).get("inventory_uploaded") == YES,
        BLOCK_VSPHERE: vsphere.get("vsphere_uploaded") == YES or vsphere.get("hosts_uploaded") == YES,
        BLOCK_HYPERV: _mapping(values.get(BLOCK_HYPERV)).get("hyperv_uploaded") == YES,
        BLOCK_BACKUP: _backup_in_use(_mapping(values.get(BLOCK_BACKUP))),
    }
    platform_review = _platform_review_in_scope(context)
    with_data = [rules.BLOCK_LABELS[key] for key, flag in has_data.items() if flag]
    without_data = [
        rules.BLOCK_LABELS[key]
        for key, flag in has_data.items()
        if not flag and (platform_review or key not in (BLOCK_VSPHERE, BLOCK_HYPERV))
    ]
    flags: List[str] = []
    if not with_data:
        if _count(_mapping(context.get("facts")).get("virt_backup_in_ad")) > 0:
            flags.append(rules.COMPLETENESS_WARNING)
    else:
        lead = "The score is built from one block only: " if len(with_data) == 1 else "The score is built from: "
        sentence = lead + ", ".join(with_data) + "."
        if without_data:
            sentence += " No evidence was entered for: " + ", ".join(without_data) + "."
        flags.append(sentence)
    coverage = _mapping(values.get(BLOCK_COVERAGE))
    if coverage.get("esxi_cis_status"):
        flags.append(f"ESXi CIS benchmark: {coverage['esxi_cis_status']}.")
    if coverage.get("hyperv_hosts_in_benchmark"):
        flags.append(f"Hyper-V hosts in the Windows Server benchmark: {coverage['hyperv_hosts_in_benchmark']}.")
    return {"blocks_with_data": with_data, "blocks_without_data": without_data, "coverage_flags": flags}


def derive(area: Dict[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]) -> Dict[str, Any]:
    """Rebuild the five blocks from the uploads and from what the analyst typed."""

    area = area if isinstance(area, Mapping) else {}
    platform_review = _platform_review_in_scope(context)
    values: Dict[str, Any] = {}
    values[BLOCK_MGMT] = _derive_mgmt_plane(_mapping(area.get(BLOCK_MGMT)), artifacts)
    values[BLOCK_VSPHERE] = _derive_vsphere(artifacts, platform_review)
    values[BLOCK_HYPERV] = _derive_hyperv(artifacts, platform_review)
    values[BLOCK_BACKUP] = _derive_backup(_mapping(area.get(BLOCK_BACKUP)), values[BLOCK_MGMT], context)
    values[BLOCK_COVERAGE] = _derive_coverage(_mapping(area.get(BLOCK_COVERAGE)), values[BLOCK_VSPHERE])
    values.update(_coverage_flags(values, context))
    return values


def late_derive(area: Dict[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]) -> Dict[str, Any]:
    """Refresh the coverage flags once the rest of the rebuild knows what Active Directory holds."""

    return _coverage_flags(area if isinstance(area, Mapping) else {}, context)


def score(area: Mapping[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]) -> OptionScore:
    """Score every item of every block together (spec 9.1)."""

    area = area if isinstance(area, Mapping) else {}
    scores: Dict[str, Optional[int]] = {key: None for key in rules.METRIC_KEYS}
    notes: Dict[str, str] = {}
    info_only: List[str] = []
    _score_mgmt_plane(_mapping(area.get(BLOCK_MGMT)), scores, notes)
    _score_vsphere(_mapping(area.get(BLOCK_VSPHERE)), scores, notes, info_only)
    _score_hyperv(_mapping(area.get(BLOCK_HYPERV)), scores, notes, info_only)
    _score_backup(_mapping(area.get(BLOCK_BACKUP)), scores, notes, bool(context.get("is_express")))

    # An item the assessor scored by hand is no longer "information only".
    not_scored = [key for key in info_only if score_override(area, key) is None]
    result = finalize(scores, area, notes, not_scored=not_scored)
    block_scores: Dict[str, Optional[int]] = OrderedDict()
    for block_key, metric_keys in rules.BLOCK_METRIC_KEYS.items():
        scored = [result.metric_scores[key] for key in metric_keys if result.metric_scores.get(key) is not None]
        block_scores[block_key] = max(scored) if scored else None
    result.extra.update(
        {
            "block_scores": block_scores,
            "blocks_with_data": list(area.get("blocks_with_data") or []),
            "blocks_without_data": list(area.get("blocks_without_data") or []),
            "items_scored": sum(1 for value in result.metric_scores.values() if value is not None),
            "items_not_scored": len(result.not_scored),
            "items_not_assessed": len(result.not_assessed),
        }
    )
    return result


def _item_fails(area: Mapping[str, Any], key: str) -> bool:
    """True when an item raises its CAP entry (spec 10); the assessor's override of its score wins."""

    override = score_override(area, key)
    if override is not None:
        return override > 1
    if key in rules.MGMT_CAP_CONDITIONS:
        mgmt = _mapping(area.get(BLOCK_MGMT))
        return mgmt.get("sign_off_given") == YES and any(
            _count(mgmt.get(field)) > 0 for field in rules.MGMT_CAP_CONDITIONS[key]
        )
    if key == rules.VS_EOL_KEY:
        return _count(_mapping(area.get(BLOCK_VSPHERE)).get("esxi_hosts_unsupported")) > 0
    if key.startswith(("vs_", "vc_")):
        return _mapping(_mapping(area.get(BLOCK_VSPHERE)).get("status")).get(key) == rules.STATUS_NOT_COMPLIANT
    if key.startswith("hv_"):
        return _mapping(_mapping(area.get(BLOCK_HYPERV)).get("status")).get(key) == rules.STATUS_NOT_COMPLIANT
    backup = _mapping(area.get(BLOCK_BACKUP))
    if key == rules.BK_15_KEY:
        return (
            backup.get("product_family") != rules.FAMILY_NONE
            and backup.get("analyzer_status") == rules.ANALYZER_RUN
            and _count(backup.get("analyzer_failed")) > 0
        )
    return key in rules.BACKUP_CONTROLS and effective_outcome(backup, key) == rules.OUTCOME_NOT_MET


def cap(
    area: Mapping[str, Any],
    option_score: Optional[OptionScore],
    artifacts: Mapping[str, Any],
    context: Mapping[str, Any],
) -> List[str]:
    """Return the grouped CAP entries to raise, in the spec's order. Each is raised once."""

    area = area if isinstance(area, Mapping) else {}
    return [
        issue for issue, items in VIRT_BACKUP_CAP_ITEMS.items() if any(_item_fails(area, key) for key in items)
    ]


# ---------------------------------------------------------------------------
# The card
# ---------------------------------------------------------------------------


def _path(block: str, field: str) -> str:
    return f"{block}.{field}"


def _metric_items(block: str, items: Tuple[Tuple[str, str], ...]) -> List[Dict[str, str]]:
    return [{"path": _path(block, field), "label": label} for field, label in items]


def _platform(section: Dict[str, Any]) -> Dict[str, Any]:
    """Mark a section as part of the Comprehensive platform review (blocks B and C)."""

    section.update({"comprehensive_only": True, "flag": PLATFORM_REVIEW_FLAG})
    return section


def _questionnaire_sections() -> List[Dict[str, Any]]:
    """The sections for typing the client's answers; none while the questionnaire module is not there."""

    module = _questionnaire_module()
    builder = getattr(module, "card_sections", None)
    if not callable(builder):
        return []
    return [dict(section) for section in builder(QUESTIONNAIRE_BASE_PATH) if isinstance(section, Mapping)]


def _mgmt_sections() -> List[Dict[str, Any]]:
    return [
        {
            "type": "uploads",
            "title": "A. Management plane (Nexpose review)",
            "keys": [INVENTORY.key, EXPOSURE.key, VULNS.key],
            "help": rules.ASSISTED_REVIEW_NOTE,
        },
        {
            "type": "fields",
            "title": "A. Assessor sign-off",
            "help": (
                "These files are written by an assisted review, not by a script. Block A is not scored until "
                "the box is ticked and a name and a date are given."
            ),
            "fields": [
                {
                    "path": _path(BLOCK_MGMT, "signed_off"),
                    "label": "I have reviewed the management-plane files",
                    "type": "checkbox",
                },
                {"path": _path(BLOCK_MGMT, "signed_off_by"), "label": "Assessor", "type": "text", "max_length": 120},
                {"path": _path(BLOCK_MGMT, "signed_off_date"), "label": "Date", "type": "date"},
            ],
        },
        {
            "type": "metrics",
            "title": "A. Found",
            "items": _metric_items(
                BLOCK_MGMT,
                (
                    ("sign_off_given", "Signed off"),
                    ("scanner_zone", "Scanner zone"),
                    ("assets_classified", "Assets classified"),
                    ("assets_low_confidence", "Low-confidence assets (not scored)"),
                    ("unrecognised_rows", "Rows with a value outside the documented set (not scored)"),
                    ("hypervisors", "Hypervisors"),
                    ("virt_mgmt", "Virtualization management servers"),
                    ("backup", "Backup servers"),
                    ("backup_storage", "Backup storage"),
                    ("storage", "Storage"),
                    ("out_of_band", "Out-of-band controllers"),
                    ("domain_join_checked", "Domain-joined lookup run"),
                    ("backup_domain_joined", "Backup servers joined to the domain (scored as BK-08)"),
                    ("virt_mgmt_domain_joined", "Virtualization management servers joined to the domain"),
                    ("kev_checked", "Known exploited vulnerability check run"),
                    ("kev_assets", "Assets with a known exploited vulnerability"),
                    ("kev_ransomware_assets", "Of those, with one used by ransomware"),
                    ("vulns_checked", "Vulnerability review run"),
                    ("obsolete_assets", "Assets on unsupported software"),
                    ("obsolete_core_assets", "Of those, other than out-of-band controllers"),
                    ("exploitable_assets", "Assets with an exploitable vulnerability"),
                    ("critical_assets", "Assets with a critical vulnerability"),
                    ("exposure_checked", "Exposure review run"),
                    ("exposure_rows", "Exposed services"),
                    ("exposed_assets", "Assets with an exposed service"),
                ),
            ),
        },
        {"type": "warnings", "title": "A. Coverage", "path": _path(BLOCK_MGMT, "warnings")},
        {"type": "scores", "title": "A. Scores", "metric_keys": list(rules.MGMT_METRIC_KEYS)},
    ]


def _vsphere_sections() -> List[Dict[str, Any]]:
    return [
        _platform(
            {
                "type": "uploads",
                "title": "B. vSphere (vsphere_audit.ps1)",
                "keys": [VSPHERE_AUDIT.key, VSPHERE_HOSTS.key, VSPHERE_PERMISSIONS.key, VSPHERE_BASELINE.key],
            }
        ),
        _platform(
            {
                "type": "metrics",
                "title": "B. Found",
                "items": _metric_items(
                    BLOCK_VSPHERE,
                    (
                        ("vsphere_uploaded", "Results file uploaded"),
                        ("vsphere_mode", "Mode"),
                        ("vsphere_preview", "Preview run"),
                        ("vsphere_not_compliant", "Checks Not-Compliant"),
                        ("vsphere_unknown", "Checks Unknown"),
                        ("vsphere_manual", "Checks Manual"),
                        ("vsphere_unparsed_rows", "Rows not read whole"),
                        ("esxi_hosts", "ESXi hosts"),
                        ("esxi_hosts_joined", "ESXi hosts joined to Active Directory"),
                        ("esxi_hosts_unread", "ESXi hosts that could not be read"),
                        ("esxi_hosts_unfixed", "ESXi hosts below 8.0 Update 3"),
                        ("esxi_hosts_unsupported", "ESXi hosts on a release past vendor support"),
                        ("default_admin_group", "A joined host uses the default ESX Admins group"),
                        ("vc_admin_assignments", "Administrator role assignments"),
                        ("vc_ad_admin_principals", "Administrator principals from Active Directory (display only)"),
                        ("baseline_hosts", f"Hosts in the baseline file ({rules.BASELINE_LABEL})"),
                    ),
                ),
            }
        ),
        _platform(
            {
                "type": "table",
                "title": "B. Checks",
                "path": _path(BLOCK_VSPHERE, "checks"),
                "columns": [
                    {"key": "id", "label": "ID"},
                    {"key": "check", "label": "Check"},
                    {"key": "status", "label": "Status"},
                ],
                "empty": "The vSphere results file has not been uploaded.",
            }
        ),
        _platform({"type": "warnings", "title": "B. Coverage", "path": _path(BLOCK_VSPHERE, "warnings")}),
        _platform({"type": "scores", "title": "B. Scores", "metric_keys": list(rules.VSPHERE_METRIC_KEYS)}),
    ]


def _hyperv_sections() -> List[Dict[str, Any]]:
    return [
        _platform(
            {
                "type": "uploads",
                "title": "C. Hyper-V (hyperv_audit.ps1)",
                "keys": [HYPERV_AUDIT.key, HYPERV_HOSTS.key, HYPERV_VMS.key],
            }
        ),
        _platform(
            {
                "type": "metrics",
                "title": "C. Found",
                "items": _metric_items(
                    BLOCK_HYPERV,
                    (
                        ("hyperv_uploaded", "Results file uploaded"),
                        ("hyperv_hosts_attempted", "Hosts attempted"),
                        ("hyperv_hosts_assessed", "Hosts assessed"),
                        ("hyperv_hosts_unreachable", "Hosts that could not be assessed (HV-00)"),
                        ("hyperv_hosts_no_module", "Hosts without the Hyper-V module (HV-00b)"),
                        ("hyperv_not_compliant_hosts", "Hosts with a Not-Compliant check"),
                        ("hyperv_unknown", "Check results Unknown"),
                        ("hyperv_manual", "Check results Manual"),
                        ("hyperv_vms", "Virtual machines"),
                        ("hyperv_vms_gen1", "Generation 1 virtual machines"),
                        ("hyperv_vms_secureboot_off", "Virtual machines with Secure Boot off"),
                    ),
                ),
            }
        ),
        _platform(
            {
                "type": "table",
                "title": "C. Checks",
                "path": _path(BLOCK_HYPERV, "checks"),
                "columns": [
                    {"key": "id", "label": "ID"},
                    {"key": "check", "label": "Check"},
                    {"key": "status", "label": "Status"},
                    {"key": "hosts", "label": "Hosts Not-Compliant"},
                ],
                "empty": "The Hyper-V results file has not been uploaded.",
            }
        ),
        _platform({"type": "warnings", "title": "C. Coverage", "path": _path(BLOCK_HYPERV, "warnings")}),
        _platform({"type": "scores", "title": "C. Scores", "metric_keys": list(rules.HYPERV_METRIC_KEYS)}),
    ]


def _backup_sections() -> List[Dict[str, Any]]:
    analyzer_run = {"path": _path(BLOCK_BACKUP, "analyzer_status"), "equals": rules.ANALYZER_RUN}
    sections: List[Dict[str, Any]] = [
        {
            "type": "fields",
            "title": "D. Backup resilience",
            "help": (
                "Typed from the backup evidence or the questionnaire. An outcome left empty is reported as "
                "Not assessed and never as meeting the expectation."
            ),
            "fields": [
                {"path": _path(BLOCK_BACKUP, "product"), "label": "Product name and version", "type": "text"},
                {
                    "path": _path(BLOCK_BACKUP, "product_family"),
                    "label": "Product family",
                    "type": "select",
                    "choices": list(rules.PRODUCT_FAMILIES),
                    "help": (
                        f"{rules.FAMILY_NONE} sets every control to Not assessed (BK-16 still applies to a "
                        "client with Microsoft 365). That is a finding to raise, not a clean result."
                    ),
                },
                {
                    "path": _path(BLOCK_BACKUP, "other_products"),
                    "label": "Any second product, and what it protects",
                    "type": "textarea",
                },
                {
                    "path": _path(BLOCK_BACKUP, "analyzer_status"),
                    "label": "Vendor security analyzer",
                    "type": "select",
                    "choices": list(rules.ANALYZER_STATUSES),
                    "help": "Not available: Veeam earlier than version 12, or not Veeam.",
                },
                {
                    "path": _path(BLOCK_BACKUP, "analyzer_total"),
                    "label": "Analyzer items checked",
                    "type": "number",
                    "show_if": analyzer_run,
                },
                {
                    "path": _path(BLOCK_BACKUP, "analyzer_failed"),
                    "label": "Analyzer items failed",
                    "type": "number",
                    "show_if": analyzer_run,
                },
                {
                    "path": _path(BLOCK_BACKUP, "analyzer_file"),
                    "label": "Analyzer export: the file's name and where it is held",
                    "type": "text",
                    "help": "The export is not uploaded here. Name the file and the evidence folder that holds it.",
                    "show_if": analyzer_run,
                },
            ],
        },
        {
            "type": "metrics",
            "title": "D. Evidence",
            "items": _metric_items(
                BLOCK_BACKUP,
                (
                    ("backup_evidence", "Backup evidence (self_reported or reviewed)"),
                    ("questionnaire.source", "Questionnaire answers came from"),
                    ("backup_controls_met", "Controls met"),
                    ("backup_controls_not_met", "Controls not met"),
                    ("backup_controls_not_sure", "Controls the client could not confirm"),
                    ("backup_controls_not_assessed", "Controls not assessed"),
                    ("backup_controls_na", "Controls not applicable"),
                ),
            ),
        },
    ]
    questionnaire = _questionnaire_sections()
    if questionnaire:
        sections.append(
            {
                "type": "notice",
                "text": (
                    "D. Backup questionnaire (BKQ-01 to BKQ-16): the client's own answers. Each answer sets its "
                    "control's outcome until the assessor adds a note, an evidence date or a different outcome."
                ),
            }
        )
        sections.extend(questionnaire)
        sections.append(
            {
                "type": "table",
                "title": "D. Context from the questionnaire",
                "path": _path(BLOCK_BACKUP, "questionnaire.context"),
                "columns": [
                    {"key": "question", "label": "Question"},
                    {"key": "label", "label": "Asked"},
                    {"key": "value", "label": "Answer"},
                ],
                "empty": "No questionnaire answers have been entered.",
            }
        )
    sections.extend(
        [
            {"type": "notice", "style": "warning", "text": rules.SECRETS_NOTICE},
            {
                "type": "grid",
                "title": "D. Controls",
                "path_prefix": f"{BLOCK_BACKUP}.",
                "row_label": "Control",
                "rows": [
                    {
                        "key": key,
                        "label": f"{control_id} {title}",
                        "help": f"Meets the expectation when: {meets} Evidence: {evidence}.",
                    }
                    for key, (control_id, title, _score, evidence, meets) in rules.BACKUP_CONTROLS.items()
                ],
                "columns": [
                    {
                        "suffix": "_outcome",
                        "label": "Outcome",
                        "type": "select",
                        "choices": list(rules.OUTCOME_CHOICES),
                    },
                    {
                        "suffix": "_evidence_date",
                        "label": "Evidence received",
                        "type": "date",
                        "comprehensive_only": True,
                    },
                    {
                        "suffix": "_supplied_by",
                        "label": "Supplied by",
                        "type": "text",
                        "max_length": 120,
                        "comprehensive_only": True,
                    },
                    {"suffix": "_note", "label": "Note (required when Not assessed: the reason)", "type": "text"},
                ],
            },
            {
                "type": "table",
                "title": "D. Outcomes as reported",
                "path": _path(BLOCK_BACKUP, "controls"),
                "columns": [
                    {"key": "id", "label": "ID"},
                    {"key": "outcome", "label": "Outcome"},
                    {"key": "source", "label": "Set by"},
                ],
            },
            {"type": "warnings", "title": "D. To complete", "path": _path(BLOCK_BACKUP, "warnings")},
            {"type": "scores", "title": "D. Scores", "metric_keys": list(rules.BACKUP_METRIC_KEYS)},
        ]
    )
    return sections


def _coverage_sections() -> List[Dict[str, Any]]:
    return [
        {
            "type": "fields",
            "title": "E. Benchmark coverage and engagement records (not scored)",
            "help": (
                "Records whether the CIS benchmarks of the hypervisor hosts were run, so the report cannot imply "
                f"one that was not. Snapshot only means a {rules.BASELINE_LABEL}."
            ),
            "fields": [
                {
                    "path": _path(BLOCK_COVERAGE, "esxi_cis_status"),
                    "label": "ESXi CIS benchmark",
                    "type": "select",
                    "choices": list(rules.ESXI_CIS_STATUSES),
                    "help": "N/A: no ESXi. Pre-filled Snapshot only when the host baseline file is uploaded.",
                },
                {
                    "path": _path(BLOCK_COVERAGE, "esxi_cis_policy"),
                    "label": "Policy name and version used",
                    "type": "text",
                },
                {
                    "path": _path(BLOCK_COVERAGE, "esxi_cis_target"),
                    "label": "Scanned through",
                    "type": "select",
                    "choices": list(rules.ESXI_CIS_TARGETS),
                },
                {
                    "path": _path(BLOCK_COVERAGE, "esxi_cis_note"),
                    "label": "Note (required when Snapshot only or Not assessed: the reason)",
                    "type": "textarea",
                },
                {
                    "path": _path(BLOCK_COVERAGE, "hyperv_hosts_in_benchmark"),
                    "label": "Hyper-V hosts were in the Windows Server benchmark",
                    "type": "select",
                    "choices": list(rules.HYPERV_BENCHMARK_CHOICES),
                    "help": f"N/A: no Hyper-V. {rules.MEMBER_SERVER_NOTE}",
                },
                {
                    "path": _path(BLOCK_COVERAGE, "hyperv_benchmark_note"),
                    "label": "Note (required when No: the reason)",
                    "type": "textarea",
                },
                {
                    "path": _path(BLOCK_COVERAGE, "audit_accounts_removal_requested"),
                    "label": "The client was asked to disable or delete every audit account",
                    "type": "yesno",
                },
                {
                    "path": _path(BLOCK_COVERAGE, "audit_accounts_removal_date"),
                    "label": "Date asked",
                    "type": "date",
                },
            ],
        },
        {"type": "warnings", "title": "E. To complete", "path": _path(BLOCK_COVERAGE, "warnings")},
    ]


def _card() -> Dict[str, Any]:
    sections: List[Dict[str, Any]] = [{"type": "warnings", "title": "Coverage", "path": "coverage_flags"}]
    sections.extend(_mgmt_sections())
    sections.extend(_vsphere_sections())
    sections.extend(_hyperv_sections())
    sections.extend(_backup_sections())
    sections.extend(_coverage_sections())
    return {
        "intro": (
            "If an attacker takes the network, do the hypervisors and the backups fall with it, and could the "
            "client recover? Any block can be supplied alone; the option scores from whatever was assessed."
        ),
        "sections": sections,
    }


DEFINITIONS: Tuple[OptionDefinition, ...] = (
    OptionDefinition(
        area=AREA,
        option=OPTION,
        workbook_key=WORKBOOK_KEY,
        label=LABEL,
        uploads=UPLOADS,
        card=_card(),
        metric_keys=rules.METRIC_KEYS,
        metric_labels=rules.METRIC_LABELS,
        derive=derive,
        late_derive=late_derive,
        score=score,
        cap=cap,
        cap_section="virt_backup",
        cap_defaults=VIRT_BACKUP_CAP_ISSUES,
    ),
)
