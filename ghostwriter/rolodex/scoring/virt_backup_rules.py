"""Rule tables and wording for the Virtualization & Backup option.

Everything here is data: the checks and controls with their scores
(``Virt_Backup_Internal_Scoring_Spec.md``, sections 7.3 and 9.2 to 9.5; the
management-plane rules are section 6.2 of
``Virt_Backup_Layers1-2_Scoring_Spec.md``) and the 28 grouped CAP entries of
section 10. The functions that read the uploads and apply these tables are
in :mod:`ghostwriter.rolodex.scoring.virt_backup`.
"""

from __future__ import annotations

import re
from collections import OrderedDict
from typing import Any, Dict, List, Optional, Tuple

from ghostwriter.rolodex.scoring.common import norm

# ESXi releases the Layer 3 runbook lists as past vendor support. Extend here.
ESXI_UNSUPPORTED_RELEASES = ("6.5", "6.7", "7.0")
# The first ESXi release with the CVE-2024-37085 fix: 8.0 Update 3.
ESXI_FIXED_RELEASE = (8, 0, 3)

PREVIEW_TEXT = "Information available with full report"
BASELINE_BANNER = "NOT A CIS ASSESSMENT"
BASELINE_LABEL = "host configuration snapshot; not a CIS assessment"
SECRETS_NOTICE = "Never record backup encryption passwords, stored credentials or keys here."
COMPLETENESS_WARNING = (
    "Virtualization or backup systems were found in Active Directory but no Virtualization & Backup "
    "evidence has been entered."
)
NO_SYSTEMS_NOTE = "No virtualization or backup systems were identified in the scan data."
ASSISTED_REVIEW_NOTE = "Produced by an assisted review of scan data; coverage depends on what the scan saw."
NO_PRODUCT_NOTE = "No backup product was identified."
APPLIANCE_UNKNOWN_HINT = (
    "A vCenter appliance check reports Unknown when the audit account is not in the "
    "SystemConfiguration.ReadOnly group."
)
MEMBER_SERVER_NOTE = "A Hyper-V host is a member server for benchmark purposes."

# ---------------------------------------------------------------------------
# Statuses (blocks B and C) and outcomes (block D)
# ---------------------------------------------------------------------------

STATUS_COMPLIANT = "Compliant"
STATUS_NOT_COMPLIANT = "Not-Compliant"
STATUS_INFO = "Info"
STATUS_MANUAL = "Manual"
STATUS_UNKNOWN = "Unknown"
STATUS_NA = "N/A"

# The six words the two audit scripts write, as the specs list them.
STATUS_WORDS = (STATUS_COMPLIANT, STATUS_NOT_COMPLIANT, STATUS_INFO, STATUS_MANUAL, STATUS_UNKNOWN, STATUS_NA)

_STATUS_BY_WORD = {
    "compliant": STATUS_COMPLIANT,
    "not-compliant": STATUS_NOT_COMPLIANT,
    "notcompliant": STATUS_NOT_COMPLIANT,
    "non-compliant": STATUS_NOT_COMPLIANT,
    "info": STATUS_INFO,
    "manual": STATUS_MANUAL,
    "unknown": STATUS_UNKNOWN,
    "n/a": STATUS_NA,
    "na": STATUS_NA,
}
# When several rows speak for one check, the one that produced a judgement wins.
_STATUS_RANK = {
    STATUS_NOT_COMPLIANT: 6,
    STATUS_COMPLIANT: 5,
    STATUS_INFO: 4,
    STATUS_MANUAL: 3,
    STATUS_UNKNOWN: 2,
    STATUS_NA: 1,
}


def canonical_status(value: Any) -> Optional[str]:
    """Return the status as the specs write it, or ``None`` for a word that is not a status."""

    return _STATUS_BY_WORD.get(norm(value))


def stronger_status(current: Optional[str], new: Optional[str]) -> Optional[str]:
    """Return whichever of two statuses says more about a check."""

    if _STATUS_RANK.get(new or "", 0) > _STATUS_RANK.get(current or "", 0):
        return new
    return current


def single_check_status(statuses: List[str]) -> Optional[str]:
    """Return the status of a check that should have one row, from every row that names it.

    ``Not-Compliant`` on any row stands. Rows that disagree otherwise are
    never read as ``Compliant``: the check takes the strongest of the other
    statuses, so it is not scored 1 on half an answer.
    """

    found = [status for status in statuses if status in _STATUS_RANK]
    if not found:
        return None
    if STATUS_NOT_COMPLIANT in found:
        return STATUS_NOT_COMPLIANT
    if len(set(found)) == 1:
        return found[0]
    others = [status for status in found if status != STATUS_COMPLIANT]
    return max(others, key=lambda status: _STATUS_RANK[status])


OUTCOME_MEETS = "Meets"
OUTCOME_NOT_MET = "Does not meet"
OUTCOME_NOT_SURE = "Not sure"
OUTCOME_NOT_ASSESSED = "Not assessed"
OUTCOME_NA = "N/A"
OUTCOME_CHOICES = (OUTCOME_MEETS, OUTCOME_NOT_MET, OUTCOME_NOT_SURE, OUTCOME_NOT_ASSESSED, OUTCOME_NA)
# What the questionnaire may decide for a control.
CLIENT_OUTCOMES = (OUTCOME_MEETS, OUTCOME_NOT_MET, OUTCOME_NOT_SURE, OUTCOME_NA)
NOT_SURE_SCORE = 3

FAMILY_VEEAM = "Veeam"
FAMILY_OTHER = "Other"
FAMILY_NONE = "None identified"
PRODUCT_FAMILIES = (FAMILY_VEEAM, FAMILY_OTHER, FAMILY_NONE)

ANALYZER_RUN = "Run"
ANALYZER_STATUSES = (ANALYZER_RUN, "Not run", "Not available")

CIS_POLICY_SCAN = "Policy scan run"
CIS_SNAPSHOT_ONLY = "Snapshot only"
CIS_NOT_ASSESSED = "Not assessed"
ESXI_CIS_STATUSES = (CIS_POLICY_SCAN, CIS_SNAPSHOT_ONLY, CIS_NOT_ASSESSED, "N/A")
ESXI_CIS_TARGETS = ("vCenter", "ESXi hosts")
HYPERV_BENCHMARK_CHOICES = ("Yes", "No", "N/A")


def item_key(check_id: str) -> str:
    """``VS-A2`` -> ``vs_a2``."""

    return str(check_id or "").strip().lower().replace("-", "_")


# ---------------------------------------------------------------------------
# Block A: management plane
# ---------------------------------------------------------------------------

MGMT_METRICS: "OrderedDict[str, str]" = OrderedDict(
    [
        ("mgmt_known_exploited", "Known exploited vulnerabilities on management-plane systems"),
        ("mgmt_obsolete", "Unsupported operating systems or software on management-plane systems"),
        ("mgmt_exploitable", "Exploitable or critical vulnerabilities on management-plane systems"),
        ("mgmt_domain_joined", "Virtualization management joined to the production domain"),
        ("mgmt_exposure", "Management and data-path interfaces reachable from the scanner zone"),
    ]
)

# Role as the runbook writes it -> the workbook count it adds to.
MGMT_ROLES: "OrderedDict[str, str]" = OrderedDict(
    [
        ("Hypervisor", "hypervisors"),
        ("VirtMgmt", "virt_mgmt"),
        ("Backup", "backup"),
        ("BackupStorage", "backup_storage"),
        ("Storage", "storage"),
        ("OutOfBand", "out_of_band"),
    ]
)
MGMT_ROLE_WORDS = {norm(role): role for role in MGMT_ROLES}
MGMT_CONFIDENT = ("high", "medium")
MGMT_CONFIDENCE_WORDS = ("high", "medium", "low")

MGMT_EXPOSURE_REASONS: Tuple[Tuple[str, int], ...] = (
    ("IPMI reachable (authentication weaknesses are protocol-level)", 4),
    ("Management over cleartext", 4),
    ("Backup repository reachable over a file-sharing protocol", 4),
    ("Storage data path reachable", 4),
    ("Interactive management shell reachable", 3),
    ("SNMP reachable on management-plane device", 3),
    ("Backup server exposes general-purpose remote access", 3),
    ("Management console reachable", 2),
    ("Backup control plane reachable", 2),
)
MGMT_EXPOSURE_SCORES = {norm(reason): score for reason, score in MGMT_EXPOSURE_REASONS}

# The words the Layers 1-2 spec (5.2) documents for the enumerated columns of
# the three management-plane files, lower-cased with the spaces taken out. A
# value outside them does not refuse the file: the spec has the row kept,
# counted as unrecognised and left out of scoring.
MGMT_JOINED_WORDS = ("", "yes", "no", "unknown", "notchecked")
MGMT_OBSOLETE_WORDS = ("", "yes", "no")
MGMT_KEV_WORDS = ("yes", "no", "notchecked")
MGMT_RANSOMWARE_WORDS = ("", "known", "unknown", "notchecked")
MGMT_SEVERITY_WORDS = ("", "critical", "severe", "moderate")
MGMT_NOT_CHECKED = "notchecked"

MGMT_GATE_REASON = "Not scored until the management-plane files are signed off."
MGMT_NO_INVENTORY_REASON = "Not scored: block A needs the inventory file and the assessor's sign-off."

# ---------------------------------------------------------------------------
# Block B: vSphere. ``None`` marks a check that is never scored.
# ---------------------------------------------------------------------------

VSPHERE_CHECKS: "OrderedDict[str, Tuple[str, Optional[int]]]" = OrderedDict(
    [
        ("VS-A1", ("ESXi hosts joined to Active Directory", None)),
        ("VS-A2", ("ESXi admin group is not the default", 5)),
        ("VS-A3", ("ESXi does not auto-add the AD admin group", 5)),
        ("VS-A4", ("AD group membership is revalidated promptly", 3)),
        ("VS-A5", ("ESXi release includes the CVE-2024-37085 fix", 4)),
        ("VC-01", ("vCenter version and build", None)),
        ("VC-02", ("Principals holding the Administrator role", None)),
        ("VC-03", ("vCenter administration is not delegated to broad or AD-wide groups", 5)),
        ("VC-04", ("vCenter administrators sourced from Active Directory", None)),
        ("VC-05", ("SSO identity sources", None)),
        ("VC-06", ("SSO password policy", None)),
        ("VC-07", ("SSO Administrators group", None)),
        ("VC-08", ("Appliance SSH access disabled", 3)),
        ("VC-09", ("Appliance bash shell access disabled", 3)),
        ("VC-10", ("File-based backup of vCenter is scheduled", 4)),
        ("VC-11", ("Appliance forwards logs to a remote syslog target", 3)),
        ("VC-12", ("Appliance time synchronisation uses NTP", 2)),
        ("VC-13", ("Appliance root account password expiry", 2)),
    ]
)
VS_EOL_KEY = "vs_eol"
VS_EOL_LABEL = "ESXi releases past vendor support"
VS_EOL_SCORE = 5
VS_A3_COMBINED_SCORE = 6  # VS-A2, VS-A3 and VS-A5 all Not-Compliant
VS_A5_NO_JOINED_HOST_SCORE = 3
VC_03_BROAD_SCORE = 6
VC_03_AD_WIDE_SCORE = 5

VC_03_BROAD_RE = re.compile(r"\\(Domain Users|Domain Computers|Authenticated Users|Everyone)\s*$", re.IGNORECASE)
VC_03_AD_WIDE_RE = re.compile(r"\\(Domain Admins|Enterprise Admins|ESX Admins)\s*$", re.IGNORECASE)
DEFAULT_ESX_ADMIN_GROUP = "ESX Admins"
SSO_DEFAULT_DOMAIN = "VSPHERE.LOCAL"

# ---------------------------------------------------------------------------
# Block C: Hyper-V
# ---------------------------------------------------------------------------

# What the virtual machines file documents for the two columns that are counted.
HYPERV_VM_GENERATIONS = ("1", "2")
HYPERV_VM_SECURE_BOOT = ("On", "Off", "N/A", "Unknown")

HYPERV_CHECKS: "OrderedDict[str, Tuple[str, Optional[int]]]" = OrderedDict(
    [
        ("HV-01", ("Host uses a minimal installation option", None)),
        ("HV-02", ("Host is dedicated to the Hyper-V role", 3)),
        ("HV-03", ("Host domain membership", None)),
        ("HV-04", ("Hyper-V Administrators membership is limited", 6)),
        ("HV-05", ("Local Administrators membership is limited", 6)),
        ("HV-06", ("Live migration uses a dedicated network", 3)),
        ("HV-07", ("Hyper-V Replica traffic is authenticated and encrypted", 3)),
        ("HV-08", ("Management traffic is separated from guest traffic", 3)),
        ("HV-09", ("VM storage paths are not readable by broad groups", 2)),
        ("HV-10", ("Volumes holding VM files are encrypted", 2)),
        ("HV-11", ("Code integrity is enforced with virtualization-based security", 2)),
        ("HV-12", ("Host is part of a guarded fabric", None)),
        ("HV-13", ("Antivirus exclusions for Hyper-V are configured", None)),
        ("HV-14", ("Virtual machines are generation 2", None)),
        ("HV-15", ("Secure Boot is enabled on generation 2 VMs", 3)),
        ("HV-16", ("Nested virtualization is not exposed", 2)),
        ("HV-17", ("Discrete Device Assignment is not in use", 2)),
        ("HV-18", ("Virtual TPM, shielding and migration-traffic encryption", None)),
        ("HV-19", ("Cluster communication security", 4)),
        ("HV-20", ("SCVMM management", None)),
    ]
)
HV_UNREACHABLE_ID = "HV-00"
HV_NO_MODULE_ID = "HV-00b"
# Every value the ``ID`` column of the Hyper-V results file may hold.
HYPERV_ROW_IDS: Tuple[str, ...] = (HV_UNREACHABLE_ID, HV_NO_MODULE_ID) + tuple(HYPERV_CHECKS)
# A check whose score rises when its details hold these words: key -> (words, score, count field).
HYPERV_DETAIL_RULES: Dict[str, Tuple[str, int, str]] = {
    "hv_02": ("Active Directory Domain Services", 4, "hv_02_domain_controller_hosts"),
    "hv_07": ("any authenticated server", 4, "hv_07_any_server_hosts"),
}

# ---------------------------------------------------------------------------
# Block D: backup controls
# key -> (ID, control, score when not met, evidence, meets the expectation when)
# ---------------------------------------------------------------------------

BACKUP_CONTROLS: "OrderedDict[str, Tuple[str, str, int, str, str]]" = OrderedDict(
    [
        (
            "bk_01",
            (
                "BK-01",
                "Backup product is a supported release",
                4,
                "V1, Q1",
                "A supported release with current patches.",
            ),
        ),
        (
            "bk_02",
            (
                "BK-02",
                "An immutable or offline copy exists",
                5,
                "V2, Q2",
                "At least one copy of each critical workload's backups is immutable or offline, for a period "
                "that matches the client's detection window.",
            ),
        ),
        (
            "bk_03",
            (
                "BK-03",
                "A copy exists off the primary site",
                5,
                "V3, Q3",
                "A copy exists off the primary site or offline, and it cannot be deleted from the production "
                "network by a production administrator.",
            ),
        ),
        (
            "bk_04",
            (
                "BK-04",
                "Backups are encrypted",
                3,
                "V4, Q4",
                "Backups leaving the site are encrypted, and the keys are not held only on the backup server.",
            ),
        ),
        (
            "bk_05",
            (
                "BK-05",
                "The backup configuration is itself backed up",
                3,
                "V5",
                "Enabled, encrypted, stored off the backup server.",
            ),
        ),
        (
            "bk_06",
            (
                "BK-06",
                "The backup console is protected",
                4,
                "V6, Q5",
                "MFA on for console users; four-eyes authorization on for destructive operations where the "
                "product has it; no broad groups hold the administrator role.",
            ),
        ),
        (
            "bk_07",
            (
                "BK-07",
                "Backup accounts are not over-privileged",
                5,
                "V7, Q7",
                "Services run as LocalSystem or a dedicated account; stored credentials and the accounts used "
                "to reach production systems are not Domain Admins.",
            ),
        ),
        (
            "bk_08",
            (
                "BK-08",
                "Backup infrastructure is outside the production domain",
                4,
                "V8, Q6",
                "The backup server and repositories are not joined to the production domain.",
            ),
        ),
        (
            "bk_09",
            (
                "BK-09",
                "Critical workloads have recent successful backups",
                5,
                "V9",
                "Critical workloads have successful backups in the last 30 days of sessions.",
            ),
        ),
        (
            "bk_10",
            (
                "BK-10",
                "Restores are tested",
                4,
                "V10, Q8",
                "A restore was tested within the client's stated interval, and no longer than 12 months ago.",
            ),
        ),
        (
            "bk_11",
            (
                "BK-11",
                "Recovery objectives are defined and met",
                3,
                "Q9",
                "Recovery time and recovery point objectives are defined, and the last test met them.",
            ),
        ),
        (
            "bk_12",
            (
                "BK-12",
                "Active Directory can be recovered",
                4,
                "Q10",
                "Active Directory system state is backed up and a forest recovery procedure is documented.",
            ),
        ),
        (
            "bk_13",
            (
                "BK-13",
                "Recovery credentials do not depend on Active Directory",
                4,
                "Q11",
                "Hypervisor root and backup administrator credentials are held somewhere that does not depend "
                "on Active Directory.",
            ),
        ),
        (
            "bk_14",
            (
                "BK-14",
                "Backup failures and deletions raise an alert",
                3,
                "Q12",
                "A named person or team is alerted when a job fails or a backup is deleted.",
            ),
        ),
        (
            "bk_16",
            (
                "BK-16",
                "Microsoft 365 data is backed up",
                4,
                "The Microsoft 365 part of Q1, and a screenshot from the product that backs it up",
                "Exchange Online, SharePoint and OneDrive data is covered by a backup that keeps point-in-time "
                "copies beyond what Microsoft 365 keeps by itself. Microsoft 365 Backup meets the control; note "
                "that the copy sits inside the tenant.",
            ),
        ),
    ]
)
BK_15_KEY = "bk_15"
BK_15_LABEL = "BK-15 Vendor security analyzer findings"
BK_02_NO_SURVIVING_COPY_SCORE = 6  # BK-02 and BK-03 both read "Does not meet"
# Controls a product family leaves out unless the assessor says otherwise.
FAMILY_DEFAULT_NA = {FAMILY_VEEAM: ("bk_13",), FAMILY_OTHER: ("bk_05",)}
# BK-16 applies whatever backs up the servers, so "None identified" leaves it alone.
NONE_IDENTIFIED_CONTROLS = tuple(key for key in BACKUP_CONTROLS if key != "bk_16")


def analyzer_score(failed: int) -> int:
    """BK-15: 1 with nothing failed, 3 for one to five items, 4 for six or more."""

    if failed <= 0:
        return 1
    return 3 if failed <= 5 else 4


# ---------------------------------------------------------------------------
# Metric keys and labels, in display order
# ---------------------------------------------------------------------------

MGMT_METRIC_KEYS = tuple(MGMT_METRICS)
VSPHERE_METRIC_KEYS = (
    "vs_a2",
    "vs_a3",
    "vs_a4",
    "vs_a5",
    VS_EOL_KEY,
    "vc_03",
    "vc_08",
    "vc_09",
    "vc_10",
    "vc_11",
    "vc_12",
    "vc_13",
)
HYPERV_METRIC_KEYS = tuple(
    item_key(check_id) for check_id, (_title, score) in HYPERV_CHECKS.items() if score is not None
)
BACKUP_METRIC_KEYS = tuple(sorted(list(BACKUP_CONTROLS) + [BK_15_KEY]))  # bk_01 .. bk_16
BLOCK_METRIC_KEYS: "OrderedDict[str, Tuple[str, ...]]" = OrderedDict(
    [
        ("mgmt_plane", MGMT_METRIC_KEYS),
        ("vsphere", VSPHERE_METRIC_KEYS),
        ("hyperv", HYPERV_METRIC_KEYS),
        ("backup", BACKUP_METRIC_KEYS),
    ]
)
BLOCK_LABELS: "OrderedDict[str, str]" = OrderedDict(
    [
        ("mgmt_plane", "Management plane"),
        ("vsphere", "vSphere"),
        ("hyperv", "Hyper-V"),
        ("backup", "Backup resilience"),
    ]
)
METRIC_KEYS: Tuple[str, ...] = tuple(key for keys in BLOCK_METRIC_KEYS.values() for key in keys)


def _metric_labels() -> Dict[str, str]:
    labels: Dict[str, str] = dict(MGMT_METRICS)
    for check_id, (title, _score) in list(VSPHERE_CHECKS.items()) + list(HYPERV_CHECKS.items()):
        labels[item_key(check_id)] = f"{check_id} {title}"
    labels[VS_EOL_KEY] = VS_EOL_LABEL
    for key, (control_id, title, _score, _evidence, _meets) in BACKUP_CONTROLS.items():
        labels[key] = f"{control_id} {title}"
    labels[BK_15_KEY] = BK_15_LABEL
    return labels


ITEM_LABELS: Dict[str, str] = _metric_labels()
METRIC_LABELS: Dict[str, str] = {key: ITEM_LABELS[key] for key in METRIC_KEYS}

# ---------------------------------------------------------------------------
# CAP entries (section 10). ``items`` are metric keys. A block A entry is
# raised when its sub-metric scores above 1, and only while the block's
# sign-off stands.
# ---------------------------------------------------------------------------

CAP_ENTRIES: Tuple[Tuple[Tuple[str, ...], str, str, int], ...] = (
    (
        ("mgmt_known_exploited",),
        "Virtualization or Backup Systems Have Vulnerabilities That Are Being Actively Exploited",
        "Apply the vendor updates for the listed vulnerabilities on the hypervisor, management, backup and "
        "storage systems immediately, and restrict network access to those systems until they are updated.",
        10,
    ),
    (
        ("bk_02", "bk_03"),
        "Backups Are Not Protected Against Deletion or Loss of the Primary Site",
        "Keep at least one copy of every critical backup immutable or offline for longer than the time an "
        "intrusion could go undetected, and keep a copy off the primary site that production administrators "
        "cannot delete.",
        10,
    ),
    (
        ("hv_04", "hv_05"),
        "Broad Groups Hold Administrative Control of Hyper-V Hosts",
        "Remove Domain Users, Authenticated Users, Everyone and Domain Computers from the Hyper-V "
        "Administrators and local Administrators groups on every Hyper-V host, and limit both to named "
        "administrative accounts.",
        10,
    ),
    (
        ("bk_09",),
        "Critical Workloads Do Not Have Recent Successful Backups",
        "Correct the failing backup jobs, confirm every critical workload is included in a job, and review "
        "job results daily.",
        9,
    ),
    (
        ("mgmt_obsolete", VS_EOL_KEY),
        "Virtualization or Backup Systems Run Unsupported Software",
        "Upgrade or replace the systems running software the vendor no longer supports.",
        9,
    ),
    (
        ("vs_a2", "vs_a3", "vs_a4"),
        "ESXi Hosts Grant Administration to an Active Directory Group by Default",
        "On every ESXi host, set esxAdminsGroupAutoAdd to false, clear or rename esxAdminsGroup, and set "
        "authValidateInterval to 90 or lower, as described in Broadcom KB 369707.",
        9,
    ),
    (
        ("mgmt_exploitable",),
        "Virtualization or Backup Systems Have Critical or Exploitable Vulnerabilities",
        "Apply the outstanding vendor updates on the hypervisor, management, backup and storage systems, and "
        "place them on a defined patch schedule.",
        8,
    ),
    (
        ("bk_07",),
        "Backup Accounts Hold Excessive Privileges",
        "Remove backup service accounts and stored backup credentials from Domain Admins and grant only the "
        "rights the backup product documents.",
        8,
    ),
    (
        ("vc_03",),
        "vCenter Administration Is Delegated to Broad or Domain-Wide Active Directory Groups",
        "Assign the vCenter Administrator role to a dedicated group of named administrators, remove broad "
        "groups, and consider administering vCenter from the SSO domain so that it does not depend on Active "
        "Directory.",
        8,
    ),
    (
        ("bk_08", "mgmt_domain_joined"),
        "Backup or Virtualization Management Systems Are Joined to the Production Domain",
        "Remove backup servers and repositories from the production domain or place them in a separate "
        "management domain, and use local or dedicated accounts with multifactor authentication to administer "
        "them.",
        7,
    ),
    (
        ("bk_10", "bk_11"),
        "Backup Restores Are Not Tested Against Defined Recovery Objectives",
        "Define recovery time and recovery point objectives, test a restore of critical workloads at least "
        "annually, and record whether the test met the objectives.",
        7,
    ),
    (
        ("bk_12", "bk_13"),
        "Recovery Depends on Active Directory Being Available",
        "Back up Active Directory system state, document and rehearse a forest recovery, and hold hypervisor "
        "and backup administrator credentials in a store that does not rely on Active Directory.",
        7,
    ),
    (
        ("bk_06",),
        "The Backup Console Is Not Protected by Multifactor Authentication",
        "Require multifactor authentication for backup console users, enable approval by a second "
        "administrator for destructive operations where the product supports it, and remove broad groups from "
        "backup administrator roles.",
        7,
    ),
    (
        ("bk_01",),
        "The Backup Product Is Not a Supported Release",
        "Upgrade the backup product to a supported release and apply current patches.",
        7,
    ),
    (
        ("vs_a5",),
        "ESXi Hosts Run a Release Without the CVE-2024-37085 Fix",
        "Update ESXi to 8.0 Update 3 or later; until then apply the manual settings in Broadcom KB 369707.",
        7,
    ),
    (
        ("vc_10",),
        "vCenter Server Is Not Backed Up on a Schedule",
        "Configure a scheduled file-based backup of the vCenter Server appliance to a location outside the "
        "virtual environment, and test a restore.",
        7,
    ),
    (
        ("mgmt_exposure",),
        "Management Interfaces of Virtualization, Backup and Storage Systems Are Reachable from General "
        "Network Segments",
        "Move management interfaces, out-of-band controllers and storage data paths to a dedicated management "
        "network, limit access to administrative workstations, and disable cleartext management protocols.",
        6,
    ),
    (
        ("hv_02",),
        "Hyper-V Hosts Run Additional Server Roles",
        "Move the other roles to virtual machines or separate servers so the host runs only the Hyper-V role "
        "and what its storage and clustering need.",
        6,
    ),
    (
        ("hv_06", "hv_07", "hv_19"),
        "Hyper-V Migration, Replica or Cluster Traffic Is Not Protected",
        "Restrict live migration to a dedicated network, use certificate-based authentication for Hyper-V "
        "Replica and limit it to named servers, and set the cluster security level to signed or encrypted.",
        6,
    ),
    (
        ("bk_04", "bk_05", "bk_14"),
        "Backup Encryption, Configuration Backup or Alerting Is Incomplete",
        "Encrypt backups that leave the site and hold the keys away from the backup server, back up the backup "
        "product's own configuration off the server, and alert a named team when a job fails or a backup is "
        "deleted.",
        5,
    ),
    (
        ("bk_16",),
        "Microsoft 365 Data Is Not Backed Up",
        "Back up Exchange Online, SharePoint and OneDrive data with a service that keeps point-in-time copies "
        "beyond the retention Microsoft 365 provides by itself, and test a restore from it.",
        7,
    ),
    (
        (BK_15_KEY,),
        "The Backup Product's Security Analyzer Reports Unresolved Items",
        "Review each item the vendor's security and compliance analyzer reports and implement or formally "
        "accept it.",
        5,
    ),
    (
        ("vc_08", "vc_09"),
        "Shell Access to the vCenter Appliance Is Enabled",
        "Disable SSH and bash shell access on the vCenter Server appliance and enable them only for the "
        "duration of a maintenance task.",
        5,
    ),
    (
        ("vc_11",),
        "vCenter Logs Are Not Forwarded",
        "Forward vCenter Server appliance logs to a central log server.",
        5,
    ),
    (
        ("hv_08",),
        "Hyper-V Management and Guest Traffic Share a Virtual Switch",
        "Give the management operating system a dedicated network adapter or virtual switch that virtual "
        "machines do not use.",
        5,
    ),
    (
        ("hv_15", "hv_16", "hv_17"),
        "Virtual Machine Security Features Are Not Applied Consistently",
        "Enable Secure Boot on generation 2 virtual machines, and remove nested virtualization and device "
        "assignment from virtual machines that do not need them.",
        5,
    ),
    (
        ("hv_09", "hv_10", "hv_11"),
        "Hyper-V Host Hardening Is Incomplete",
        "Move virtual machine files to a path that only administrators and the Hyper-V service can read, "
        "encrypt the volumes that hold them, and enable hypervisor-enforced code integrity.",
        4,
    ),
    (
        ("vc_12", "vc_13"),
        "vCenter Appliance Time and Account Settings Are Not Hardened",
        "Configure NTP time synchronisation and enable password expiry for the appliance root account.",
        3,
    ),
)

SHORT_ACTION_MAX = 140


def short_action(recommendation: str) -> str:
    """Return the first sentence of ``recommendation``, cut at a word to 140 characters."""

    sentence = re.split(r"(?<=[.!?])\s", " ".join(recommendation.split()), maxsplit=1)[0].strip()
    if len(sentence) <= SHORT_ACTION_MAX:
        return sentence
    cut = sentence[: SHORT_ACTION_MAX - 3]
    if " " in cut:
        cut = cut.rsplit(" ", 1)[0]
    return cut.rstrip(" ,;:-") + "..."


# The Express summary line for the entries whose recommendation does not fit
# in 140 characters. Every other entry prints its recommendation's first sentence.
SHORT_ACTIONS: Dict[str, str] = {
    "Virtualization or Backup Systems Have Vulnerabilities That Are Being Actively Exploited": (
        "Apply the vendor updates on the affected systems now and restrict network access to them until updated."
    ),
    "Backups Are Not Protected Against Deletion or Loss of the Primary Site": (
        "Keep one immutable or offline copy of critical backups, and one off site that production administrators "
        "cannot delete."
    ),
    "Broad Groups Hold Administrative Control of Hyper-V Hosts": (
        "Remove broad groups from the Hyper-V Administrators and local Administrators groups on every Hyper-V host."
    ),
    "ESXi Hosts Grant Administration to an Active Directory Group by Default": (
        "Set esxAdminsGroupAutoAdd to false and clear or rename esxAdminsGroup on every ESXi host "
        "(Broadcom KB 369707)."
    ),
    "vCenter Administration Is Delegated to Broad or Domain-Wide Active Directory Groups": (
        "Assign the vCenter Administrator role to a dedicated group of named administrators and remove broad groups."
    ),
    "Backup or Virtualization Management Systems Are Joined to the Production Domain": (
        "Take backup servers and repositories out of the production domain and administer them with dedicated "
        "accounts and MFA."
    ),
    "Backup Restores Are Not Tested Against Defined Recovery Objectives": (
        "Define recovery time and recovery point objectives and test a restore of critical workloads at least "
        "annually."
    ),
    "Recovery Depends on Active Directory Being Available": (
        "Back up Active Directory, rehearse a forest recovery, and keep recovery credentials outside Active Directory."
    ),
    "The Backup Console Is Not Protected by Multifactor Authentication": (
        "Require MFA for backup console users and remove broad groups from backup administrator roles."
    ),
    (
        "Management Interfaces of Virtualization, Backup and Storage Systems Are Reachable from General "
        "Network Segments"
    ): (
        "Move management interfaces to a dedicated management network and limit access to administrative workstations."
    ),
    "Hyper-V Hosts Run Additional Server Roles": (
        "Move the other roles to virtual machines or separate servers so the host runs only the Hyper-V role."
    ),
    "Hyper-V Migration, Replica or Cluster Traffic Is Not Protected": (
        "Restrict live migration to a dedicated network, authenticate Hyper-V Replica by certificate, and sign "
        "cluster traffic."
    ),
    "Backup Encryption, Configuration Backup or Alerting Is Incomplete": (
        "Encrypt off-site backups, back up the backup product's own configuration, and alert on failed jobs and "
        "deletions."
    ),
    "Microsoft 365 Data Is Not Backed Up": (
        "Back up Exchange Online, SharePoint and OneDrive data with a point-in-time backup service and test a restore."
    ),
    "Virtual Machine Security Features Are Not Applied Consistently": (
        "Enable Secure Boot on generation 2 virtual machines and remove nested virtualization where it is not needed."
    ),
    "Hyper-V Host Hardening Is Incomplete": (
        "Restrict and encrypt the storage that holds virtual machine files and enable hypervisor-enforced code "
        "integrity."
    ),
}


def _cap_issues() -> "OrderedDict[str, Dict[str, Any]]":
    issues: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()
    for _items, issue, recommendation, score in CAP_ENTRIES:
        issues[issue] = {
            "recommendation": recommendation,
            "score": score,
            "short_action": SHORT_ACTIONS.get(issue) or short_action(recommendation),
        }
    return issues


# Issue text -> recommendation, CAP score and short action, in the spec's order.
VIRT_BACKUP_CAP_ISSUES: "OrderedDict[str, Dict[str, Any]]" = _cap_issues()
# Issue text -> the items that raise it.
VIRT_BACKUP_CAP_ITEMS: "OrderedDict[str, Tuple[str, ...]]" = OrderedDict(
    (issue, items) for items, issue, _recommendation, _score in CAP_ENTRIES
)

# ---------------------------------------------------------------------------
# Small readers shared by the block functions
# ---------------------------------------------------------------------------

_VERSION_RE = re.compile(r"(\d+)\.(\d+)(?:\.(\d+))?")
_WHOLE_NUMBER_RE = re.compile(r"^\d+(?:\.0+)?$")


def parse_version(value: Any) -> Optional[Tuple[int, int, int]]:
    """Return ``(major, minor, update)`` from an ESXi version such as ``6.7.0``."""

    match = _VERSION_RE.search(str(value or ""))
    if not match:
        return None
    return int(match.group(1)), int(match.group(2)), int(match.group(3) or 0)


def release_unsupported(version: Optional[Tuple[int, int, int]]) -> bool:
    return version is not None and f"{version[0]}.{version[1]}" in ESXI_UNSUPPORTED_RELEASES


def whole_number(value: Any) -> Optional[int]:
    """Return a count cell as a number, or ``None`` when it does not hold one."""

    text = str(value or "").strip()
    if not _WHOLE_NUMBER_RE.match(text):
        return None
    try:
        return int(float(text))
    except (ValueError, OverflowError):
        return None


def split_list(value: Any) -> List[str]:
    """Split a ``; `` joined cell into its entries."""

    return [part.strip() for part in str(value or "").split(";") if part.strip()]
