"""Endpoint figures for cloud-managed devices, and the totals across domains.

Master spec section 7.4 and the ``endpoint_mode`` and ``endpoint_totals``
keys of 5.8. The file is ``<tenant>-endpoint-cloud.csv`` from
``EndpointAssessment.ps1`` in its Entra ID and Intune mode
(``EndpointAssessment_Cloud_Spec.md``, sections 8 and 9.2). Nothing here is
scored: the option's score stays typed by the analyst.

The Endpoint values are replaced whole when their card is saved, so every
value here is worked out again on each rebuild. Only ``endpoint_mode`` is
typed; the card posts it back.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, Mapping, Optional

from ghostwriter.rolodex.option_uploads import upload_present, upload_rows
from ghostwriter.rolodex.scoring.common import as_int, norm
from ghostwriter.rolodex.scoring.context import option_flag
from ghostwriter.rolodex.scoring.types import CellRule, OptionDefinition, UploadSpec

logger = logging.getLogger(__name__)

OPTION_ID = "internal.endpoint"
WORKBOOK_KEY = "endpoint"

MODE_AD = "ad"
MODE_CLOUD = "cloud"
MODES = (MODE_AD, MODE_CLOUD)

# The numeric figures each Endpoint domain entry holds (rolodex/workbook_entry.py).
DOMAIN_FIGURES = ("total_computers", "audited_computers", "systems_ood", "open_wifi")

# ``Sources`` joins the sources that answered for a device with ``+``.
SOURCE_KEYS = ("intune", "compliance", "defender")
_ASSESSED_SCOPE = "assessed"
# The five scopes of the spec (section 8.1). Only ``Assessed`` devices are counted.
SCOPES = ("Assessed", "Inactive", "Unmanaged-Registered", "Other-Platform", "Disabled")
_SCOPE_WORDS = {norm(scope) for scope in SCOPES}
# The three verdicts of the spec (section 8.3), and what the script writes for a device
# that is not in the ``Assessed`` scope.
VERDICTS = ("Protected", "Missing", "Unknown", "Not Assessed")
_VERDICT_KEYS = {"protected": "protected", "missing": "missing", "unknown": "unknown"}

ENDPOINT_CLOUD = UploadSpec(
    key="endpoint_cloud",
    label="Cloud-managed devices",
    artifact_key="endpoint_cloud",
    required_headers=("Scope", "Verdict", "Sources"),
    file_hint="<tenant>-endpoint-cloud.csv",
    help_text="From EndpointAssessment.ps1 in its Entra ID and Intune mode. Read in cloud mode only.",
    cell_rules={
        "Scope": CellRule("choice", SCOPES, required=True),
        "Verdict": CellRule("choice", VERDICTS),
    },
)


WIFI_SUMMARY_KEYS = ("wifi_count_str", "wifi_risk_string", "wifi_risk_string_rt")
WIFI_ENTRY_KEYS = ("open_wifi", "open_wifi_risk", "wifi_risk")
# What open wireless history is to a project: a result of its assessment,
# not collected (cloud mode), or not known to be either.
WIFI_ASSESSED = "assessed"
WIFI_CLOUD = "cloud"
WIFI_UNVERIFIED = "unverified"
# Set on a copy of the Endpoint values made for a project whose mode could
# not be established, so that whatever reads the copy holds the figures back too.
WIFI_UNVERIFIED_KEY = "wifi_unverified"


def endpoint_wifi_assessed(workbook_data: Any) -> bool:
    """Return whether open wireless network history was collected for this project.

    It is read from domain-joined computers only. In cloud mode nothing was
    collected, so a count or a risk for it, old ones included, is not a result.
    """

    area = workbook_data.get("endpoint") if isinstance(workbook_data, Mapping) else None
    if isinstance(area, Mapping) and area.get(WIFI_UNVERIFIED_KEY) is True:
        # A copy made for a project whose mode could not be established.
        return False
    mode = area.get("endpoint_mode") if isinstance(area, Mapping) else None
    return str(mode or "").strip().lower() != MODE_CLOUD


def scope_endpoint_summary(summary: Any, workbook_data: Any) -> Any:
    """Return the endpoint answers as the report may show them, on a copy.

    Where open wireless history was not collected, its count and risk are
    blank and each domain's entry loses its rating: blank, never "0" or
    "Low". What is stored is left as it is, so the values return with the mode.
    """

    if not isinstance(summary, Mapping) or endpoint_wifi_assessed(workbook_data):
        return summary
    scoped = dict(summary)
    for key in WIFI_SUMMARY_KEYS:
        if key in scoped:
            scoped[key] = ""
    entries = scoped.get("entries")
    if isinstance(entries, list):
        scoped["entries"] = [
            {key: value for key, value in entry.items() if key not in WIFI_ENTRY_KEYS}
            if isinstance(entry, Mapping)
            else entry
            for entry in entries
        ]
    return scoped


# Where else an open wireless figure is held, beside the summary above.
WIFI_FIGURE = "open_wifi"
WIFI_METRIC_KEYS = ("wifi_count",)
# Every name an open wireless figure, its risk or its evidence is held under.
WIFI_KEYS = frozenset({"wifi_count", "open_wifi", "wifi_count_str", "wifi_risk_string", "wifi_risk", "ssids"})
WIFI_CAP_ISSUES = ("Systems connecting to Open WiFi networks",)
# The workbook made from an Active Directory endpoint file. It has a sheet of
# the open networks each computer joined, so it goes where the figures go.
AD_WORKBOOK_KEYS = ("xlsx", "xlsx_base64", "xlsx_filename", "xlsx_renderer")


def project_wifi_state(project: Any, workbook_data: Any = None) -> str:
    """What open wireless history is to this project as it stands now: ``WIFI_*``.

    Open wireless history is read from domain-joined computers only, so it
    is a result of the assessment in Active Directory mode and of nothing
    in cloud mode. The mode held with the workbook decides. Where none is
    held (a project never rebuilt in the new model), the mode the scope
    gives does.

    A project scoped by Profile, Depth and Size reports the figures only on
    a mode that says Active Directory. With no mode held and none to be had
    from the scope (the resolved scope is missing, is not a mapping, has no
    flags for the option, or names a mode that is not one), nothing says
    the figures were collected: the state is ``WIFI_UNVERIFIED``, they are
    held back, and the log says why. What is stored is untouched, so they
    return with a mode. A tier project has no mode and no scope to ask, and
    its figures are reported as they always were.
    """

    if workbook_data is None:
        workbook_data = getattr(project, "workbook_data", None)
    area = workbook_data.get("endpoint") if isinstance(workbook_data, Mapping) else None
    if isinstance(area, Mapping) and area.get(WIFI_UNVERIFIED_KEY) is True:
        return WIFI_UNVERIFIED
    mode = str((area.get("endpoint_mode") if isinstance(area, Mapping) else None) or "").strip().lower()
    if mode in MODES:
        return WIFI_CLOUD if mode == MODE_CLOUD else WIFI_ASSESSED
    if not getattr(project, "is_ca_model", False):
        return WIFI_ASSESSED
    why = "holds no endpoint mode"
    try:
        resolved = project._ca_resolved()  # pylint: disable=protected-access
        flags = resolved.get("option_flags") if isinstance(resolved, Mapping) else None
        scoped = flags.get(OPTION_ID) if isinstance(flags, Mapping) else None
        scoped_mode = scoped.get("endpoint_mode") if isinstance(scoped, Mapping) else None
    except Exception as exc:
        scoped_mode = None
        why = f"could not be read ({type(exc).__name__})"
    if isinstance(scoped_mode, str) and scoped_mode.strip().lower() in MODES:
        return WIFI_CLOUD if scoped_mode.strip().lower() == MODE_CLOUD else WIFI_ASSESSED
    # Whether open wireless history was collected is not known, and a
    # figure nobody can vouch for is not reported.
    logger.warning(
        "The scope of project %s %s and none is stored with its workbook: open wireless figures are held back",
        getattr(project, "pk", None),
        why,
    )
    return WIFI_UNVERIFIED


def project_wifi_assessed(project: Any, workbook_data: Any = None) -> bool:
    """Whether open wireless history is a result of this project's assessment, as it stands now."""

    return project_wifi_state(project, workbook_data) == WIFI_ASSESSED


def scope_endpoint_workbook(workbook_data: Any, assessed: bool, *, unverified: bool = False) -> Any:
    """Return the workbook data with no open wireless figure where none was collected, on a copy.

    Each domain's figure and the total are ``None``: never 0, which would
    say that computers were looked at and none had joined an open network.

    The copy also says why, for whatever reads it after this: the mode
    (cloud), or with ``unverified`` that the mode could not be established.
    It says so even where the workbook holds no Endpoint values at all, so
    that answers kept from an earlier mode are held back with the rest.
    """

    if assessed:
        return workbook_data
    base = workbook_data if isinstance(workbook_data, Mapping) else {}
    area = base.get("endpoint")
    scoped_area = dict(area) if isinstance(area, Mapping) else {}
    if unverified:
        # The mode is not known. The copy does not claim one: it says the
        # figures are held back.
        scoped_area[WIFI_UNVERIFIED_KEY] = True
    else:
        # The mode as it stands now.
        scoped_area["endpoint_mode"] = MODE_CLOUD
    domains = scoped_area.get("domains")
    if isinstance(domains, list):
        scoped_area["domains"] = [
            {key: (None if key in WIFI_ENTRY_KEYS else value) for key, value in entry.items()}
            if isinstance(entry, Mapping)
            else entry
            for entry in domains
        ]
    totals = scoped_area.get("endpoint_totals")
    if isinstance(totals, Mapping):
        scoped_area["endpoint_totals"] = dict(totals, **{WIFI_FIGURE: None})
    scoped = dict(base)
    scoped["endpoint"] = scoped_area
    return scoped


def is_wifi_key(key: Any) -> bool:
    """Whether a key of the endpoint figures names an open wireless figure or the evidence for one."""

    name = str(key or "").strip().lower()
    return name in WIFI_KEYS or name.startswith(("wifi", "open_wifi", "ssid"))


def _without_wifi(entry: Mapping[str, Any], depth: int = 0) -> Dict[str, Any]:
    """One block of figures without the open wireless ones and without the workbook made from the file."""

    kept: Dict[str, Any] = {}
    for key, value in entry.items():
        if key in AD_WORKBOOK_KEYS or is_wifi_key(key):
            continue
        kept[key] = _without_wifi(value, depth + 1) if isinstance(value, Mapping) and depth < 3 else value
    return kept


def scope_endpoint_metrics(metrics: Any, assessed: bool) -> Any:
    """Return the figures read from each domain's endpoint file, without the open wireless ones.

    The workbook made from the file is left out with them: it lists the
    networks. The security software figures stay.

    The figures are held one block per domain. An older project holds one
    flat block instead, with the figures, their summary and the workbook
    side by side. Both are handled the same way, so that neither shape
    lets a figure through: a value that is not a block of its own is a
    figure and is dropped when its name is an open wireless one, and every
    block, whatever it is called, loses its open wireless figures. A domain
    is always a block, so a domain is never mistaken for a figure by its name.
    """

    if assessed or not isinstance(metrics, Mapping):
        return metrics
    scoped: Dict[str, Any] = {}
    for key, entry in metrics.items():
        if key in AD_WORKBOOK_KEYS:
            # An older, flat payload keeps the workbook beside the figures.
            continue
        if isinstance(entry, Mapping):
            scoped[key] = _without_wifi(entry)
        elif not is_wifi_key(key):
            scoped[key] = entry
    return scoped


def _without_networks(record: Any) -> Any:
    """A domain's record of its computers, without the open networks each one joined."""

    if not isinstance(record, Mapping):
        return record
    kept = {key: value for key, value in record.items() if not is_wifi_key(key)}
    computers = record.get("computers")
    if isinstance(computers, list):
        kept["computers"] = [
            {key: value for key, value in computer.items() if not is_wifi_key(key)}
            if isinstance(computer, Mapping)
            else computer
            for computer in computers
        ]
    return kept


def scope_endpoint_artifacts(artifacts: Any, assessed: bool) -> Any:
    """Return the artifacts with the endpoint file's open wireless evidence left out, on a copy.

    That is the figures, the workbook made from the file, and the names of
    the open networks kept with each computer of each domain.
    """

    held = artifacts.get("endpoint") if isinstance(artifacts, Mapping) else None
    if assessed or not isinstance(held, Mapping):
        return artifacts
    scoped_held = {key: value for key, value in held.items() if not is_wifi_key(key)}
    if "metrics" in held:
        scoped_held["metrics"] = scope_endpoint_metrics(held.get("metrics"), False)
    domains = held.get("domains")
    if isinstance(domains, list):
        scoped_held["domains"] = [_without_networks(record) for record in domains]
    scoped = dict(artifacts)
    scoped["endpoint"] = scoped_held
    return scoped


def _without_wifi_issues(value: Any, depth: int = 0) -> Any:
    if not isinstance(value, Mapping) or depth > 3:
        return value
    kept: Dict[str, Any] = {}
    for key, item in value.items():
        if key in WIFI_CAP_ISSUES:
            continue
        cleaned = _without_wifi_issues(item, depth + 1)
        if isinstance(item, Mapping) and item and not cleaned:
            # A domain left with no finding is not listed.
            continue
        kept[key] = cleaned
    return kept


def scope_endpoint_cap(cap: Any, assessed: bool) -> Any:
    """Return the corrective action plan without the open wireless finding where none was collected."""

    section = cap.get("endpoint") if isinstance(cap, Mapping) else None
    if assessed or not isinstance(section, Mapping):
        return cap
    scoped = dict(cap)
    cleaned = _without_wifi_issues(section)
    if cleaned:
        scoped["endpoint"] = cleaned
    else:
        scoped.pop("endpoint", None)
    return scoped


def endpoint_mode(area: Any, context: Mapping[str, Any]) -> Optional[str]:
    """Return the mode typed on the card, or the scope's mode while nothing is typed."""

    typed = area.get("endpoint_mode") if isinstance(area, Mapping) else None
    if typed in MODES:
        return typed
    scoped = option_flag(context, OPTION_ID, "endpoint_mode")
    return scoped if scoped in MODES else None


def empty_cloud() -> Dict[str, Any]:
    """The ``cloud`` block when there is nothing to count."""

    return {
        "devices_total": None,
        "protected": None,
        "missing": None,
        "unknown": None,
        "unread": None,
        "sources": {key: None for key in SOURCE_KEYS},
    }


def build_cloud(artifacts: Any, mode: Optional[str]) -> Dict[str, Any]:
    """Count the assessed devices by verdict, and the devices each source answered for.

    Only devices whose ``Scope`` is ``Assessed`` are counted. A device that
    is not Protected or Missing is Unknown; it is never counted as Missing,
    and it is never counted as Protected either: a blank verdict is Unknown.

    A row whose ``Scope`` is none of the five the tool writes cannot be said
    to be in or out of the count. It is counted in ``unread`` and nowhere
    else. When no row of the file has a scope, nothing can be counted and
    the figures are ``None``, not 0.
    """

    if mode != MODE_CLOUD or not upload_present(artifacts, ENDPOINT_CLOUD):
        return empty_cloud()
    rows = upload_rows(artifacts, ENDPOINT_CLOUD)
    unread = sum(1 for row in rows if norm(row.get("Scope")) not in _SCOPE_WORDS)
    if rows and unread == len(rows):
        nothing = empty_cloud()
        nothing["unread"] = unread
        return nothing
    cloud: Dict[str, Any] = {"devices_total": 0, "protected": 0, "missing": 0, "unknown": 0, "unread": unread}
    sources = {key: 0 for key in SOURCE_KEYS}
    for row in rows:
        if norm(row.get("Scope")) != _ASSESSED_SCOPE:
            continue
        cloud["devices_total"] += 1
        cloud[_VERDICT_KEYS.get(norm(row.get("Verdict")), "unknown")] += 1
        answered = {norm(part) for part in str(row.get("Sources") or "").split("+")}
        for key in SOURCE_KEYS:
            if key in answered:
                sources[key] += 1
    cloud["sources"] = sources
    return cloud


def build_totals(area: Any) -> Dict[str, Optional[int]]:
    """Add each per-domain figure up across the domains. An empty figure counts as 0.

    With no domain entered there is nothing to add up and every total is
    ``None``. So is the total of a figure no domain holds: nothing entered is
    not a total of 0.
    """

    domains = area.get("domains") if isinstance(area, Mapping) else None
    entries = [entry for entry in domains if isinstance(entry, Mapping)] if isinstance(domains, list) else []
    totals: Dict[str, Optional[int]] = {}
    for figure in DOMAIN_FIGURES:
        entered = [as_int(entry.get(figure), None) for entry in entries]
        entered = [number for number in entered if number is not None]
        totals[figure] = sum(entered) if entered else None
    return totals


def derive(area: Dict[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]) -> Dict[str, Any]:
    """Return ``endpoint_mode``, the ``cloud`` block and ``endpoint_totals``."""

    mode = endpoint_mode(area, context)
    totals = build_totals(area)
    if mode == MODE_CLOUD:
        # Not collected in this mode: a figure kept from an earlier one is not a total.
        totals[WIFI_FIGURE] = None
    return {
        "endpoint_mode": mode,
        "cloud": build_cloud(artifacts, mode),
        "endpoint_totals": totals,
    }


_IN_CLOUD_MODE = {"path": "endpoint_mode", "equals": MODE_CLOUD}

CARD: Dict[str, Any] = {
    "sections": [
        {
            "type": "fields",
            "title": "How the endpoints were assessed",
            "fields": [
                {
                    "path": "endpoint_mode",
                    "label": "Mode",
                    "type": "select",
                    "choices": [[MODE_AD, "Active Directory"], [MODE_CLOUD, "Entra ID and Intune (cloud)"]],
                    "help": "Filled from the project's scope until one is chosen here.",
                },
            ],
        },
        {
            "type": "notice",
            "text": "Open wireless network history is not collected in cloud mode.",
            "show_if": _IN_CLOUD_MODE,
        },
        {
            "type": "uploads",
            "title": "Cloud-managed devices",
            "keys": ["endpoint_cloud"],
            "show_if": _IN_CLOUD_MODE,
        },
        {
            "type": "metrics",
            "title": "Assessed devices",
            "show_if": _IN_CLOUD_MODE,
            "items": [
                {"path": "cloud.devices_total", "label": "Devices assessed"},
                {"path": "cloud.protected", "label": "Protected"},
                {"path": "cloud.missing", "label": "Missing enabled, up-to-date security software"},
                {"path": "cloud.unknown", "label": "Unknown"},
                {"path": "cloud.unread", "label": "Rows with no scope the file uses (not counted)"},
                {"path": "cloud.sources.intune", "label": "Devices Intune answered for"},
                {"path": "cloud.sources.compliance", "label": "Devices compliance answered for"},
                {"path": "cloud.sources.defender", "label": "Devices Defender for Endpoint answered for"},
            ],
        },
    ],
}

DEFINITIONS = (
    OptionDefinition(
        area="internal",
        option="endpoint",
        workbook_key=WORKBOOK_KEY,
        label="Endpoint",
        uploads=(ENDPOINT_CLOUD,),
        card=CARD,
        derive=derive,
    ),
)
