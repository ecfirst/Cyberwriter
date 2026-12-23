"""Wireless walkthrough additions (model spec 7.9 and the wireless rows of 5.8).

Data and a card only: the rogue access point validation file, the facility
list, and the pre-shared key capture and cracking results. The option's score
stays where it is today.

Each facility is surveyed on its own (CA collection additions spec, Part D).
A facility's survey workbook gives its four counts, which then stand in for
what was typed on its row; the typed counts are kept and come back when the
workbook is removed. While any facility has a workbook, the project's four
counts are the sums over the facilities: rows of the survey sheets, one per
access point, as a single survey has always been counted.

Nothing here holds a key. The cracking results file never carries one, and
the columns that describe a recovered key are not read from it.

A count is of the rows that say so. A row whose result is none of the words
its tool writes is counted in no result, and when no row of a file can be
read the counts are ``None``: "0 confirmed" and "0 recovered" are never
worked out from rows that could not be read.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Mapping, Optional, Tuple

from ghostwriter.rolodex.constants import WIRELESS_DATA_FILE_NAME_KEY
from ghostwriter.rolodex.option_uploads import upload_present, upload_rows
from ghostwriter.rolodex.scoring.common import TYPED_SUFFIX, norm, prefer_file
from ghostwriter.rolodex.scoring.context import option_flag
from ghostwriter.rolodex.scoring.facilities import facility_key, facility_rows
from ghostwriter.rolodex.scoring.types import CellRule, OptionDefinition, UploadSpec

OPTION_ID = "wireless.walkthru"
WORKBOOK_KEY = "wireless"

ROGUE_PERFORMED = "performed"
ROGUE_NOT_PERFORMED = "not_performed"
ROGUE_NOT_POSSIBLE = "not_possible"

RESULT_CONFIRMED = "Confirmed"
RESULT_PROBABLE = "Probable"
RESULT_NOT_FOUND = "Not found"
RESULT_CLIENT_EQUIPMENT = "Client equipment"
RESULT_NOT_VALIDATED = "Not validated"
_ROGUE_RESULTS: Dict[str, str] = {
    norm(result): result
    for result in (
        RESULT_CONFIRMED,
        RESULT_PROBABLE,
        RESULT_NOT_FOUND,
        RESULT_CLIENT_EQUIPMENT,
        RESULT_NOT_VALIDATED,
    )
}
# How ``rogue_validate.py`` marks the client's own equipment in ``RogueReason``.
CLIENT_GEAR_REASON_PREFIX = "unapproved ssid on client gear"

PSK_RESULTS: Tuple[str, ...] = ("Recovered", "Resisted", "No usable capture", "Not attempted")
PSK_RECOVERED = "Recovered"
PSK_CAPTURES: Tuple[str, ...] = ("pmkid", "handshake", "unverified", "none")
PSK_METHODS: Tuple[str, ...] = ("kismet", "request", "listen", "disconnect")
_PSK_RESULTS: Dict[str, str] = {norm(result): result for result in PSK_RESULTS}
# What ``psk_crack.sh`` writes for a network whose run was stopped before it finished. It is
# not one of the four results of the spec: the network is neither recovered nor resisted.
PSK_IN_PROGRESS = "In progress"

FACILITY_COUNT_KEYS: Tuple[str, ...] = ("open_count", "psk_count", "hidden_count", "rogue_count")
# What each facility's survey workbook gave (``data_artifacts``), by facility key, and the
# file name held for each facility, by name. Written by the survey upload (rolodex/views.py).
SURVEY_KEY = "wireless_survey"
SURVEY_FILES_KEY = "wireless_data_files"
# Where the project's four counts came from: the facilities' workbooks, or what was typed.
COUNTS_SOURCE_KEY = "facility_counts_source"
COUNTS_SOURCE_WORD = "facilities"
DHCP_KEY = "rogue_not_windows_dhcp"
# The engagement package's answer naming the facilities (``ca_scope.PACKAGE_ANSWER_SCHEMA``).
PACKAGE_FACILITIES_ID = "WLS-01"

ROGUE_VALIDATION = UploadSpec(
    key="rogue_validation",
    label="Rogue access point validation",
    artifact_key="wireless_rogue_validation",
    required_headers=("BSSID", "SSID", "Result"),
    optional_headers=("RogueReason", "MatchRule", "LeaseIP", "LeaseHostName", "Scope"),
    file_hint="<client>_Rogue-Validation.csv",
    flag="rogue_validation",
    help_text="Written by rogue_validate.py from the survey's rogue list and the DHCP leases.",
    cell_rules={"Result": CellRule("choice", tuple(_ROGUE_RESULTS.values()), required=True)},
    free_text_headers=("RogueReason",),
)

# ``KeyLength`` and ``KeyClasses`` describe a recovered key. They are left out
# on purpose, so they are dropped when the file is uploaded.
PSK_CRACK = UploadSpec(
    key="psk_crack",
    label="Pre-shared key capture and cracking results",
    artifact_key="wireless_psk_crack",
    required_headers=("SSID", "Capture", "Method", "Result"),
    optional_headers=(
        "Crypt",
        "Tier",
        "CandidatesTried",
        "Seconds",
        "RatePerSecond",
        "TiersRun",
        "TiersSkipped",
    ),
    file_hint="<client>_PSK-Crack.csv",
    flag="psk_crack",
    exact_headers=("SSID",),
    help_text="Written by psk_crack.sh on the survey device. The file never holds a key.",
    cell_rules={
        "Capture": CellRule("choice", PSK_CAPTURES),
        "Method": CellRule("choice", PSK_METHODS),
        "Result": CellRule("choice", PSK_RESULTS + (PSK_IN_PROGRESS,), required=True),
        "CandidatesTried": CellRule("number"),
        "Seconds": CellRule("number"),
    },
)

# The capture step's own file. Only its ``Note`` is read here: it is where the
# tool records that the client asked for no device on a network to be disconnected.
PSK_CAPTURE = UploadSpec(
    key="psk_capture",
    label="Pre-shared key capture log",
    artifact_key="wireless_psk_capture",
    required_headers=("SSID", "Capture", "Method"),
    optional_headers=("BSSID", "DisconnectsSent", "CapturedAt", "Note"),
    file_hint="<client>_PSK-Capture.csv",
    flag="psk_crack",
    help_text=(
        "Written by psk_capture.sh on the survey device. Optional: it says which networks the "
        "client excluded from disconnection."
    ),
    cell_rules={
        "Capture": CellRule("choice", PSK_CAPTURES),
        "Method": CellRule("choice", PSK_METHODS),
        "DisconnectsSent": CellRule("count"),
    },
    free_text_headers=("Note",),
    exact_headers=("SSID",),
)
# How the capture tool notes a network the client excluded from disconnection.
PSK_CLIENT_EXCLUDED_NOTE = "client excluded"

# Each tier of psk_crack.sh in the words a report uses: "recovered in ... using <tier>".
PSK_TIER_LABELS: Dict[str, str] = {
    "1": "a list of likely keys built from details of the organization",
    "2": "a published list of common wireless keys",
    "3": "dates and local phone numbers",
    "4": "an extended list of phone numbers and common passwords",
}
_PSK_TIER_NAMES: Dict[str, str] = {"targeted": "1", "common": "2", "numbers": "3", "extended": "4"}
_TIER_RE = re.compile(r"^(?:tier)?([1-4])(?:\.|:|-)?(?:targeted|common|numbers|extended)?$")

_NOT_HEX_RE = re.compile(r"[^0-9A-Fa-f]")


def clean_bssid(value: Any) -> str:
    """Return a hardware address as upper-case hex digits, however it was written."""

    return _NOT_HEX_RE.sub("", str(value or "")).upper()


def _show_bssid(value: Any) -> str:
    digits = clean_bssid(value)
    if len(digits) == 12:
        return ":".join(digits[index : index + 2] for index in range(0, 12, 2))
    return digits[:24] or "with no BSSID"


def _text(value: Any, limit: int = 255) -> str:
    return str(value or "").strip()[:limit]


def _optional_int(value: Any) -> Optional[int]:
    if isinstance(value, bool) or value in (None, ""):
        return None
    try:
        number = float(str(value).strip())
    except (TypeError, ValueError):
        return None
    if number != number or number < 0 or number == float("inf"):
        return None
    return int(number)


def _flag_on(context: Mapping[str, Any], name: str) -> bool:
    """Return ``True`` when a Comprehensive-only item of the walkthrough is in scope."""

    return bool(option_flag(context, OPTION_ID, name)) and not context.get("is_express")


def _typed_list(area: Mapping[str, Any], key: str) -> List[Dict[str, Any]]:
    value = area.get(key)
    return [dict(row) for row in value if isinstance(row, Mapping)] if isinstance(value, list) else []


def rogue_result(row: Mapping[str, Any]) -> Optional[str]:
    """Return a row's result as the spec writes it, or ``None`` for a value it does not list."""

    return _ROGUE_RESULTS.get(norm(row.get("Result")))


def is_client_equipment(row: Mapping[str, Any]) -> bool:
    """Return ``True`` for a network the client did not declare, broadcast by their own equipment.

    With no leases to compare, ``rogue_validate.py`` writes these rows as
    ``Not validated`` too; the reason column still says what they are. It
    says so as well on a row whose result cannot be read, and the undeclared
    network is a finding either way.
    """

    result = rogue_result(row)
    if result == RESULT_CLIENT_EQUIPMENT:
        return True
    reason = " ".join(str(row.get("RogueReason") or "").lower().split())
    return result in (RESULT_NOT_VALIDATED, None) and reason.startswith(CLIENT_GEAR_REASON_PREFIX)


def _rogue_row(row: Mapping[str, Any], **extra: Any) -> Dict[str, Any]:
    entry = {
        "ssid": _text(row.get("SSID")),
        "bssid": _show_bssid(row.get("BSSID")),
        "address": _text(row.get("LeaseIP"), 64),
        "host_name": _text(row.get("LeaseHostName")),
        "scope": _text(row.get("Scope")),
    }
    entry.update(extra)
    return entry


def _undeclared_networks(
    rows: List[Mapping[str, Any]], facilities: List[Dict[str, Any]]
) -> List[Dict[str, Any]]:
    """Return each undeclared network once, by name. The file does not say which facility."""

    names = [_text(facility.get("name")) for facility in facilities]
    names = [name for name in names if name]
    facility = names[0] if len(names) == 1 else None
    networks: List[Dict[str, Any]] = []
    seen: List[str] = []
    for row in rows:
        name = _text(row.get("SSID"))
        identity = f"ssid:{name}" if name else f"bssid:{clean_bssid(row.get('BSSID'))}"
        if identity in seen:
            continue
        seen.append(identity)
        networks.append({"name": name, "facility": facility})
    return networks


def _rogue_values(
    area: Mapping[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any], warnings: List[str]
) -> Dict[str, Any]:
    values: Dict[str, Any] = {
        "rogue_validation": ROGUE_NOT_PERFORMED,
        "rogue_confirmed": None,
        "rogue_probable": None,
        "rogue_not_found": None,
        "undeclared_count": None,
        "undeclared_networks": [],
        "rogue_confirmed_rows": [],
        "rogue_probable_rows": [],
    }
    if not _flag_on(context, "rogue_validation"):
        return values

    present = upload_present(artifacts, ROGUE_VALIDATION)
    rows = upload_rows(artifacts, ROGUE_VALIDATION) if present else []
    not_windows = area.get("rogue_not_windows_dhcp") is True

    client_rows = [row for row in rows if is_client_equipment(row)]
    rogue_rows = [row for row in rows if not is_client_equipment(row)]
    if present:
        networks = _undeclared_networks(client_rows, _typed_list(area, "facilities"))
        values["undeclared_networks"] = networks
        values["undeclared_count"] = len(networks)

    validated = [
        row for row in rogue_rows if rogue_result(row) in (RESULT_CONFIRMED, RESULT_PROBABLE, RESULT_NOT_FOUND)
    ]
    if not_windows:
        values["rogue_validation"] = ROGUE_NOT_POSSIBLE
        if validated:
            warnings.append(
                "The validation file holds validated rows, but the card records that addresses are not "
                "served from Windows. The results in the file are not counted."
            )
        return values
    if not present:
        warnings.append(
            "Rogue access point validation is in scope and no validation file has been uploaded. "
            "It is recorded as not performed until one is."
        )
        return values
    if rows and all(rogue_result(row) == RESULT_NOT_VALIDATED for row in rows):
        values["rogue_validation"] = ROGUE_NOT_POSSIBLE
        return values
    unread = sum(1 for row in rows if rogue_result(row) is None)
    compared = validated or any(rogue_result(row) == RESULT_CLIENT_EQUIPMENT for row in rows)
    if rows and not compared:
        # No row says a lease was compared. The file cannot be called a validation that found
        # nothing: with a "Not validated" row it was not possible, and otherwise nothing was read.
        if unread < len(rows):
            values["rogue_validation"] = ROGUE_NOT_POSSIBLE
        if unread:
            warnings.append(
                f"{unread} row(s) of the validation file carry no result the file uses "
                f"({', '.join(_ROGUE_RESULTS.values())}). No row holds a validated result, so validation "
                "is not recorded as performed."
            )
        return values

    values["rogue_validation"] = ROGUE_PERFORMED
    probable_bssids = {
        clean_bssid(row.get("BSSID")) for row in rogue_rows if rogue_result(row) == RESULT_PROBABLE
    }
    raised: List[str] = []
    for entry in _typed_list(area, "rogue_raised"):
        bssid = clean_bssid(entry.get("bssid"))
        if not bssid and not _text(entry.get("note")):
            continue
        shown = _show_bssid(entry.get("bssid"))
        if not bssid or bssid not in probable_bssids:
            warnings.append(
                f"The raised access point {shown} is not a Probable row of the validation file, "
                "so it changes nothing."
            )
        elif not _text(entry.get("note")):
            warnings.append(f"The raised access point {shown} has no note, so it still counts as probable.")
        elif bssid not in raised:
            raised.append(bssid)

    confirmed_rows: List[Dict[str, Any]] = []
    probable_rows: List[Dict[str, Any]] = []
    not_found = 0
    uncounted = 0
    for row in rogue_rows:
        result = rogue_result(row)
        if result == RESULT_CONFIRMED:
            confirmed_rows.append(_rogue_row(row, raised=False))
        elif result == RESULT_PROBABLE:
            if clean_bssid(row.get("BSSID")) in raised:
                confirmed_rows.append(_rogue_row(row, raised=True))
            else:
                probable_rows.append(_rogue_row(row, match_rule=_text(row.get("MatchRule"))))
        elif result == RESULT_NOT_FOUND:
            not_found += 1
        else:
            uncounted += 1
    if uncounted:
        warnings.append(
            f"{uncounted} row(s) of the validation file are not validated or carry a result that is not "
            "recognised. They are not counted."
        )
    if rogue_rows and not validated:
        # Every apparent rogue went uncounted: there is no "0 confirmed" to report.
        return values
    values["rogue_confirmed"] = len(confirmed_rows)
    values["rogue_probable"] = len(probable_rows)
    values["rogue_not_found"] = not_found
    values["rogue_confirmed_rows"] = confirmed_rows
    values["rogue_probable_rows"] = probable_rows
    return values


def psk_tier_label(value: Any) -> Optional[str]:
    """Return a cracking tier in a report's words, or ``None`` for a value that names no tier."""

    text = norm(value)
    if text in _PSK_TIER_NAMES:
        return PSK_TIER_LABELS[_PSK_TIER_NAMES[text]]
    match = _TIER_RE.match(text)
    return PSK_TIER_LABELS[match.group(1)] if match else None


def _network_name(value: Any) -> str:
    """A network's name exactly as both files write it.

    The tools key a network on the bytes of its name (``psk_helper.py``,
    ``ssid_key``) and write it to both files untouched, so nothing is
    trimmed or folded here: case and a space at either end are part of the
    name. Only an empty cell is no name.
    """

    return value if isinstance(value, str) else ("" if value is None else str(value))


def _spaced_name(name: str) -> bool:
    return bool(name) and name != name.strip()


def psk_capture_exclusions(artifacts: Mapping[str, Any]) -> Optional[Dict[str, bool]]:
    """Return, for each network in the capture log, whether the client excluded it from disconnection.

    ``None`` with no capture log. A network is in the map only when the log
    has a row for it: ``True`` once any of its access points carries the
    note, ``False`` when none does. A network the log does not mention is
    not in the map, which is not the same as "not excluded", and a row with
    no name answers for no network. Names are matched as written: "Clinic"
    and "clinic" are two networks.
    """

    if not upload_present(artifacts, PSK_CAPTURE):
        return None
    networks: Dict[str, bool] = {}
    for row in upload_rows(artifacts, PSK_CAPTURE):
        name = _network_name(row.get("SSID"))
        if not name:
            continue
        note = " ".join(str(row.get("Note") or "").lower().split())
        networks[name] = networks.get(name, False) or PSK_CLIENT_EXCLUDED_NOTE in note
    return networks


def _psk_values(
    artifacts: Mapping[str, Any], context: Mapping[str, Any], warnings: List[str]
) -> Dict[str, Any]:
    """Return the capture and cracking result of each network. Never a key."""

    if not _flag_on(context, "psk_crack") or not upload_present(artifacts, PSK_CRACK):
        return {"psk_networks": [], "psk_recovered_count": None}
    networks: List[Dict[str, Any]] = []
    unknown = 0
    exclusions = psk_capture_exclusions(artifacts)
    unmatched = 0
    spaced = 0
    for row in upload_rows(artifacts, PSK_CRACK):
        # Blank unless the capture log has a row for this very network.
        name = _network_name(row.get("SSID"))
        excluded = None if exclusions is None or not name else exclusions.get(name)
        if exclusions is not None and excluded is None:
            unmatched += 1
        if _spaced_name(name):
            spaced += 1
        captured = norm(row.get("Capture"))
        method = norm(row.get("Method"))
        cracked = _PSK_RESULTS.get(norm(row.get("Result")))
        if cracked is None:
            unknown += 1
        tier = _text(row.get("Tier"), 40) or None
        networks.append(
            {
                # As written: the name is the network's identity.
                "ssid": name[:255],
                "crypt": _text(row.get("Crypt"), 64),
                "psk_captured": captured if captured in PSK_CAPTURES else None,
                "psk_method": method if method in PSK_METHODS else None,
                "psk_cracked": cracked,
                "psk_tier": tier,
                "psk_tier_label": psk_tier_label(tier),
                "psk_seconds": _optional_int(row.get("Seconds")),
                "psk_candidates_tried": _optional_int(row.get("CandidatesTried")),
                "psk_tiers_run": _text(row.get("TiersRun"), 120) or None,
                "psk_tiers_skipped": _text(row.get("TiersSkipped"), 120) or None,
                "psk_disconnected": method == "disconnect",
                "psk_disconnect_excluded": excluded,
            }
        )
    if unknown:
        warnings.append(
            f"{unknown} row(s) of the cracking results file carry a result that is not "
            f"{', '.join(PSK_RESULTS[:-1])} or {PSK_RESULTS[-1]} (a run that did not finish is one). "
            "They are not counted as resisted."
        )
    if unmatched:
        warnings.append(
            f"{unmatched} network(s) in the cracking results have no row in the capture log, so whether the "
            "client excluded them from disconnection is not known. Names are matched exactly as written."
        )
    if spaced:
        warnings.append(
            f"{spaced} network name(s) in the cracking results begin or end with a space. The space is part of "
            "the name: such a network is matched only to a capture log row written the same way."
        )
    recovered: Optional[int] = sum(1 for network in networks if network["psk_cracked"] == PSK_RECOVERED)
    if networks and unknown == len(networks):
        # No row holds a result: "0 recovered" would rest on nothing.
        recovered = None
    return {"psk_networks": networks, "psk_recovered_count": recovered}


def survey_entries(artifacts: Any) -> Dict[str, Dict[str, Any]]:
    """What each facility's survey workbook gave, by facility key."""

    value = artifacts.get(SURVEY_KEY) if isinstance(artifacts, Mapping) else None
    if not isinstance(value, Mapping):
        return {}
    return {str(key): dict(entry) for key, entry in value.items() if isinstance(entry, Mapping)}


# How a survey workbook's ``ProjectDataFile`` names its facility: ``requirement_context``
# is "wireless data: <facility>". A file from before surveys were kept per facility
# says "wireless data" alone.
SURVEY_CONTEXT = "wireless data"


def survey_context(facility: str) -> str:
    return f"{SURVEY_CONTEXT}: {facility}"


def survey_file_facility(context: Any) -> Optional[str]:
    """The facility key a survey file is held for, or ``None`` for a file that names none."""

    prefix = f"{SURVEY_CONTEXT}:"
    text = str(context or "")
    if not text.startswith(prefix):
        return None
    return facility_key(text[len(prefix):]) or None


def reconcile_survey(artifacts: Dict[str, Any], area: Any, file_ids: Any) -> None:
    """Keep the survey entries in step with the survey files the project holds, and name the files.

    An entry whose file is gone (deleted from the project's data files) is
    dropped. ``wireless_data_files`` then maps each facility to its file's
    name, listed facilities first in the list's order, and the older
    single-file key holds the first of them, for anything that still reads
    it. With no entry left, both keys are left as they are.
    """

    survey = survey_entries(artifacts)
    held = {int(file_id) for file_id in file_ids or ()}
    survey = {key: entry for key, entry in survey.items() if entry.get("data_file_id") in held}
    if not survey:
        artifacts.pop(SURVEY_KEY, None)
        artifacts.pop(SURVEY_FILES_KEY, None)
        if not held:
            artifacts.pop(WIRELESS_DATA_FILE_NAME_KEY, None)
        return
    order = [facility_key(row.get("name")) for row in facility_rows(area)]
    keys = [key for key in order if key in survey] + [key for key in survey if key not in order]
    artifacts[SURVEY_KEY] = {key: survey[key] for key in keys}
    names = {_text(survey[key].get("facility")) or key: _text(survey[key].get("file_name")) for key in keys}
    artifacts[SURVEY_FILES_KEY] = names
    artifacts[WIRELESS_DATA_FILE_NAME_KEY] = next(iter(names.values()))


def facilities_without_survey(area: Any, artifacts: Any, holds_a_file: bool) -> List[str]:
    """What the report's list of missing files says of the survey workbooks: one line per facility without one.

    With no facility listed, or with only a survey from before surveys were
    kept per facility, the project needs one workbook, as before.
    """

    survey = survey_entries(artifacts)
    rows = facility_rows(area)
    if not rows or (not survey and holds_a_file):
        return [] if holds_a_file else ["Wireless Data file"]
    missing: List[str] = []
    for row in rows:
        name = _text(row.get("name"), 120)
        if name and facility_key(name) not in survey:
            missing.append(f"Wireless Data file for {name}")
    return missing


def package_facilities(context: Mapping[str, Any]) -> List[Dict[str, Any]]:
    """The facilities the engagement package names (WLS-01), as rows of the facility list."""

    answers = context.get("package_answers") if isinstance(context, Mapping) else None
    named = answers.get(PACKAGE_FACILITIES_ID) if isinstance(answers, Mapping) else None
    rows: List[Dict[str, Any]] = []
    for entry in named if isinstance(named, list) else []:
        if isinstance(entry, Mapping) and _text(entry.get("name")):
            rows.append({"name": _text(entry.get("name"), 120), "address": _text(entry.get("address"), 200)})
    return rows


def _total(values: List[Optional[int]]) -> Optional[int]:
    """The sum, or ``None`` while any part is not known: a total short of a facility is not a total."""

    if not values or any(value is None for value in values):
        return None
    return sum(values)  # type: ignore[arg-type]


def facility_values(
    area: Mapping[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Return the facility rows with the counts in use, and the project's own counts where the workbooks set them.

    A row's counts are its survey workbook's when it has one, else what was
    typed (``<count>_typed``). A row from before the counts were kept apart
    has its counts copied there once. While the list is empty it is filled
    from the engagement package (WLS-01), so the assessor starts from the
    names the client gave.

    The second value is empty while no facility has a workbook and the
    project's counts are as typed: nothing of the area is touched. Once one
    has, it holds the four sums (``None`` while a facility has neither a
    workbook nor a typed count), and when the last workbook goes it puts
    back what was typed (``common.prefer_file``).
    """

    rows = facility_rows(area) or package_facilities(context)
    survey = survey_entries(artifacts)
    # "Addresses are not served from Windows" was one answer for the project; it is asked per
    # facility. An answer kept from before is given to every facility, once.
    legacy_dhcp = area.get(DHCP_KEY) is True and not any(DHCP_KEY in row for row in rows)
    surveyed = False
    for row in rows:
        for key in FACILITY_COUNT_KEYS:
            if f"{key}{TYPED_SUFFIX}" not in row:
                row[f"{key}{TYPED_SUFFIX}"] = _optional_int(row.get(key))
        entry = survey.get(facility_key(row.get("name")))
        surveyed = surveyed or entry is not None
        for key in FACILITY_COUNT_KEYS:
            typed = _optional_int(row.get(f"{key}{TYPED_SUFFIX}"))
            row[f"{key}{TYPED_SUFFIX}"] = typed
            row[key] = _optional_int(entry.get(key)) if entry is not None else typed
        row["survey_file"] = _text(entry.get("file_name")) if entry is not None else ""
        row[DHCP_KEY] = True if legacy_dhcp else row.get(DHCP_KEY) is True
    project: Dict[str, Any] = {}
    if surveyed or area.get(COUNTS_SOURCE_KEY) == COUNTS_SOURCE_WORD:
        totals = {key: _total([row[key] for row in rows]) for key in FACILITY_COUNT_KEYS} if surveyed else None
        project = prefer_file(area, FACILITY_COUNT_KEYS, totals, COUNTS_SOURCE_KEY, file_word=COUNTS_SOURCE_WORD)
    return rows, project


def _survey_warnings(rows: List[Dict[str, Any]], artifacts: Mapping[str, Any]) -> List[str]:
    """A survey workbook held for a facility the list no longer has (renamed or removed)."""

    listed = {facility_key(row.get("name")) for row in rows}
    orphaned = [
        _text(entry.get("facility")) or key
        for key, entry in survey_entries(artifacts).items()
        if key not in listed
    ]
    if not orphaned:
        return []
    return [
        "A survey workbook is held for a facility the list no longer has: "
        + ", ".join(orphaned)
        + ". Its counts are not used. Name the facility again, or remove its workbook."
    ]


def derive_wireless_extra(
    area: Dict[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]
) -> Dict[str, Any]:
    """Work the uploaded files, the survey workbooks and the typed lists into the wireless values."""

    warnings: List[str] = []
    facilities, project_counts = facility_values(area, artifacts, context)
    values: Dict[str, Any] = {
        "client_networks": bool(option_flag(context, OPTION_ID, "client_networks")),
        "facilities": facilities,
        "rogue_raised": _typed_list(area, "rogue_raised"),
        # True when every facility answers it; as stored while the list is empty.
        DHCP_KEY: all(row[DHCP_KEY] for row in facilities) if facilities else area.get(DHCP_KEY) is True,
    }
    values.update(project_counts)
    warnings.extend(_survey_warnings(facilities, artifacts))
    values.update(_rogue_values(area, artifacts, context, warnings))
    values.update(_psk_values(artifacts, context, warnings))
    values["warnings"] = warnings
    return values


CARD: Dict[str, Any] = {
    "intro": "Facilities, rogue access point validation and pre-shared key capture results.",
    "sections": [
        {
            "type": "list",
            "title": "Facilities",
            "path": "facilities",
            "unique": "name",
            "add_label": "Add facility",
            "help": (
                "One row per facility surveyed. Name each facility before uploading its survey workbook "
                "or its files. The counts typed here are used only while the facility has no survey workbook."
            ),
            "fields": [
                {"path": "name", "label": "Facility", "type": "text", "max_length": 120},
                {"path": "address", "label": "Address", "type": "text"},
                {"path": "open_count_typed", "label": "Open (typed)", "type": "number"},
                {"path": "psk_count_typed", "label": "PSK (typed)", "type": "number"},
                {"path": "hidden_count_typed", "label": "Hidden (typed)", "type": "number"},
                {"path": "rogue_count_typed", "label": "Rogue (typed)", "type": "number"},
                {
                    "path": DHCP_KEY,
                    "label": "Addresses are not served from Windows",
                    "type": "checkbox",
                    "flag": "rogue_validation",
                    "help": "Tick when a firewall, router or other product hands out addresses at this "
                    "facility. Validation there is then recorded as not possible.",
                },
            ],
        },
        {
            "type": "table",
            "title": "Facilities: the counts in use",
            "path": "facilities",
            "empty": "No facilities yet.",
            "columns": [
                {"key": "name", "label": "Facility"},
                {"key": "survey_file", "label": "Survey workbook"},
                {"key": "open_count", "label": "Open"},
                {"key": "psk_count", "label": "PSK"},
                {"key": "hidden_count", "label": "Hidden"},
                {"key": "rogue_count", "label": "Rogue"},
            ],
        },
        {
            "type": "uploads",
            "title": "Rogue access point validation",
            "keys": ["rogue_validation"],
            "flag": "rogue_validation",
        },
        {
            "type": "metrics",
            "title": "Validation result",
            "flag": "rogue_validation",
            "items": [
                {"path": "rogue_validation", "label": "Validation"},
                {"path": "rogue_confirmed", "label": "Confirmed on the network"},
                {"path": "rogue_probable", "label": "Probable"},
                {"path": "rogue_not_found", "label": "Not found"},
                {"path": "undeclared_count", "label": "Undeclared networks on client equipment"},
            ],
        },
        {
            "type": "table",
            "title": "Probable rows to review",
            "path": "rogue_probable_rows",
            "flag": "rogue_validation",
            "empty": "No probable rows.",
            "columns": [
                {"key": "bssid", "label": "BSSID"},
                {"key": "ssid", "label": "Network"},
                {"key": "match_rule", "label": "Matched on"},
                {"key": "host_name", "label": "Lease host name"},
                {"key": "address", "label": "Lease address"},
                {"key": "scope", "label": "Scope"},
            ],
        },
        {
            "type": "list",
            "title": "Probable rows raised to confirmed",
            "path": "rogue_raised",
            "stamp": True,
            "flag": "rogue_validation",
            "add_label": "Raise a probable row",
            "help": "Give the BSSID of a Probable row and say why it is confirmed. "
            "A row with no note is not raised.",
            "fields": [
                {"path": "bssid", "label": "BSSID", "type": "text", "max_length": 32},
                {"path": "note", "label": "Why it is confirmed", "type": "text"},
            ],
        },
        {
            "type": "table",
            "title": "Undeclared networks on client equipment",
            "path": "undeclared_networks",
            "flag": "rogue_validation",
            "empty": "None.",
            "columns": [
                {"key": "name", "label": "Network"},
                {"key": "facility", "label": "Facility"},
            ],
        },
        {
            "type": "uploads",
            "title": "Pre-shared key capture and cracking",
            "keys": ["psk_crack", "psk_capture"],
            "flag": "psk_crack",
        },
        {
            "type": "table",
            "title": "Result per network",
            "path": "psk_networks",
            "flag": "psk_crack",
            "empty": "No results uploaded yet.",
            "columns": [
                {"key": "ssid", "label": "Network"},
                {"key": "psk_captured", "label": "Capture"},
                {"key": "psk_method", "label": "Method"},
                {"key": "psk_cracked", "label": "Result"},
                {"key": "psk_tier", "label": "Tier"},
                {"key": "psk_disconnect_excluded", "label": "Excluded from disconnection"},
                {"key": "psk_seconds", "label": "Seconds"},
                {"key": "psk_candidates_tried", "label": "Candidates tried"},
            ],
        },
        {"type": "warnings", "title": "To check", "path": "warnings"},
    ],
}

WIRELESS_WALKTHRU = OptionDefinition(
    area="wireless",
    option="walkthru",
    workbook_key=WORKBOOK_KEY,
    label="Wireless walkthrough: validation and key capture",
    uploads=(ROGUE_VALIDATION, PSK_CRACK, PSK_CAPTURE),
    card=CARD,
    derive=derive_wireless_extra,
)

DEFINITIONS: Tuple[OptionDefinition, ...] = (WIRELESS_WALKTHRU,)
