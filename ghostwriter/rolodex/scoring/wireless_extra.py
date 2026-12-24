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

import hashlib
import posixpath
import re
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from ghostwriter.rolodex.constants import WIRELESS_DATA_FILE_NAME_KEY
from ghostwriter.rolodex.option_uploads import upload_present, upload_rows
from ghostwriter.rolodex.scoring.common import TYPED_SUFFIX, norm, prefer_file, row_id
from ghostwriter.rolodex.scoring.context import option_flag
from ghostwriter.rolodex.scoring.facilities import (
    FACILITIES_KEY,
    NOT_STATED,
    RESERVED_NAMES,
    facility_index,
    facility_key,
    facility_rows,
    files_by_facility,
)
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
# Each facility row's identity (``option_cards``: the list's "identity").
ROW_ID_KEY = "row_id"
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
    scope="facility",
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
    scope="facility",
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
    scope="facility",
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
# The files kept per facility (CA collection additions spec D.3).
FACILITY_UPLOADS: Tuple[UploadSpec, ...] = (ROGUE_VALIDATION, PSK_CRACK, PSK_CAPTURE)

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
    rows: List[Mapping[str, Any]], facilities: List[Dict[str, Any]], facility: Optional[str] = None
) -> List[Dict[str, Any]]:
    """Return each undeclared network once, by name, with the facility whose file named it.

    A file kept for a facility names that facility. A file from before files
    were kept per facility does not say: the facility is named only when the
    project lists one.
    """

    if facility is None:
        names = [_text(entry.get("name")) for entry in facilities]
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


def _stored(artifacts: Any, spec: UploadSpec) -> Any:
    value = artifacts.get(spec.artifact_key) if isinstance(artifacts, Mapping) else None
    if spec.artifact_subkey is not None:
        value = value.get(spec.artifact_subkey) if isinstance(value, Mapping) else None
    return value


def facility_units(
    area: Mapping[str, Any], artifacts: Mapping[str, Any], spec: UploadSpec
) -> Tuple[List[Tuple[Optional[str], List[Dict[str, Any]], bool]], List[str]]:
    """Return ``(facility, rows, present)`` for each place a follow-on file is read for, and the unlisted ones.

    A project that lists no facility and holds the file as it was stored
    before files were kept per facility reads it as one place with no
    facility, as before. Otherwise every listed facility is a place, with
    its file or none, and a file held for a facility the list does not name
    (renamed or removed, or from before when more than one is listed) is a
    place of its own, named second in the result.
    """

    stored = _stored(artifacts, spec)
    index = facility_index(area)
    if not index and not isinstance(stored, Mapping):
        rows = [dict(row) for row in stored if isinstance(row, Mapping)] if isinstance(stored, list) else []
        return [(None, rows, stored is not None)], []
    held, unknown = files_by_facility(artifacts, spec, area)
    by_key = {facility_key(name): rows for name, rows in held}
    units: List[Tuple[Optional[str], List[Dict[str, Any]], bool]] = []
    for key, name in index.items():
        units.append((name, by_key[key], True) if key in by_key else (name, [], False))
    units.extend((name, rows, True) for name, rows in held if name in unknown)
    return units, unknown


def _shown(facility: Optional[str]) -> Optional[str]:
    """The facility a row is shown with: none for a file that names none."""

    return None if facility in (None, NOT_STATED) else facility


def _unlisted_warnings(
    unknown: List[str],
    label: str,
    warnings: List[str],
    units: Optional[List[Tuple[Optional[str], List[Dict[str, Any]], bool]]] = None,
    identity: Optional[Callable[[Mapping[str, Any]], str]] = None,
) -> None:
    """Warn about each file held for no listed facility, and about the rows it shares with a facility's file.

    Such a file is still counted. Uploading it again for its facility would
    count it twice, so the card asks for it to be assigned (which moves it)
    or removed (review CW-CC-05). Rows of it that are also in a listed
    facility's file (the same ``identity``) are named: both files are
    counted, and nothing here decides which of the two is right.
    """

    for name in unknown:
        if name == NOT_STATED:
            warnings.append(
                f"A {label.lower()} file was uploaded before files were kept per facility, and the project lists "
                "more than one facility. It is still counted. Assign it to its facility on this card, or remove "
                "it if its facility's file has been uploaded since."
            )
        else:
            warnings.append(
                f"A {label.lower()} file is held for {name}, which the facility list does not name. It is still "
                "counted. Assign it to a listed facility, name the facility again, or remove the file."
            )
    if not units or identity is None:
        return
    listed = [(facility, rows) for facility, rows, present in units if present and facility not in unknown]
    for facility, rows, present in units:
        if not present or facility not in unknown:
            continue
        mine = {identity(row) for row in rows} - {""}
        for other, other_rows in listed:
            shared = len(mine & {identity(row) for row in other_rows})
            if not shared:
                continue
            where = f"held for {facility}"
            if facility == NOT_STATED:
                where = "uploaded before files were kept per facility"
            warnings.append(
                f"{shared} {'entry' if shared == 1 else 'entries'} of the {label.lower()} file {where} "
                f"{'is' if shared == 1 else 'are'} also in the file of {other}. Both files are counted, so the "
                "same result may be counted twice. If they are the same results, remove one of the two files."
            )


def _rogue_state(
    rows: List[Dict[str, Any]], present: bool, not_windows: bool, warn_missing: bool, where: str, warnings: List[str]
) -> str:
    """Whether one place's validation was performed, was not possible, or was not performed."""

    rogue_rows = [row for row in rows if not is_client_equipment(row)]
    validated = [
        row for row in rogue_rows if rogue_result(row) in (RESULT_CONFIRMED, RESULT_PROBABLE, RESULT_NOT_FOUND)
    ]
    if not_windows:
        if validated:
            warnings.append(
                f"{where}The validation file holds validated rows, but the card records that addresses are not "
                "served from Windows. The results in the file are not counted."
            )
        return ROGUE_NOT_POSSIBLE
    if not present:
        if warn_missing:
            warnings.append(
                f"{where}Rogue access point validation is in scope and no validation file has been uploaded. "
                "It is recorded as not performed until one is."
            )
        return ROGUE_NOT_PERFORMED
    if rows and all(rogue_result(row) == RESULT_NOT_VALIDATED for row in rows):
        return ROGUE_NOT_POSSIBLE
    unread = sum(1 for row in rows if rogue_result(row) is None)
    compared = validated or any(rogue_result(row) == RESULT_CLIENT_EQUIPMENT for row in rows)
    if rows and not compared:
        # No row says a lease was compared. The file cannot be called a validation that found
        # nothing: with a "Not validated" row it was not possible, and otherwise nothing was read.
        if unread:
            warnings.append(
                f"{where}{unread} row(s) of the validation file carry no result the file uses "
                f"({', '.join(_ROGUE_RESULTS.values())}). No row holds a validated result, so validation "
                "is not recorded as performed."
            )
        return ROGUE_NOT_POSSIBLE if unread < len(rows) else ROGUE_NOT_PERFORMED
    return ROGUE_PERFORMED


def _raised_rogues(
    area: Mapping[str, Any], performed: List[Tuple[Optional[str], List[Dict[str, Any]]]], warnings: List[str]
) -> set:
    """The ``(facility key, BSSID)`` of each Probable row the assessor raised to confirmed, with a note.

    A raised entry that names no facility raises a Probable row of that
    BSSID at any facility.
    """

    probable = {
        (facility_key(facility) if facility else "", clean_bssid(row.get("BSSID")))
        for facility, rows in performed
        for row in rows
        if not is_client_equipment(row) and rogue_result(row) == RESULT_PROBABLE
    }
    raised: set = set()
    for entry in _typed_list(area, "rogue_raised"):
        bssid = clean_bssid(entry.get("bssid"))
        if not bssid and not _text(entry.get("note")):
            continue
        shown = _show_bssid(entry.get("bssid"))
        named = _text(entry.get("facility"), 120)
        matches = [
            place for place in probable if place[1] == bssid and (not named or place[0] == facility_key(named))
        ]
        if not bssid or not matches:
            at = f" at {named}" if named else ""
            warnings.append(
                f"The raised access point {shown}{at} is not a Probable row of the validation file, "
                "so it changes nothing."
            )
        elif not _text(entry.get("note")):
            warnings.append(f"The raised access point {shown} has no note, so it still counts as probable.")
        else:
            raised.update(matches)
    return raised


def _rogue_counts(
    facility: Optional[str], rows: List[Dict[str, Any]], raised: set, where: str, warnings: List[str]
) -> Optional[Dict[str, Any]]:
    """What one place's validation found, or ``None`` when every apparent rogue went uncounted."""

    key = facility_key(facility) if facility else ""
    shown = _shown(facility)
    rogue_rows = [row for row in rows if not is_client_equipment(row)]
    confirmed_rows: List[Dict[str, Any]] = []
    probable_rows: List[Dict[str, Any]] = []
    not_found = 0
    uncounted = 0
    validated = 0
    for row in rogue_rows:
        result = rogue_result(row)
        if result == RESULT_CONFIRMED:
            confirmed_rows.append(_rogue_row(row, raised=False, facility=shown))
        elif result == RESULT_PROBABLE:
            if (key, clean_bssid(row.get("BSSID"))) in raised:
                confirmed_rows.append(_rogue_row(row, raised=True, facility=shown))
            else:
                probable_rows.append(_rogue_row(row, match_rule=_text(row.get("MatchRule")), facility=shown))
        elif result == RESULT_NOT_FOUND:
            not_found += 1
        else:
            uncounted += 1
            continue
        validated += 1
    if uncounted:
        warnings.append(
            f"{where}{uncounted} row(s) of the validation file are not validated or carry a result that is not "
            "recognised. They are not counted."
        )
    if rogue_rows and not validated:
        # Every apparent rogue went uncounted: there is no "0 confirmed" to report.
        return None
    return {"confirmed": confirmed_rows, "probable": probable_rows, "not_found": not_found}


def _rogue_values(
    area: Mapping[str, Any],
    artifacts: Mapping[str, Any],
    context: Mapping[str, Any],
    warnings: List[str],
    facilities: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """The rogue access point validation, worked out for each facility and summed for the project.

    Each facility's file is read with that facility's answer on where
    addresses come from, and gives the facility its own result
    (``rogue_validation`` on its row). The project's validation was
    performed where any facility's was; else it was not possible where any
    facility's was not possible; else it was not performed.
    """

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

    facilities = facilities if facilities is not None else _typed_list(area, "facilities")
    rows_by_key = {facility_key(row.get("name")): row for row in facilities}
    units, unknown = facility_units(area, artifacts, ROGUE_VALIDATION)
    _unlisted_warnings(unknown, ROGUE_VALIDATION.label, warnings, units, lambda row: clean_bssid(row.get("BSSID")))
    named_places = len(units) > 1 or bool(unknown)
    states: List[str] = []
    performed: List[Tuple[Optional[str], List[Dict[str, Any]]]] = []
    networks: List[Dict[str, Any]] = []
    any_present = False
    for facility, rows, present in units:
        row = rows_by_key.get(facility_key(facility)) if facility else None
        where = f"{facility}: " if facility and named_places else ""
        if row is not None:
            not_windows = row.get(DHCP_KEY) is True
            warn_missing = row.get("rogue_count") != 0
        else:
            not_windows = area.get(DHCP_KEY) is True if facility is None else False
            warn_missing = True
        if present:
            any_present = True
            client_rows = [entry for entry in rows if is_client_equipment(entry)]
            networks.extend(_undeclared_networks(client_rows, facilities, _shown(facility)))
        state = _rogue_state(rows, present, not_windows, warn_missing, where, warnings)
        states.append(state)
        if row is not None:
            row["rogue_validation"] = state
        if state == ROGUE_PERFORMED:
            performed.append((facility, rows))
    if any_present:
        values["undeclared_networks"] = networks
        values["undeclared_count"] = len(networks)
    for state in (ROGUE_PERFORMED, ROGUE_NOT_POSSIBLE):
        if state in states:
            values["rogue_validation"] = state
            break
    if not performed:
        return values

    raised = _raised_rogues(area, performed, warnings)
    found = []
    for facility, rows in performed:
        where = f"{facility}: " if facility and named_places else ""
        counts = _rogue_counts(facility, rows, raised, where, warnings)
        if counts is not None:
            found.append(counts)
    if not found:
        return values
    values["rogue_confirmed_rows"] = [row for counts in found for row in counts["confirmed"]]
    values["rogue_probable_rows"] = [row for counts in found for row in counts["probable"]]
    values["rogue_confirmed"] = len(values["rogue_confirmed_rows"])
    values["rogue_probable"] = len(values["rogue_probable_rows"])
    values["rogue_not_found"] = sum(counts["not_found"] for counts in found)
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

    stored = _stored(artifacts, PSK_CAPTURE)
    if isinstance(stored, list):
        return _capture_exclusions(stored)
    if not upload_present(artifacts, PSK_CAPTURE):
        return None
    return _capture_exclusions(upload_rows(artifacts, PSK_CAPTURE))


def _capture_exclusions(rows: Any) -> Dict[str, bool]:
    networks: Dict[str, bool] = {}
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        name = _network_name(row.get("SSID"))
        if not name:
            continue
        note = " ".join(str(row.get("Note") or "").lower().split())
        networks[name] = networks.get(name, False) or PSK_CLIENT_EXCLUDED_NOTE in note
    return networks


def _psk_values(
    artifacts: Mapping[str, Any],
    context: Mapping[str, Any],
    warnings: List[str],
    area: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    """Return the capture and cracking result of each network, with the facility it was found at. Never a key.

    Each facility's results are matched to that facility's capture log. A key
    recovered for one network name at two facilities is one key recovered.
    """

    area = area if isinstance(area, Mapping) else {}
    if not _flag_on(context, "psk_crack"):
        return {"psk_networks": [], "psk_recovered_count": None}
    all_crack_units, unlisted = facility_units(area, artifacts, PSK_CRACK)
    crack_units = [(facility, rows) for facility, rows, present in all_crack_units if present]
    if not crack_units:
        return {"psk_networks": [], "psk_recovered_count": None}
    _unlisted_warnings(
        unlisted, PSK_CRACK.label, warnings, all_crack_units, lambda row: _network_name(row.get("SSID"))
    )
    capture_units, capture_unlisted = facility_units(area, artifacts, PSK_CAPTURE)
    _unlisted_warnings(
        capture_unlisted, PSK_CAPTURE.label, warnings, capture_units, lambda row: _network_name(row.get("SSID"))
    )
    captures = {
        facility_key(facility) if facility else "": _capture_exclusions(rows)
        for facility, rows, present in capture_units
        if present
    }
    networks: List[Dict[str, Any]] = []
    unknown = 0
    unmatched = 0
    spaced = 0
    for facility, row in ((facility, row) for facility, rows in crack_units for row in rows):
        exclusions = captures.get(facility_key(facility) if facility else "")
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
                "facility": _shown(facility),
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
    # Names as written: "Clinic" and "clinic" are two networks.
    recovered: Optional[int] = len(
        {network["ssid"] for network in networks if network["psk_cracked"] == PSK_RECOVERED}
    )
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


def reconcile_survey(artifacts: Dict[str, Any], area: Any, files: Any) -> None:
    """Keep the survey entries in step with the survey files the project holds, and name the files.

    ``files``: the project's survey workbooks (``survey_files``). An entry
    whose file is gone (deleted from the project's data files) is dropped.
    ``wireless_data_files`` then maps each facility to its file's name,
    listed facilities first in the list's order, and the older single-file
    key holds the first of them, for anything that still reads it. With no
    entry left both maps go, and the single-file key stays only where it is
    the name of a workbook held for no facility (``unassigned_alias``): it
    named one of the entries' files, which are gone (review CW-CC-03-R3).
    """

    files = list(files or ())
    held = {data_file.pk for data_file in files}
    survey = {key: entry for key, entry in survey_entries(artifacts).items() if entry.get("data_file_id") in held}
    if not survey:
        artifacts.pop(SURVEY_KEY, None)
        artifacts.pop(SURVEY_FILES_KEY, None)
        if unassigned_alias(artifacts, files) is None:
            artifacts.pop(WIRELESS_DATA_FILE_NAME_KEY, None)
        return
    order = [facility_key(row.get("name")) for row in facility_rows(area)]
    keys = [key for key in order if key in survey] + [key for key in survey if key not in order]
    artifacts[SURVEY_KEY] = {key: survey[key] for key in keys}
    names = {_text(survey[key].get("facility")) or key: _text(survey[key].get("file_name")) for key in keys}
    artifacts[SURVEY_FILES_KEY] = names
    artifacts[WIRELESS_DATA_FILE_NAME_KEY] = next(iter(names.values()))


def survey_files(project: Any) -> List[Any]:
    """The survey workbooks a project holds (its wireless data files), by row number."""

    from ghostwriter.rolodex.workbook import WIRELESS_DATA_REQUIREMENT_SLUG

    if not getattr(project, "pk", None):
        return []
    return list(project.data_files.filter(requirement_slug=WIRELESS_DATA_REQUIREMENT_SLUG).order_by("pk"))


def unassigned_files(files: Any, survey: Mapping[str, Any]) -> List[Any]:
    """The workbooks of ``files`` held for no facility (uploaded before surveys were kept per facility).

    A file whose row names a facility is never one, with or without an
    entry: a map-less project holding only such files has no survey from
    before (review CW-CC-03-R3). Nor is a file an entry of ``survey`` claims.
    """

    claimed = {entry.get("data_file_id") for entry in survey.values() if isinstance(entry, Mapping)}
    return [
        data_file
        for data_file in files or ()
        if data_file.pk not in claimed and survey_file_facility(getattr(data_file, "requirement_context", "")) is None
    ]


_STORAGE_SUFFIX = re.compile(r"_[A-Za-z0-9]{7}$")


def names_file(name: Any, data_file: Any) -> bool:
    """Whether ``name``, an uploaded file's name, is the name ``data_file`` was stored under (review CW-CC-03-R3).

    As storage names an upload: the name's valid form (``get_valid_name``),
    or where that was taken, or too long for the field, its stem (cut to
    fit) with ``_`` and seven letters or digits after it. Nothing is made
    up: a name that is not the stored file's is not that file's.
    """

    text = str(name or "").strip().replace("\\", "/").rsplit("/", 1)[-1]
    file = getattr(data_file, "file", None)
    stored = str(getattr(file, "name", "") or "")
    if not text or not stored:
        return False
    try:
        wanted = file.storage.get_valid_name(text)
    except Exception:  # pylint: disable=broad-except
        return False
    folder, _, stored_name = stored.rpartition("/")
    if stored_name == wanted:
        return True
    root, ext = posixpath.splitext(wanted)
    stem, stored_ext = posixpath.splitext(stored_name)
    if stored_ext != ext or not _STORAGE_SUFFIX.search(stem):
        return False
    cut = stem[:-8]
    if cut == root:
        return True
    # Cut short only where the whole name would not have fitted.
    max_length = getattr(getattr(file, "field", None), "max_length", None)
    whole = f"{folder}/{root}{stem[-8:]}{ext}" if folder else f"{root}{stem[-8:]}{ext}"
    return bool(cut) and root.startswith(cut) and max_length is not None and len(whole) > max_length


def unassigned_alias(artifacts: Any, files: Any) -> Optional[str]:
    """The single-file key, where it is the name of a survey workbook held for no facility; else ``None``.

    Where the project keeps no survey per facility, that key may still name
    a facility's workbook since removed (review CW-CC-03-R3): a file still
    held does not show that the key is its name, so the name is checked
    against the files themselves.
    """

    alias = artifacts.get(WIRELESS_DATA_FILE_NAME_KEY) if isinstance(artifacts, Mapping) else None
    if not isinstance(alias, str) or not alias.strip():
        return None
    for data_file in unassigned_files(files, survey_entries(artifacts)):
        if names_file(alias, data_file):
            return alias
    return None


def listed_surveys(artifacts: Any, area: Any) -> Dict[str, Dict[str, Any]]:
    """The survey entries of the facilities the list names now, in the list's order (review CW-CC-03-R2).

    Matched by the facility's cleaned, case-folded name, as the counts take
    them. An entry kept for a facility the list no longer names (renamed or
    removed) stays with the project for the analyst, and is none of them.
    ``area`` is the Wireless area as stored: every rebuild stores the list
    it worked from there, the engagement package's names included.
    """

    survey = {facility_key(key): entry for key, entry in survey_entries(artifacts).items()}
    return {key: survey[key] for key in facility_index(area) if key in survey}


def report_surveys(artifacts: Any, area: Any, files: Any) -> Tuple[Dict[str, Dict[str, Any]], List[Any]]:
    """What a report and the client's ZIP take of the survey workbooks: ``(entries, unassigned)``.

    ``entries``: the listed facilities' entries whose file is held, in the
    list's order (``listed_surveys``). ``unassigned``: the workbooks held for
    no facility that no entry claims (``unassigned_files``), by row number;
    the ZIP delivers them unnamed. A file held for a facility without an
    entry, or for one the list no longer names, is neither (reviews
    CW-CC-03-R2, CW-CC-03-R3).
    """

    files = list(files or ())
    held = {data_file.pk for data_file in files}
    entries = {
        key: entry for key, entry in listed_surveys(artifacts, area).items() if entry.get("data_file_id") in held
    }
    return entries, unassigned_files(files, survey_entries(artifacts))


def report_survey(artifacts: Dict[str, Any], area: Any, files: Any) -> None:
    """Hold a report's copy of the survey keys to what the client's ZIP delivers (reviews CW-CC-03-R2, -R3).

    ``files``: the project's survey workbooks (``survey_files``).
    ``wireless_survey`` keeps the listed facilities' entries whose file is
    held (``report_surveys``), ``wireless_data_files`` their file names, and
    the older single-file key the first of them, as ``reconcile_survey``
    names it. With no such entry, the single-file key stays only where it is
    the name of a delivered workbook held for no facility (``names_file``),
    a survey from before; else all three go. So no key names a file the
    report does not take, nor one the project no longer holds.
    """

    entries, unassigned = report_surveys(artifacts, area, files)
    alias = artifacts.get(WIRELESS_DATA_FILE_NAME_KEY)
    for key in (SURVEY_KEY, SURVEY_FILES_KEY, WIRELESS_DATA_FILE_NAME_KEY):
        artifacts.pop(key, None)
    if entries:
        artifacts[SURVEY_KEY] = entries
        names = {_text(entry.get("facility")) or key: _text(entry.get("file_name")) for key, entry in entries.items()}
        artifacts[SURVEY_FILES_KEY] = names
        artifacts[WIRELESS_DATA_FILE_NAME_KEY] = next(iter(names.values()))
    elif any(names_file(alias, data_file) for data_file in unassigned):
        artifacts[WIRELESS_DATA_FILE_NAME_KEY] = alias


def facilities_without_survey(area: Any, artifacts: Any, holds_unassigned: bool) -> List[str]:
    """What the report's list of missing files says of the survey workbooks: one line per facility without one.

    ``holds_unassigned``: whether the project holds a survey workbook from
    before surveys were kept per facility (``unassigned_files``); a workbook
    held for a facility is none (review CW-CC-03-R3). With no facility
    listed, or with only such a survey, the project needs one workbook, as
    before.
    """

    survey = survey_entries(artifacts)
    rows = facility_rows(area)
    if not rows or (not survey and holds_unassigned):
        return [] if holds_unassigned else ["Wireless Data file"]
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


def _adapt_rows(rows: List[Dict[str, Any]], area: Mapping[str, Any]) -> List[Dict[str, Any]]:
    """Bring facility rows written before the typed counts were kept apart into the shape read now.

    A row with no ``<count>_typed`` key has its counts typed under the old
    names: they are copied there, a count of 0 as 0 and an empty one as
    empty. "Addresses are not served from Windows" was one answer for the
    project; it is asked per facility, and an answer kept from before is
    given to every facility while no row answers it yet. A row already in
    the new shape is left as it is, so this can run any number of times.
    """

    answered = any(DHCP_KEY in row for row in rows)
    legacy_dhcp = isinstance(area, Mapping) and area.get(DHCP_KEY) is True and not answered
    for index, row in enumerate(rows):
        for key in FACILITY_COUNT_KEYS:
            if f"{key}{TYPED_SUFFIX}" not in row:
                row[f"{key}{TYPED_SUFFIX}"] = _optional_int(row.get(key))
        if legacy_dhcp:
            row[DHCP_KEY] = True
        if row_id(row.get(ROW_ID_KEY)) is None:
            row[ROW_ID_KEY] = _first_row_id(index, row)
    return rows


def _first_row_id(index: int, row: Mapping[str, Any]) -> str:
    """The identity of a row stored without one: the same wherever it is worked out from the same stored list.

    The page, a save checked against the stored list and the rebuild that
    stores it all give a row the same identity, so the page can carry it
    through a rename or a reorder before it is stored (review CW-CC-04-R1).
    """

    digest = hashlib.sha256(f"{index}:{facility_key(row.get('name'))}".encode("utf-8")).hexdigest()
    return f"f{digest[:24]}"


def adapt_stored_area(area: Any) -> Dict[str, Any]:
    """The Wireless card's stored values in the shape the card reads now (review CW-CC-04).

    Applied to what the page shows and to the stored rows a save of the
    card is matched against (``option_cards``), so a project not worked out
    again since the counts were kept apart shows its typed counts, its
    answer and each row's identity, and a save keeps what its page did not
    post. The rebuild stores the same shape. Nothing stored is changed here.
    """

    adapted = dict(area) if isinstance(area, Mapping) else {}
    rows = facility_rows(adapted)
    if rows:
        adapted[FACILITIES_KEY] = _adapt_rows(rows, adapted)
    return adapted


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

    rows = _adapt_rows(facility_rows(area) or package_facilities(context), area)
    survey = survey_entries(artifacts)
    surveyed = False
    for row in rows:
        entry = survey.get(facility_key(row.get("name")))
        surveyed = surveyed or entry is not None
        for key in FACILITY_COUNT_KEYS:
            typed = _optional_int(row.get(f"{key}{TYPED_SUFFIX}"))
            row[f"{key}{TYPED_SUFFIX}"] = typed
            row[key] = _optional_int(entry.get(key)) if entry is not None else typed
        row["survey_file"] = _text(entry.get("file_name")) if entry is not None else ""
        row[DHCP_KEY] = row.get(DHCP_KEY) is True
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


def _completeness_warnings(
    facilities: List[Dict[str, Any]], area: Mapping[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]
) -> List[str]:
    """What the wireless evidence still lacks, facility by facility (CA collection additions spec D.5)."""

    warnings: List[str] = []
    wifi_sites = option_flag(context, OPTION_ID, "wifi_sites")
    if isinstance(wifi_sites, int) and not isinstance(wifi_sites, bool) and len(facilities) < wifi_sites:
        named = f"{wifi_sites} {'facility' if wifi_sites == 1 else 'facilities'}"
        missing = "the missing facility" if wifi_sites - len(facilities) == 1 else "the missing facilities"
        warnings.append(
            f"The scope names {named} with wireless to survey, and the facility list holds "
            f"{len(facilities)}. Add {missing}."
        )
    if not facilities:
        return warnings
    survey = survey_entries(artifacts)
    if survey or not artifacts.get(WIRELESS_DATA_FILE_NAME_KEY):
        missing = [row["name"] for row in facilities if facility_key(row.get("name")) not in survey]
        if missing:
            warnings.append(f"No survey workbook is held for: {', '.join(missing)}.")
    if context.get("is_express"):
        return warnings
    if _flag_on(context, "psk_crack"):
        crack_units, _unlisted = facility_units(area, artifacts, PSK_CRACK)
        cracked = {facility_key(facility) for facility, _rows, present in crack_units if facility and present}
        if any(facility is None and present for facility, _rows, present in crack_units):
            cracked = {facility_key(row.get("name")) for row in facilities}
        missing = [
            row["name"]
            for row in facilities
            if (row.get("psk_count") or 0) > 0 and facility_key(row.get("name")) not in cracked
        ]
        if missing:
            warnings.append(
                f"Pre-shared key networks were surveyed and no cracking results are held for: {', '.join(missing)}."
            )
    from ghostwriter.rolodex.workbook import scoping_option_selected

    if scoping_option_selected(context.get("scoping"), "wireless", "segmentation"):
        tested = {
            facility_key(entry.get("facility"))
            for entry in area.get("segmentation_facilities") or []
            if isinstance(entry, Mapping) and entry.get("reach")
        }
        missing = [
            row["name"]
            for row in facilities
            if (row.get("open_count") or 0) > 0 and facility_key(row.get("name")) not in tested
        ]
        if missing:
            warnings.append(
                "Open networks were surveyed and no guest network segmentation result is recorded for: "
                f"{', '.join(missing)}."
            )
    return warnings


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
    values.update(_rogue_values(area, artifacts, context, warnings, facilities))
    values.update(_psk_values(artifacts, context, warnings, area))
    if context.get("is_ca_model"):
        warnings.extend(_completeness_warnings(facilities, area, artifacts, context))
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
            "identity": ROW_ID_KEY,
            "reserved": list(RESERVED_NAMES),
            "reserved_message": (
                '"Not stated" holds the files uploaded before files were kept per facility. '
                "Give the facility another name."
            ),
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
                {"path": "facility", "label": "Facility (blank for any)", "type": "text", "max_length": 120},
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
    adapt_stored=adapt_stored_area,
)

DEFINITIONS: Tuple[OptionDefinition, ...] = (WIRELESS_WALKTHRU,)
