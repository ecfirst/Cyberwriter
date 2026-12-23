"""Manual validation results for External and Internal Nexpose (CA collection additions spec, Part A).

The assessor confirms candidate vulnerabilities by hand and records the
result in ``<site>_Validation.csv`` (runbook 5.5): one row per candidate on
a host. While a file is uploaded, the counts and the confirmed rows the
report prints come from it; without one they are what was typed on the card,
as before. What was typed is kept and comes back when the file is removed.

Nothing here is scored. The rules already read ``validated_exploitable`` and
the confirmed rows (``rule_inputs``). The file's ``Evidence`` and ``Notes``
are prose: they are kept for the analyst and never reach a report or the
client, and the file itself is not sent to the client.
"""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional, Tuple

from ghostwriter.rolodex.option_uploads import upload_present, upload_rows
from ghostwriter.rolodex.scoring.common import SOURCE_FILE, norm, prefer_file
from ghostwriter.rolodex.scoring.context import option_flag
from ghostwriter.rolodex.scoring.types import CellRule, UploadSpec

VALIDATED_COUNT_KEYS: Tuple[str, ...] = ("validated_tested", "validated_exploitable")
VALIDATED_ROWS_KEY = "validated_exploitable_rows"
NOT_TESTED_KEY = "validated_not_tested"
SOURCE_KEY = "validation_source"

TESTED_CHOICES: Tuple[str, ...] = ("Yes", "No")
RESULT_CONFIRMED = "Confirmed"
RESULT_NOT_EXPLOITABLE = "Not exploitable"
RESULT_NOT_TESTED = "Not tested"
RESULT_CHOICES: Tuple[str, ...] = (RESULT_CONFIRMED, RESULT_NOT_EXPLOITABLE, RESULT_NOT_TESTED)
# How a vulnerability was confirmed. The report prints it, so the words are fixed
# (decided 2026-12-23).
METHOD_CHOICES: Tuple[str, ...] = ("Exploit module", "Public exploit", "Manual check")
_METHODS: Dict[str, str] = {norm(method): method for method in METHOD_CHOICES}

HOST_MAX = 120
TITLE_MAX = 500
# Rows named in one warning; the rest are counted.
WARNING_EXAMPLES = 5


def validation_spec(key: str, artifact_key: str, scope: Optional[str] = None) -> UploadSpec:
    """The upload of ``<site>_Validation.csv`` for one Nexpose card."""

    return UploadSpec(
        key=key,
        label="Manual validation results",
        artifact_key=artifact_key,
        required_headers=("IP", "Title", "Tested", "Result"),
        optional_headers=(
            "Method",
            "Hostname",
            "VulnID",
            "CVEs",
            "Source",
            "Date",
            "Assessor",
            "Evidence",
            "Notes",
        ),
        file_hint="<site>_Validation.csv" if scope else "<client>_Validation.csv",
        scope=scope,
        comprehensive_only=True,
        flag="validation",
        help_text=(
            "One row per candidate vulnerability on a host, completed by the assessor. While it is uploaded "
            "the counts and the confirmed rows come from it, and the typed values are kept."
        ),
        cell_rules={
            "IP": CellRule("text", required=True),
            "Title": CellRule("text", required=True),
            "Tested": CellRule("choice", TESTED_CHOICES, required=True),
            "Result": CellRule("choice", RESULT_CHOICES, required=True),
            "Method": CellRule("choice", METHOD_CHOICES),
            "Date": CellRule("date"),
        },
        free_text_headers=("Evidence", "Notes"),
        client_export=False,
    )


def _clip(value: Any, limit: int) -> str:
    return " ".join(str(value or "").split())[:limit]


def _is(row: Mapping[str, Any], column: str, word: str) -> bool:
    return norm(row.get(column)) == norm(word)


def confirmed_row(row: Mapping[str, Any], *, scoped: bool) -> Dict[str, Any]:
    """One confirmed vulnerability as the report reads it: the host's address, the title and the method."""

    entry: Dict[str, Any] = {
        # The address, so the Internal card can match it to the sample's buckets.
        "host": _clip(row.get("IP"), HOST_MAX),
        "vulnerability": _clip(row.get("Title"), TITLE_MAX),
        "how_confirmed": _METHODS.get(norm(row.get("Method")), ""),
        "host_name": _clip(row.get("Hostname"), HOST_MAX),
    }
    if scoped:
        entry["site"] = str(row.get("_scope") or "")
    return entry


def count_rows(rows: List[Mapping[str, Any]], *, scoped: bool) -> Dict[str, Any]:
    """The counts and the confirmed rows of the uploaded files, every site's together.

    Every row names its ``Tested`` and ``Result`` in the words the file
    allows (the upload refuses any other), so every row is counted. A file
    with no rows tested nothing: its counts are 0.
    """

    return {
        "validated_tested": sum(1 for row in rows if _is(row, "Tested", "Yes")),
        "validated_exploitable": sum(1 for row in rows if _is(row, "Result", RESULT_CONFIRMED)),
        NOT_TESTED_KEY: sum(1 for row in rows if _is(row, "Tested", "No")),
        VALIDATED_ROWS_KEY: [
            confirmed_row(row, scoped=scoped) for row in rows if _is(row, "Result", RESULT_CONFIRMED)
        ],
    }


def _where(row: Mapping[str, Any], scoped: bool) -> str:
    host = _clip(row.get("IP"), HOST_MAX) or "a row with no address"
    site = str(row.get("_scope") or "")
    return f"{host} ({site})" if scoped and site else host


def _row_warning(rows: List[Mapping[str, Any]], scoped: bool, sentence: str) -> Optional[str]:
    if not rows:
        return None
    named = ", ".join(_where(row, scoped) for row in rows[:WARNING_EXAMPLES])
    more = len(rows) - WARNING_EXAMPLES
    if more > 0:
        named += f" and {more} more"
    return f"{len(rows)} {'row' if len(rows) == 1 else 'rows'} of the validation file {sentence}: {named}."


def row_warnings(rows: List[Mapping[str, Any]], *, scoped: bool) -> List[str]:
    """What the card asks the assessor to look at again (spec A.4). Nothing here refuses the file."""

    checks = (
        (
            [row for row in rows if _is(row, "Result", RESULT_CONFIRMED) and _is(row, "Tested", "No")],
            "say Confirmed with Tested = No",
        ),
        (
            [row for row in rows if _is(row, "Tested", "Yes") and _is(row, "Result", RESULT_NOT_TESTED)],
            "say Tested = Yes with a result of Not tested",
        ),
        (
            [
                row
                for row in rows
                if _is(row, "Result", RESULT_CONFIRMED) and norm(row.get("Method")) not in _METHODS
            ],
            "are Confirmed with no Method, so the report cannot say how they were confirmed",
        ),
        (
            [row for row in rows if _is(row, "Tested", "No") and not str(row.get("Notes") or "").strip()],
            "were not tested and give no reason in Notes; the runbook asks for one",
        ),
    )
    warnings: List[str] = []
    for found, sentence in checks:
        warning = _row_warning(found, scoped, sentence)
        if warning:
            warnings.append(warning)
    return warnings


def _typed_rows(value: Any) -> List[Dict[str, Any]]:
    return [dict(row) for row in value if isinstance(row, Mapping)] if isinstance(value, list) else []


def derive(
    area: Mapping[str, Any],
    artifacts: Mapping[str, Any],
    context: Mapping[str, Any],
    spec: UploadSpec,
    option_id: str,
) -> Tuple[Dict[str, Any], List[str]]:
    """Return the validation values and the card's warnings about them.

    While a validation file is uploaded the counts and rows are the file's;
    otherwise they are what was typed. ``validated_not_tested`` is known
    only from a file. A file kept from a scope that no longer takes one (an
    Express, or validation left out) is not read, as the card no longer
    offers it.
    """

    scoped = spec.scope is not None
    in_scope = bool(option_flag(context, option_id, "validation"))
    allowed = in_scope and not (spec.comprehensive_only and context.get("is_express"))
    present = allowed and upload_present(artifacts, spec)
    rows = upload_rows(artifacts, spec) if present else []
    counted = count_rows(rows, scoped=scoped) if present else None
    file_values = (
        {key: counted[key] for key in (*VALIDATED_COUNT_KEYS, VALIDATED_ROWS_KEY)} if counted is not None else None
    )
    values = prefer_file(area, (*VALIDATED_COUNT_KEYS, VALIDATED_ROWS_KEY), file_values, SOURCE_KEY)
    if values[SOURCE_KEY] != SOURCE_FILE:
        values[VALIDATED_ROWS_KEY] = _typed_rows(values[VALIDATED_ROWS_KEY])
    values[f"{VALIDATED_ROWS_KEY}_typed"] = _typed_rows(values[f"{VALIDATED_ROWS_KEY}_typed"])
    values[NOT_TESTED_KEY] = counted[NOT_TESTED_KEY] if counted is not None else None

    warnings = row_warnings(rows, scoped=scoped) if present else []
    if (
        in_scope
        and not present
        and all(values.get(key) in (None, "") for key in VALIDATED_COUNT_KEYS)
    ):
        warnings.append(
            "Validation by hand is in scope, and neither a validation file nor typed counts are recorded."
        )
    return values, warnings


def card_sections(rows_title: str, *, site_column: bool) -> List[Dict[str, Any]]:
    """The card's validation sections: the upload, what the file gives, and the typed values without one."""

    columns = [
        {"key": "host", "label": "Host"},
        {"key": "host_name", "label": "Host name"},
        {"key": "vulnerability", "label": "Vulnerability"},
        {"key": "how_confirmed", "label": "How it was confirmed"},
    ]
    if site_column:
        columns.insert(0, {"key": "site", "label": "Site"})
    from_file = {"path": SOURCE_KEY, "equals": SOURCE_FILE}
    typed = {"path": SOURCE_KEY, "not_equals": SOURCE_FILE}
    return [
        {
            "type": "uploads",
            "title": "Manual validation results",
            "keys": ["validation_results"],
            "flag": "validation",
            "comprehensive_only": True,
        },
        {
            "type": "metrics",
            "title": "Validation by hand, from the file" + (", all sites" if site_column else ""),
            "flag": "validation",
            "show_if": from_file,
            "items": [
                {"path": "validated_tested", "label": "Vulnerabilities tested by hand"},
                {"path": "validated_exploitable", "label": "Confirmed exploitable"},
                {"path": NOT_TESTED_KEY, "label": "Candidates not tested"},
            ],
        },
        {
            "type": "table",
            "title": rows_title,
            "path": VALIDATED_ROWS_KEY,
            "flag": "validation",
            "show_if": from_file,
            "empty": "No vulnerability was confirmed.",
            "columns": columns,
        },
        {
            "type": "fields",
            "title": "Validation by hand",
            "flag": "validation",
            "show_if": typed,
            "fields": [
                {"path": "validated_tested", "label": "Vulnerabilities tested by hand", "type": "number"},
                {"path": "validated_exploitable", "label": "Confirmed exploitable", "type": "number"},
            ],
        },
        {
            "type": "list",
            "title": rows_title,
            "path": VALIDATED_ROWS_KEY,
            "flag": "validation",
            "show_if": typed,
            "add_label": "Add a confirmed vulnerability",
            "help": "One row for each vulnerability confirmed. Say how it was confirmed; no passwords or keys.",
            "fields": [
                {"path": "host", "label": "Host", "type": "text", "max_length": HOST_MAX},
                {"path": "vulnerability", "label": "Vulnerability", "type": "text"},
                {"path": "how_confirmed", "label": "How it was confirmed", "type": "text"},
            ],
        },
    ]
