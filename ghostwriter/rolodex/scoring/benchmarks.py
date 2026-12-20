"""CIS benchmark results typed on the cards (model spec 7.7 and the benchmark rows of 5.8).

Data and cards only. Each cloud platform is an option of its own and all five
keep their values in the ``cloud_config`` area, under ``platforms.<platform>``.
The operating system benchmark adds three typed values to ``system_config``,
and the database benchmark add-on keeps one row per instance in
``db_benchmark``. No option here is scored in code.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Mapping, Optional, Set, Tuple

from ghostwriter.rolodex.benchmark_catalog import (
    MAX_FILES_PER_UPLOAD,
    default_benchmark_title,
    platform_summary,
    summary_unavailable,
)
from ghostwriter.rolodex.numbers import MAX_COUNT, finite_number, whole_number
from ghostwriter.rolodex.scoring.context import option_flag
from ghostwriter.rolodex.scoring.types import OptionDefinition

CLOUD_WORKBOOK_KEY = "cloud_config"
SYSTEM_WORKBOOK_KEY = "system_config"
DB_WORKBOOK_KEY = "db_benchmark"

PLATFORMS: Tuple[str, ...] = ("m365", "azure", "aws", "oci", "gcp")
PLATFORM_LABELS: Dict[str, str] = {
    "m365": "Microsoft 365",
    "azure": "Azure",
    "aws": "AWS",
    "oci": "OCI",
    "gcp": "GCP",
}

# The platform spelled out, as the report's appendix names each benchmark workbook.
PLATFORM_EXPORT_LABELS: Dict[str, str] = {
    "m365": "Microsoft 365",
    "azure": "Microsoft Azure",
    "aws": "Amazon Web Services",
    "oci": "Oracle Cloud Infrastructure",
    "gcp": "Google Cloud Platform",
}


def benchmark_export_name(subject: str) -> str:
    """Return the supplemental workbook name of a benchmark, as the report's appendix has it."""

    return f"Detailed {subject} Benchmark Assessment"


CIS_LEVELS: Tuple[str, ...] = ("1", "1+2")
# The wording of model spec 5.8.
CIS_LEVEL_LABELS: Dict[str, str] = {"1": "Level 1", "1+2": "Levels 1 and 2"}
CIS_LEVEL_CHOICES = [[level, CIS_LEVEL_LABELS[level]] for level in CIS_LEVELS]

COUNT_KEYS: Tuple[str, ...] = ("pass", "fail", "manual", "not_assessed")
# Where a platform's counts come from: the scripts' result files, or what was typed.
SOURCE_FILES = "files"
SOURCE_TYPED = "typed"
# Card flags, set for each platform as the scoring context is built.
FLAG_UPLOADED = "results_uploaded"
FLAG_TYPED = "results_typed"
# Long enough for the four Azure benchmarks named together.
BENCHMARK_NAME_MAX = 300
# The pass and fail counts the system configuration area already holds.
SYSTEM_PASS_KEY = "average_pass"
SYSTEM_FAIL_KEY = "average_fail"

_REF_SPLIT_RE = re.compile(r"[,;\r\n]+")


def typed_count(value: Any) -> Optional[int]:
    """Return a typed count as a whole number, or ``None`` when nothing usable was typed."""

    # A fraction is not cut down to a whole number, and infinity is not a count.
    return whole_number(value)


def typed_average(value: Any) -> Optional[float]:
    """Return a typed average, which may carry a fraction, or ``None``."""

    return finite_number(value, minimum=0, maximum=MAX_COUNT)


def benchmark_name(value: Any) -> Optional[str]:
    """Return the typed name and version of a benchmark on one line, or ``None`` when there is none."""

    text = " ".join(str(value).split()) if isinstance(value, str) else ""
    return text[:BENCHMARK_NAME_MAX] or None


def checked_total(passed: Any, failed: Any) -> Optional[int]:
    """Return pass plus fail, or ``None`` unless both are known."""

    passed = typed_count(passed)
    failed = typed_count(failed)
    if passed is None or failed is None:
        return None
    return passed + failed


def _average_total(passed: Any, failed: Any) -> Optional[Any]:
    """Return average pass plus average fail, whole when it is whole; ``None`` unless both are known."""

    passed, failed = typed_average(passed), typed_average(failed)
    if passed is None or failed is None:
        return None
    total = passed + failed
    return int(total) if total == int(total) else round(total, 2)


def clean_cis_level(value: Any) -> Optional[str]:
    text = "".join(str(value).split()) if value not in (None, "") else ""
    return text if text in CIS_LEVELS else None


def parse_cis_refs(value: Any) -> List[str]:
    """Return CIS item numbers from a list, or from text split on commas and new lines."""

    if isinstance(value, (list, tuple)):
        parts = [str(item) for item in value if item is not None]
    elif isinstance(value, str):
        parts = _REF_SPLIT_RE.split(value)
    else:
        parts = []
    refs: List[str] = []
    seen: Set[str] = set()
    for part in parts:
        ref = part.strip()
        if ref and ref not in seen:
            seen.add(ref)
            refs.append(ref)
    return refs


def platforms_in_scope(context: Mapping[str, Any]) -> List[str]:
    """Return the cloud platforms selected in the project's scoping, in the fixed order."""

    scoping = context.get("scoping") if isinstance(context, Mapping) else None
    cloud = scoping.get("cloud") if isinstance(scoping, Mapping) else None
    if not isinstance(cloud, Mapping) or not cloud.get("selected", True):
        return []
    return [platform for platform in PLATFORMS if cloud.get(platform)]


def _platform_entry(
    existing: Any, prefill: Any, results: Any = None, platform: Optional[str] = None
) -> Dict[str, Any]:
    """Return one platform's block: what was typed, then the values worked out from it."""

    entry: Dict[str, Any] = dict(existing) if isinstance(existing, Mapping) else {}
    level = clean_cis_level(entry.get("cis_level"))
    if level is None:
        # The level sold is offered until the assessor chooses one.
        level = clean_cis_level(prefill)
    entry["cis_level"] = level
    for key in COUNT_KEYS:
        entry[key] = typed_count(entry.get(key))
    entry["benchmark"] = benchmark_name(entry.get("benchmark"))
    entry.setdefault("failed_cis_refs", None)
    _apply_result_files(entry, results, platform)
    entry["cis_level_label"] = CIS_LEVEL_LABELS.get(level or "")
    entry["checked"] = checked_total(entry["pass"], entry["fail"])
    entry["failed_cis_refs_list"] = parse_cis_refs(entry.get("failed_cis_refs"))
    return entry


def _apply_result_files(entry: Dict[str, Any], results: Any, platform: Optional[str]) -> None:
    """Fill a platform's counts from its uploaded result files, where there are any.

    A check counts by its final status: the script's, or the one an analyst
    gave a check the script left Unknown or Manual. One still to be decided
    is "manual" or "not assessed", and is in neither the pass nor the fail
    count. With no file the typed counts stand; counts left from files that
    were since removed are cleared, so they are not read as typed.
    """

    # The name this function filled in last time. While the box still holds
    # it, nobody has typed another, and it follows the files.
    filled = benchmark_name(entry.get("benchmark_filled"))
    untouched = entry.get("benchmark") is None or entry.get("benchmark") == filled
    # Counts are worked out here: whatever was said of them while they could not be is over.
    entry.pop("stale", None)
    if summary_unavailable(results):
        # Files are held and were not counted: no count, and nothing typed in their place.
        entry["source"] = SOURCE_FILES
        for key in COUNT_KEYS:
            entry[key] = None
        entry["failed_cis_refs"] = None
        entry["not_applicable"] = None
        entry["unresolved"] = None
        entry["provisional"] = True
        entry["stale"] = True
        entry["runs"] = []
        entry["result_warnings"] = [STALE_COUNTS_WARNING]
        return
    if not isinstance(results, Mapping):
        if entry.get("source") == SOURCE_FILES:
            for key in COUNT_KEYS:
                entry[key] = None
            entry["failed_cis_refs"] = None
            if untouched:
                entry["benchmark"] = None
        entry["benchmark_filled"] = None
        entry["source"] = SOURCE_TYPED
        entry["not_applicable"] = None
        entry["unresolved"] = None
        entry["provisional"] = False
        entry["runs"] = []
        entry["result_warnings"] = []
        return
    entry["source"] = SOURCE_FILES
    entry["pass"] = int(results.get("compliant") or 0)
    entry["fail"] = int(results.get("not_compliant") or 0)
    entry["manual"] = int(results.get("manual") or 0)
    entry["not_assessed"] = int(results.get("unknown") or 0)
    entry["not_applicable"] = int(results.get("na") or 0)
    entry["unresolved"] = entry["manual"] + entry["not_assessed"]
    refs = [str(ref) for ref in results.get("failed_refs") or []]
    entry["failed_cis_refs"] = ", ".join(refs) if refs else None
    entry["runs"] = [dict(run) for run in results.get("runs") or [] if isinstance(run, Mapping)]
    # Counts that include the rows of result files nobody has compared with the scripts' own.
    entry["provisional"] = bool(results.get("unreconciled_files"))
    if untouched:
        entry["benchmark"] = benchmark_name(uploaded_benchmark_titles(entry["runs"], platform))
        entry["benchmark_filled"] = entry["benchmark"]
    entry["result_warnings"] = result_warnings(entry, results)


def uploaded_benchmark_titles(runs: Any, platform: Optional[str]) -> Optional[str]:
    """The name and version of each benchmark a result file was uploaded for, in the catalog's order.

    One name for most platforms. Azure has four benchmarks, and the report
    names the ones assessed.
    """

    titles: List[str] = []
    for run in runs or []:
        for benchmark in run.get("benchmarks") or []:
            title = f"{benchmark.get('name')} v{benchmark.get('version')}"
            if benchmark.get("name") and title not in titles:
                titles.append(title)
    if not titles:
        return default_benchmark_title(platform) if platform else None
    return "; ".join(titles)


def result_warnings(entry: Mapping[str, Any], results: Mapping[str, Any]) -> List[str]:
    """What an analyst should know about the uploaded result files before the report goes out."""

    warnings: List[str] = []
    unresolved = int(entry.get("unresolved") or 0)
    if unresolved:
        warnings.append(
            f"{unresolved} check(s) are still Unknown or Manual. Give each a final status in Review checks; "
            "until then they are in neither the pass nor the fail count."
        )
    for run in entry.get("runs") or []:
        for benchmark in run.get("benchmarks") or []:
            missing = benchmark.get("missing_areas") or []
            if missing:
                warnings.append(
                    f"{run.get('run')}: no result file for {', '.join(str(label) for label in missing)} "
                    f"({benchmark.get('name')}). Those areas are left out of the workbook."
                )
        without = [str(name) for name in run.get("benchmarks_without_files") or []]
        if without and run.get("benchmarks"):
            warnings.append(
                f"{run.get('run')}: no result file at all for {', '.join(without)}. If those benchmarks were "
                "assessed, upload their files. If they were not, record that in Preview report; until then "
                "the workbook says its coverage is not verified."
            )
    external = int(results.get("external_missing") or 0)
    if external:
        warnings.append(
            f'{external} check(s) say "See external results" and their .txt file is not uploaded.'
        )
    unverified = int(results.get("external_unverified") or 0)
    if unverified:
        warnings.append(
            f"{unverified} long-details file(s) were kept before files were tied to one check, so whose file "
            "each is was never recorded. Attach each to its check again in Review checks."
        )
    unchecked = int(results.get("unchecked_files") or 0)
    if unchecked:
        warnings.append(
            f"{unchecked} result file(s) were read before rows were checked against the list of checks the "
            "benchmark's script writes. Upload them again; until then the workbook is marked DRAFT."
        )
    unreconciled = int(results.get("unreconciled_files") or 0) - unchecked
    if unreconciled > 0:
        warnings.append(
            f"{unreconciled} result file(s) are not verified. A file in the scripts' own layout does not mark "
            "where a check ends, so it is not relied on as read: settle the rows in doubt, compare each file "
            "with the one the script wrote and record that in Review checks. Until then the counts here are "
            "provisional and the workbook is marked DRAFT."
        )
    # What the files' reader was unsure of. It is kept with each file, so it
    # is said here every time the card is drawn, not only when the file arrives.
    notes = results.get("parse_notes")
    doubtful = int(results.get("doubtful_checks") or 0)
    if doubtful:
        warnings.append(
            f"{doubtful} check(s) could not be read with certainty from their result file and are held as "
            "Unknown. Compare them with the script's file in Review checks and decide them."
        )
    if isinstance(notes, Mapping):
        if int(notes.get("embedded_lines") or 0) or int(notes.get("stray_lines") or 0):
            warnings.append(
                "Some lines of the result files look like checks and were kept inside the details of another "
                "check. Compare the number of checks with the script's files."
            )
        if int(notes.get("unread_statuses") or 0):
            warnings.append(
                f"{int(notes['unread_statuses'])} check(s) carried a status the scripts do not write and are "
                "held as Unknown."
            )
        if int(notes.get("odd_rows") or 0):
            warnings.append(f"{int(notes['odd_rows'])} check(s) are not laid out as the scripts write them.")
        if int(notes.get("split_doubt") or 0):
            warnings.append(
                f"{int(notes['split_doubt'])} check(s) hold more quoted columns than a row has, so where they "
                "or the check before them end is not certain."
            )
        if int(notes.get("number_breaks") or 0):
            warnings.append(
                f"{int(notes['number_breaks'])} check(s) carry no CIS number or one from another section than "
                "most of their file. Compare them with the script's file."
            )
        if int(notes.get("unlisted_checks") or 0):
            warnings.append(
                f"{int(notes['unlisted_checks'])} row(s) do not carry the title of a check the benchmark's "
                "script writes. Decide each in Review checks, or set it aside as not being a check."
            )
        if int(notes.get("repeated_checks") or 0):
            warnings.append(
                f"{int(notes['repeated_checks'])} row(s) carry a CIS number another row of their file carries. "
                "Decide each in Review checks, or set it aside as not being a check."
            )
        if int(notes.get("cut_rows") or 0):
            warnings.append(f"{int(notes['cut_rows'])} check(s) were longer than Cyberwriter keeps and were cut.")
    elif int(results.get("unread_statuses") or 0):
        warnings.append(
            f"{int(results['unread_statuses'])} check(s) carried a status the scripts do not write and are "
            "held as Unknown."
        )
    if int(results.get("level2_rows") or 0) and entry.get("cis_level") == "1":
        warnings.append(
            "The results hold Level 2 checks and the level assessed is Level 1. Check the level, or upload a "
            "Level 1 run."
        )
    return warnings


def derive_cloud_benchmarks(
    area: Dict[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]
) -> Dict[str, Any]:
    """Rebuild ``platforms`` and ``benchmarks``; add up pass and fail over the platforms in scope.

    Shared by the five cloud options. The area's own ``pass`` and ``fail`` are
    replaced only by a sum of counts; with none they stay as they are, unless
    the sum they hold came from result files that have since been removed.

    A platform in scope with no count typed adds nothing to a sum, which is
    then short of that platform and not a total with 0 for it. Those platforms
    are named in ``incomplete_platforms`` once any platform holds a count, and
    ``checked`` is left empty while the two sums cover different platforms.
    """

    stored = area.get("platforms")
    stored = stored if isinstance(stored, Mapping) else {}
    in_scope = platforms_in_scope(context)
    platforms: Dict[str, Any] = dict(stored)
    benchmarks: List[Dict[str, Any]] = []
    for platform in PLATFORMS:
        selected = platform in in_scope
        if not selected and not isinstance(stored.get(platform), Mapping):
            continue
        prefill = option_flag(context, f"cloud.{platform}", "cis_level") if selected else None
        results = platform_summary(artifacts, platform) if selected else None
        entry = _platform_entry(stored.get(platform), prefill, results, platform)
        platforms[platform] = entry
        if selected:
            benchmarks.append(
                {
                    "platform": platform,
                    "cis_level": entry["cis_level"],
                    "cis_level_label": entry["cis_level_label"],
                    "benchmark": entry["benchmark"],
                    "pass": entry["pass"],
                    "fail": entry["fail"],
                    "manual": entry["manual"],
                    "not_assessed": entry["not_assessed"],
                    "not_applicable": entry["not_applicable"],
                    "checked": entry["checked"],
                    "failed_cis_refs": list(entry["failed_cis_refs_list"]),
                    "source": entry["source"],
                    "unresolved": entry["unresolved"],
                    "provisional": entry["provisional"],
                }
            )

    updates: Dict[str, Any] = {"platforms": platforms, "benchmarks": benchmarks}
    totals = {"pass": area.get("pass"), "fail": area.get("fail")}
    covered: Dict[str, List[str]] = {}
    for key in ("pass", "fail"):
        covered[key] = [entry["platform"] for entry in benchmarks if entry[key] is not None]
        typed = [entry[key] for entry in benchmarks if entry[key] is not None]
        if typed:
            totals[key] = sum(typed)
            updates[key] = totals[key]
        elif area.get("totals_from_files"):
            # The sum the area holds came from result files that are no
            # longer held, and nothing is typed in their place.
            totals[key] = None
            updates[key] = None
    any_typed = bool(covered["pass"] or covered["fail"])
    updates["totals_from_files"] = any_typed and any(
        entry["source"] == SOURCE_FILES and (entry["pass"] is not None or entry["fail"] is not None)
        for entry in benchmarks
    )
    updates["incomplete_platforms"] = [
        PLATFORM_LABELS[entry["platform"]]
        for entry in benchmarks
        if any_typed and (entry["pass"] is None or entry["fail"] is None)
    ]
    # Platforms whose counts rest on result files that are not verified yet.
    updates["provisional_platforms"] = [
        PLATFORM_LABELS[entry["platform"]] for entry in benchmarks if entry["provisional"]
    ]
    # Passes of one platform added to fails of another are not "settings checked".
    same_platforms = covered["pass"] == covered["fail"]
    updates["checked"] = checked_total(totals["pass"], totals["fail"]) if same_platforms else None
    return updates


# What a run's entry says about who uploaded a file and which row of the
# database holds it. It is for the card, and is in no report or AI input.
_ANALYST_KEYS = frozenset(
    {"uploaded_by", "uploaded_at", "file_id", "reconciled", "list_state", "records", "verified", "token"}
)


def platforms_of_project(project: Any) -> List[str]:
    """Return the cloud platforms in a project's scope as it stands now, in the fixed order."""

    from ghostwriter.rolodex.scoring.apply import definitions_in_scope

    in_scope = {definition.option_id for definition in definitions_in_scope(project)}
    return [platform for platform in PLATFORMS if f"cloud.{platform}" in in_scope]


def _without_analyst_keys(value: Any, depth: int = 0) -> Any:
    if depth > 6:
        return value
    if isinstance(value, Mapping):
        return {
            key: _without_analyst_keys(item, depth + 1) for key, item in value.items() if key not in _ANALYST_KEYS
        }
    if isinstance(value, list):
        return [_without_analyst_keys(item, depth + 1) for item in value]
    return value


def scope_benchmark_summary(summary: Any, in_scope: Any) -> Any:
    """Return the result files' summary for the platforms in scope, without who uploaded what.

    Results held for a platform taken out of scope are not a result of this
    assessment: nothing of them is in the copy, not a tenant's name, not a
    file's name and not a count.
    """

    if not isinstance(summary, Mapping):
        return summary
    wanted = set(in_scope or ())
    return {key: _without_analyst_keys(value) for key, value in summary.items() if key in wanted}


# The counts a platform's result files give, and what is said in their place
# when they could not be brought up to date with the rows.
_FILE_COUNT_KEYS = ("pass", "fail", "manual", "not_assessed", "not_applicable", "checked", "unresolved")
STALE_COUNTS_WARNING = (
    "These counts were worked out before the stored benchmark results last changed, and could not be worked "
    "out again just now. They are left out until they can be. Load the page again."
)


def withhold_file_counts(area: Any, held: Any = ()) -> Any:
    """Return the cloud benchmark area without the counts taken from result files, on a copy.

    ``held`` names platforms known to hold result files. Their counts are
    left out whatever the stored entry says of where they came from: counts
    typed before the files arrived are not the files' counts either.

    For when those counts could not be brought up to date with the rows
    (``benchmark_results.refresh_projection``): a count worked out before a
    decision was taken off a check, or before a file stopped being relied
    on, is not shown as the count. Counts that were typed stay: no row
    stands behind them. Each platform left without counts says so, is
    marked provisional, and the area's sums are worked out without it.
    """

    if not isinstance(area, Mapping):
        return area
    with_files = set(held or ())
    held: Dict[str, Any] = dict(area)
    withheld: List[str] = []

    def from_files(key: Any, entry: Any) -> bool:
        return isinstance(entry, Mapping) and (entry.get("source") == SOURCE_FILES or key in with_files)

    def blank(entry: Mapping[str, Any]) -> Dict[str, Any]:
        entry = dict(entry)
        entry["source"] = SOURCE_FILES
        for key in _FILE_COUNT_KEYS:
            if key in entry:
                entry[key] = None
        entry["provisional"] = True
        entry["stale"] = True
        if "failed_cis_refs" in entry:
            entry["failed_cis_refs"] = None
        if "failed_cis_refs_list" in entry:
            entry["failed_cis_refs_list"] = []
        return entry

    stored = area.get("platforms")
    if isinstance(stored, Mapping):
        platforms: Dict[str, Any] = {}
        for key, entry in stored.items():
            if from_files(key, entry):
                entry = blank(entry)
                entry["result_warnings"] = [STALE_COUNTS_WARNING]
                if "runs" in entry:
                    entry["runs"] = []
                withheld.append(key)
            platforms[key] = entry
        held["platforms"] = platforms
    listed = area.get("benchmarks")
    if isinstance(listed, list):
        of_files = [isinstance(entry, Mapping) and from_files(entry.get("platform"), entry) for entry in listed]
        held["benchmarks"] = [blank(entry) if files else entry for entry, files in zip(listed, of_files)]
        withheld.extend(
            entry.get("platform") for entry, files in zip(listed, of_files) if files and entry.get("platform")
        )
    if not withheld:
        return area
    benchmarks = [entry for entry in held.get("benchmarks") or [] if isinstance(entry, Mapping)]
    for key in ("pass", "fail"):
        counts = [entry[key] for entry in benchmarks if entry.get(key) is not None]
        held[key] = sum(counts) if counts else None
    held["checked"] = checked_total(held["pass"], held["fail"])
    held["stale_platforms"] = [
        PLATFORM_LABELS[key] for key in PLATFORMS if key in set(withheld) and key in PLATFORM_LABELS
    ]
    held["provisional_platforms"] = list(held["stale_platforms"])
    return held


def scope_cloud_config(
    area: Any, in_scope: Any, *, counts_only: bool = False, stale: bool = False, held: Any = ()
) -> Any:
    """Return the cloud benchmark area as a report may read it, on a copy.

    Only the platforms in scope are in it. The list of benchmarks and the
    sums over the platforms are worked out again from those, so a platform
    taken out of scope is in neither, and with no platform left in scope
    there is no list and no sum. This does not depend on a rebuild having
    run since the scope changed, and it changes nothing that is stored.

    ``counts_only`` also leaves out each platform's tenants and accounts,
    their files and the notes for the analyst: what an AI request is given.

    ``stale`` says the stored counts could not be brought up to date with
    the result rows: the counts taken from result files are then left out
    (:func:`withhold_file_counts`), with those of the platforms ``held``
    names as holding files.
    """

    if not isinstance(area, Mapping):
        return area
    if stale:
        area = withhold_file_counts(area, held)
    wanted = [platform for platform in PLATFORMS if platform in set(in_scope or ())]
    scoped: Dict[str, Any] = dict(area)
    stored = area.get("platforms")
    platforms: Dict[str, Any] = {}
    if isinstance(stored, Mapping):
        for platform in wanted:
            entry = stored.get(platform)
            if not isinstance(entry, Mapping):
                continue
            entry = _without_analyst_keys(entry)
            if counts_only:
                entry = {key: value for key, value in entry.items() if key not in ("runs", "result_warnings")}
            platforms[platform] = entry
        scoped["platforms"] = platforms
    listed = area.get("benchmarks")
    benchmarks = [
        dict(entry)
        for entry in (listed if isinstance(listed, list) else [])
        if isinstance(entry, Mapping) and entry.get("platform") in wanted
    ]
    if isinstance(listed, list):
        scoped["benchmarks"] = benchmarks
    removed = isinstance(stored, Mapping) and any(platform not in wanted for platform in stored)
    removed = removed or (isinstance(listed, list) and len(benchmarks) != len(listed))
    if isinstance(listed, list):
        scoped["provisional_platforms"] = [
            PLATFORM_LABELS[entry["platform"]]
            for entry in benchmarks
            if entry.get("provisional") and entry.get("platform") in PLATFORM_LABELS
        ]
    if isinstance(area.get("stale_platforms"), list):
        labels = {PLATFORM_LABELS[platform] for platform in wanted if platform in PLATFORM_LABELS}
        scoped["stale_platforms"] = [label for label in area["stale_platforms"] if label in labels]
    if removed:
        # The sums the area holds were added up over platforms that are no
        # longer all in scope.
        covered = {
            key: [entry.get("platform") for entry in benchmarks if entry.get(key) is not None]
            for key in ("pass", "fail")
        }
        for key in ("pass", "fail"):
            counts = [entry[key] for entry in benchmarks if entry.get(key) is not None]
            scoped[key] = sum(counts) if counts else None
        any_count = bool(covered["pass"] or covered["fail"])
        scoped["incomplete_platforms"] = [
            PLATFORM_LABELS[entry["platform"]]
            for entry in benchmarks
            if any_count and (entry.get("pass") is None or entry.get("fail") is None)
        ]
        same = covered["pass"] == covered["fail"]
        scoped["checked"] = checked_total(scoped["pass"], scoped["fail"]) if same else None
    return scoped


def derive_system_configuration(
    area: Dict[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]
) -> Dict[str, Any]:
    """Keep the three typed values and add up the pass and fail counts the area already holds."""

    level = clean_cis_level(area.get("cis_level"))
    return {
        "cis_level": level,
        "cis_level_label": CIS_LEVEL_LABELS.get(level or ""),
        "manual": typed_count(area.get("manual")),
        "not_assessed": typed_count(area.get("not_assessed")),
        "checked": _average_total(area.get(SYSTEM_PASS_KEY), area.get(SYSTEM_FAIL_KEY)),
    }


def derive_db_benchmark(
    area: Dict[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]
) -> Dict[str, Any]:
    """Count the typed instances and add up their passes and fails.

    An instance with no count typed adds nothing to a total: the total is
    short of it, not a total with 0 for it. ``incomplete_count`` says how many
    instances lack a pass or a fail count, and ``checked`` is left empty while
    an instance holds one of the two without the other.
    """

    instances = area.get("instances")
    instances = [row for row in instances if isinstance(row, Mapping)] if isinstance(instances, list) else []
    counts = [(typed_count(row.get("pass")), typed_count(row.get("fail"))) for row in instances]
    passes = [passed for passed, _ in counts if passed is not None]
    fails = [failed for _, failed in counts if failed is not None]
    pass_total = sum(passes) if passes else None
    fail_total = sum(fails) if fails else None
    one_sided = any((passed is None) != (failed is None) for passed, failed in counts)
    return {
        "instance_count": len(instances) if instances else None,
        "pass_total": pass_total,
        "fail_total": fail_total,
        "checked": None if one_sided else checked_total(pass_total, fail_total),
        "incomplete_count": (
            sum(1 for passed, failed in counts if passed is None or failed is None) if instances else None
        ),
    }


def _cloud_card(platform: str) -> Dict[str, Any]:
    label = PLATFORM_LABELS[platform]
    prefix = f"platforms.{platform}"
    return {
        "intro": f"The CIS benchmark results for {label}, as the benchmark script reports them.",
        "sections": [
            {
                "type": "fields",
                "title": f"{label} benchmark",
                "fields": [
                    {
                        "path": f"{prefix}.cis_level",
                        "label": "CIS level assessed",
                        "type": "select",
                        "choices": CIS_LEVEL_CHOICES,
                        "help": "Filled from the scope until one is chosen.",
                    },
                    {
                        "path": f"{prefix}.benchmark",
                        "label": "Benchmark name and version",
                        "type": "text",
                        "help": (
                            f'As the report names it: "{default_benchmark_title(platform)}". Filled with that '
                            "name when result files are uploaded and none is typed."
                        ),
                    },
                    # Typed only while no result file is uploaded: with the
                    # files, the counts below are worked out from them.
                    {
                        "path": f"{prefix}.pass",
                        "label": "Settings that passed",
                        "type": "number",
                        "flag": FLAG_TYPED,
                    },
                    {
                        "path": f"{prefix}.fail",
                        "label": "Settings that failed",
                        "type": "number",
                        "flag": FLAG_TYPED,
                    },
                    {
                        "path": f"{prefix}.manual",
                        "label": "Settings needing manual review",
                        "type": "number",
                        "flag": FLAG_TYPED,
                    },
                    {
                        "path": f"{prefix}.not_assessed",
                        "label": "Settings not assessed",
                        "type": "number",
                        "flag": FLAG_TYPED,
                    },
                    {
                        "path": f"{prefix}.failed_cis_refs",
                        "label": "Failed CIS items",
                        "type": "textarea",
                        "help": "The CIS item numbers that failed, separated by commas or new lines.",
                        "flag": FLAG_TYPED,
                    },
                ],
            },
            {
                "type": "benchmark_results",
                "title": "Benchmark result files",
                "platform": platform,
                "path": prefix,
                "max_files": MAX_FILES_PER_UPLOAD,
                "help": (
                    "Upload the files the benchmark script wrote, as it named them, all at once. Cyberwriter "
                    "works out the counts from them and builds the benchmark workbook for the supplemental "
                    "documents. Long-details .txt files go in with them."
                ),
            },
            {"type": "warnings", "title": "Before the report goes out", "path": f"{prefix}.result_warnings"},
            {
                "type": "metrics",
                "title": "From the result files",
                "flag": FLAG_UPLOADED,
                "items": [
                    {"path": f"{prefix}.pass", "label": "Compliant"},
                    {"path": f"{prefix}.fail", "label": "Not compliant"},
                    {"path": f"{prefix}.not_applicable", "label": "Not applicable"},
                    {"path": f"{prefix}.manual", "label": "Manual, still to be decided"},
                    {"path": f"{prefix}.not_assessed", "label": "Unknown, still to be decided"},
                ],
            },
            {
                "type": "metrics",
                "title": "Worked out",
                "items": [
                    {"path": f"{prefix}.cis_level_label", "label": "Level stated in the report"},
                    {"path": f"{prefix}.checked", "label": "Settings checked (pass plus fail)"},
                    {"path": f"{prefix}.failed_cis_refs_list", "label": "Failed CIS items read"},
                    {
                        "path": "incomplete_platforms",
                        "label": "Platforms in scope with no pass or fail count (not in the totals)",
                    },
                    {
                        "path": "provisional_platforms",
                        "label": "Platforms whose counts are provisional (result files not verified)",
                    },
                ],
            },
        ],
    }


SYSTEM_CONFIGURATION_CARD: Dict[str, Any] = {
    "intro": "Added to the pass and fail counts the system configuration upload fills.",
    "sections": [
        {
            "type": "fields",
            "title": "Benchmark detail",
            "fields": [
                {
                    "path": "cis_level",
                    "label": "CIS level assessed",
                    "type": "select",
                    "choices": CIS_LEVEL_CHOICES,
                },
                {"path": "manual", "label": "Settings needing manual review", "type": "number"},
                {"path": "not_assessed", "label": "Settings not assessed", "type": "number"},
            ],
        },
        {
            "type": "metrics",
            "title": "Worked out",
            "items": [
                {"path": "cis_level_label", "label": "Level stated in the report"},
                {"path": "checked", "label": "Settings checked (average pass plus average fail)"},
            ],
        },
    ],
}

DB_BENCHMARK_CARD: Dict[str, Any] = {
    "intro": "One row for each database instance benchmarked.",
    "sections": [
        {
            "type": "list",
            "title": "Instances",
            "path": "instances",
            "add_label": "Add instance",
            "fields": [
                {"path": "engine", "label": "Engine", "type": "text"},
                {"path": "version", "label": "Version", "type": "text"},
                {"path": "benchmark", "label": "Benchmark", "type": "text"},
                {"path": "pass", "label": "Pass", "type": "number"},
                {"path": "fail", "label": "Fail", "type": "number"},
            ],
        },
        {
            "type": "metrics",
            "title": "Totals",
            "items": [
                {"path": "instance_count", "label": "Instances"},
                {"path": "pass_total", "label": "Passed"},
                {"path": "fail_total", "label": "Failed"},
                {"path": "checked", "label": "Settings checked (pass plus fail)"},
                {"path": "incomplete_count", "label": "Instances with no pass or fail count (not in the totals)"},
            ],
        },
    ],
}


def _cloud_definition(platform: str) -> OptionDefinition:
    return OptionDefinition(
        area="cloud",
        option=platform,
        workbook_key=CLOUD_WORKBOOK_KEY,
        label=f"{PLATFORM_LABELS[platform]} benchmark",
        export_name=benchmark_export_name(PLATFORM_EXPORT_LABELS[platform]),
        card=_cloud_card(platform),
        derive=derive_cloud_benchmarks,
    )


CLOUD_DEFINITIONS: Tuple[OptionDefinition, ...] = tuple(_cloud_definition(platform) for platform in PLATFORMS)

SYSTEM_CONFIGURATION = OptionDefinition(
    area="internal",
    option="system_configuration",
    workbook_key=SYSTEM_WORKBOOK_KEY,
    label="System configuration benchmark",
    export_name=benchmark_export_name("System Configuration"),
    card=SYSTEM_CONFIGURATION_CARD,
    derive=derive_system_configuration,
)

DB_BENCHMARK = OptionDefinition(
    area="internal",
    option="db_benchmark",
    workbook_key=DB_WORKBOOK_KEY,
    label="Database benchmark",
    export_name=benchmark_export_name("Database"),
    card=DB_BENCHMARK_CARD,
    derive=derive_db_benchmark,
)

DEFINITIONS: Tuple[OptionDefinition, ...] = CLOUD_DEFINITIONS + (SYSTEM_CONFIGURATION, DB_BENCHMARK)
