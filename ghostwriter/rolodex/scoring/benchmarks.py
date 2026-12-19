"""CIS benchmark results typed on the cards (model spec 7.7 and the benchmark rows of 5.8).

Data and cards only. Each cloud platform is an option of its own and all five
keep their values in the ``cloud_config`` area, under ``platforms.<platform>``.
The operating system benchmark adds three typed values to ``system_config``,
and the database benchmark add-on keeps one row per instance in
``db_benchmark``. No option here is scored in code.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Mapping, Optional, Tuple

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
BENCHMARK_NAME_MAX = 200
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
    for part in parts:
        ref = part.strip()
        if ref and ref not in refs:
            refs.append(ref)
    return refs


def platforms_in_scope(context: Mapping[str, Any]) -> List[str]:
    """Return the cloud platforms selected in the project's scoping, in the fixed order."""

    scoping = context.get("scoping") if isinstance(context, Mapping) else None
    cloud = scoping.get("cloud") if isinstance(scoping, Mapping) else None
    if not isinstance(cloud, Mapping) or not cloud.get("selected", True):
        return []
    return [platform for platform in PLATFORMS if cloud.get(platform)]


def _platform_entry(existing: Any, prefill: Any) -> Dict[str, Any]:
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
    entry["cis_level_label"] = CIS_LEVEL_LABELS.get(level or "")
    entry["checked"] = checked_total(entry["pass"], entry["fail"])
    entry["failed_cis_refs_list"] = parse_cis_refs(entry.get("failed_cis_refs"))
    return entry


def derive_cloud_benchmarks(
    area: Dict[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]
) -> Dict[str, Any]:
    """Rebuild ``platforms`` and ``benchmarks``; add up pass and fail over the platforms in scope.

    Shared by the five cloud options. The area's own ``pass`` and ``fail`` are
    replaced only by a sum of typed counts; with none typed they stay as they are.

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
        entry = _platform_entry(stored.get(platform), prefill)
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
                    "checked": entry["checked"],
                    "failed_cis_refs": list(entry["failed_cis_refs_list"]),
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
    any_typed = bool(covered["pass"] or covered["fail"])
    updates["incomplete_platforms"] = [
        PLATFORM_LABELS[entry["platform"]]
        for entry in benchmarks
        if any_typed and (entry["pass"] is None or entry["fail"] is None)
    ]
    # Passes of one platform added to fails of another are not "settings checked".
    same_platforms = covered["pass"] == covered["fail"]
    updates["checked"] = checked_total(totals["pass"], totals["fail"]) if same_platforms else None
    return updates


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
                        "help": 'As the report names it: "CIS Microsoft 365 Foundations Benchmark v7.0.0".',
                    },
                    {"path": f"{prefix}.pass", "label": "Settings that passed", "type": "number"},
                    {"path": f"{prefix}.fail", "label": "Settings that failed", "type": "number"},
                    {"path": f"{prefix}.manual", "label": "Settings needing manual review", "type": "number"},
                    {"path": f"{prefix}.not_assessed", "label": "Settings not assessed", "type": "number"},
                    {
                        "path": f"{prefix}.failed_cis_refs",
                        "label": "Failed CIS items",
                        "type": "textarea",
                        "help": "The CIS item numbers that failed, separated by commas or new lines.",
                    },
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
