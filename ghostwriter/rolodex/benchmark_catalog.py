"""The cloud CIS benchmarks the assessment scripts cover, and the files they write.

Each script writes one tab-separated file per area of its benchmark, all with
the same four columns. The file's name says which benchmark and which area it
is, and whose environment it was run against:

* Microsoft 365: ``<tenant>-M365_CIS_Benchmark-1AdminCenter.tsv``
* Azure (four scripts): ``<tenant>-Azure_Compute_CIS_Benchmark-2AppService.tsv``,
  with ``--<subscription>--<id>`` after the tenant on a run limited to
  subscriptions
* AWS, OCI and GCP: ``<client>--<account>--<date>--AWS_CIS_Benchmark-IAM.csv``

The same names ending in ``.jsonl`` are the same results as counted records
(:func:`ghostwriter.rolodex.benchmark_results.parse_records_text`).

The part before the benchmark's marker is the *run*. One platform can hold
several runs (tenants, accounts, subscriptions), and each gets its own
workbook.

The benchmark's name and version are not written in the result files, so
they are kept here, next to the areas, in the order the workbook lists them.
A script moving to a new benchmark version, or gaining an area, is a change
to this file.

GCP has no script yet: its entry follows the file contract of
``GCP_CIS_Benchmark_Spec.md`` (section 4).
"""

from __future__ import annotations

# Standard Libraries
from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Optional, Tuple

# The scripts' own layout. Its Details are not escaped, so it is never relied on as read.
TEXT_EXTENSIONS: Tuple[str, ...] = ("tsv", "csv")
# One record a line, counted in the header: the layout that says where each check ends.
RECORDS_EXTENSION = "jsonl"
RESULT_EXTENSIONS: Tuple[str, ...] = TEXT_EXTENSIONS + (RECORDS_EXTENSION,)
EXTERNAL_EXTENSION = "txt"
# Written beside the results by the Azure scripts. They hold no check.
IGNORED_SUFFIXES: Tuple[str, ...] = ("includes", "scope")

LAYOUT_AREAS = "areas"
LAYOUT_BENCHMARKS = "benchmarks"


@dataclass(frozen=True)
class BenchmarkArea:
    """One result file of a benchmark: its name suffix, its tab and its label in the summary."""

    suffix: str
    tab: str
    label: str
    # The section of the benchmark whose checks the script writes to this
    # file: the first part of their CIS numbers. ``""`` where that is not known.
    section: str = ""

    @property
    def key(self) -> str:
        return self.suffix.lower()


@dataclass(frozen=True)
class Benchmark:
    key: str
    name: str
    version: str
    # The benchmark's part of the file name, between the run and the area.
    marker: str
    # How the workbook's summary names it where a platform has several.
    short: str
    areas: Tuple[BenchmarkArea, ...]

    @property
    def title(self) -> str:
        return f"{self.name} v{self.version}"

    def area(self, key: str) -> Optional[BenchmarkArea]:
        for area in self.areas:
            if area.key == str(key or "").lower():
                return area
        return None


@dataclass(frozen=True)
class BenchmarkPlatform:
    key: str
    label: str
    # The title block of the workbook's summary sheet, one line each.
    title_lines: Tuple[str, ...]
    # ``areas``: one summary row per area (one benchmark). ``benchmarks``:
    # one row per benchmark, then the areas below (Azure).
    layout: str
    # What the summary calls a run: the tenant, the account, the tenancy.
    run_label: str
    benchmarks: Tuple[Benchmark, ...]

    def benchmark(self, key: str) -> Optional[Benchmark]:
        for benchmark in self.benchmarks:
            if benchmark.key == key:
                return benchmark
        return None


@dataclass(frozen=True)
class FileMatch:
    platform: str
    benchmark: str
    area: str
    run: str


def _leading_digits(text: str) -> str:
    digits = ""
    for char in text:
        if not char.isdigit():
            break
        digits += char
    return digits


def _areas(*rows: Tuple[str, str, str]) -> Tuple[BenchmarkArea, ...]:
    """Areas whose file suffix opens with the number of their section, as the Microsoft scripts name them."""

    return tuple(BenchmarkArea(suffix, tab, label, _leading_digits(suffix)) for suffix, tab, label in rows)


def _same(*names: str) -> Tuple[BenchmarkArea, ...]:
    """Areas whose file suffix, tab and label are the one word, in the order of the benchmark's sections."""

    return tuple(BenchmarkArea(name, name, name, str(index)) for index, name in enumerate(names, start=1))


M365 = BenchmarkPlatform(
    key="m365",
    label="Microsoft 365",
    title_lines=("CIS Microsoft 365 Foundations Benchmark", "7.0.0 Report"),
    layout=LAYOUT_AREAS,
    run_label="Tenant",
    benchmarks=(
        Benchmark(
            key="foundations",
            name="CIS Microsoft 365 Foundations Benchmark",
            version="7.0.0",
            marker="M365_CIS_Benchmark",
            short="Foundations",
            areas=_areas(
                ("1AdminCenter", "AdminCenter", "AdminCenter"),
                ("2Defender", "Defender", "Defender"),
                ("3Purview", "Purview", "Purview"),
                ("4Intune", "Intune", "Intune"),
                ("5Entra", "Entra", "Entra"),
                ("6Exchange", "Exchange", "Exchange"),
                ("7SharePoint", "SharePoint", "SharePoint"),
                ("8Teams", "Teams", "Teams"),
                ("9Fabric", "Fabric", "Fabric"),
            ),
        ),
    ),
)

AZURE = BenchmarkPlatform(
    key="azure",
    label="Microsoft Azure",
    title_lines=("CIS Microsoft Azure Benchmarks Report",),
    layout=LAYOUT_BENCHMARKS,
    run_label="Tenant",
    benchmarks=(
        Benchmark(
            key="foundations",
            name="CIS Microsoft Azure Foundations Benchmark",
            version="6.0.0",
            marker="Azure_CIS_Benchmark",
            short="Foundations",
            areas=_areas(
                ("2Databricks", "FND-Databricks", "Databricks"),
                ("3Compute", "FND-Compute", "Compute"),
                ("5IAM", "FND-IAM", "IAM"),
                ("6Log_monitor", "FND-Log_Monitor", "Log_Monitor"),
                ("7Networking", "FND-Networking", "Networking"),
                ("8Security", "FND-Security", "Security"),
                ("9Storage", "FND-Storage", "Storage"),
            ),
        ),
        Benchmark(
            key="compute",
            name="CIS Microsoft Azure Compute Services Benchmark",
            version="2.0.0",
            marker="Azure_Compute_CIS_Benchmark",
            short="Compute Services",
            areas=_areas(
                ("2AppService", "CMP-AppServices", "AppServices"),
                ("3ContainerInstances", "CMP-ContainerInstances", "ContainerInstances"),
                ("4CycleCloud", "CMP-CycleCloud", "CycleCloud"),
                ("15Batch", "CMP-Batch", "Batch"),
                ("20VirtualMachines", "CMP-VirtualMachines", "VirtualMachines"),
            ),
        ),
        Benchmark(
            key="database",
            name="CIS Microsoft Azure Database Services Benchmark",
            version="2.0.0",
            marker="Azure_Database_CIS_Benchmark",
            short="Database Services",
            areas=_areas(
                ("2Redis", "DB-Redis", "Redis"),
                ("3CosmosDB", "DB-CosmosDB", "CosmosDB"),
                ("4DataFactory", "DB-DataFactory", "DataFactory"),
                ("5MySQL", "DB-MySQL", "MySQL"),
                ("6PostgreSQL", "DB-PostgreSQL", "PostgreSQL"),
                ("9SQLDatabase", "DB-Database", "Database"),
            ),
        ),
        Benchmark(
            key="storage",
            name="CIS Microsoft Azure Storage Services Benchmark",
            version="2.0.0",
            marker="Azure_Storage_CIS_Benchmark",
            short="Storage Services",
            areas=_areas(
                ("3Backup", "STG-Backup", "Backup"),
                ("4ManagedLustre", "STG-ManagedLustre", "ManagedLustre"),
                ("7AzureFiles", "STG-AzureFiles", "AzureFiles"),
                ("9NetAppFiles", "STG-NetAppFiles", "NetAppFiles"),
                ("10BlobStorage", "STG-BlobStorage", "BlobStorage"),
                ("11DataBox", "STG-DataBox", "DataBox"),
                ("14ElasticSAN", "STG-ElasticSAN", "ElasticSAN"),
                ("15QueueStorage", "STG-QueueStorage", "QueueStorage"),
                ("16StorageAccounts", "STG-StorageAccounts", "StorageAccounts"),
                ("17StorageExplorer", "STG-StorageExplorer", "StorageExplorer"),
            ),
        ),
    ),
)

AWS = BenchmarkPlatform(
    key="aws",
    label="Amazon Web Services",
    title_lines=("CIS Amazon Web Services Foundations Benchmark", "4.0.1 Report"),
    layout=LAYOUT_AREAS,
    run_label="Account",
    benchmarks=(
        Benchmark(
            key="foundations",
            name="CIS Amazon Web Services Foundations Benchmark",
            version="4.0.1",
            marker="AWS_CIS_Benchmark",
            short="Foundations",
            areas=_same("IAM", "Storage", "Logging", "Monitoring", "Networking"),
        ),
    ),
)

OCI = BenchmarkPlatform(
    key="oci",
    label="Oracle Cloud Infrastructure",
    title_lines=("CIS Oracle Cloud Infrastructure Foundations Benchmark", "1.1.0 Report"),
    layout=LAYOUT_AREAS,
    run_label="Tenancy",
    benchmarks=(
        Benchmark(
            key="foundations",
            name="CIS Oracle Cloud Infrastructure Foundations Benchmark",
            version="1.1.0",
            marker="OCI_CIS_Benchmark",
            short="Foundations",
            areas=_same("IAM", "Networking", "LogMon", "Storage", "Management"),
        ),
    ),
)

GCP = BenchmarkPlatform(
    key="gcp",
    label="Google Cloud Platform",
    title_lines=("CIS Google Cloud Platform Foundation Benchmark", "5.0.0 Report"),
    layout=LAYOUT_AREAS,
    run_label="Organization",
    benchmarks=(
        Benchmark(
            key="foundations",
            name="CIS Google Cloud Platform Foundation Benchmark",
            version="5.0.0",
            marker="GCP_CIS_Benchmark",
            short="Foundations",
            areas=_same("IAM", "LogMon", "Networking", "VMs", "Storage", "CloudSQL", "BigQuery", "Dataproc"),
        ),
    ),
)

PLATFORMS: Dict[str, BenchmarkPlatform] = {
    platform.key: platform for platform in (M365, AZURE, AWS, OCI, GCP)
}


# Where the rebuild keeps the counts of the uploaded results, in
# ``Project.data_artifacts``, for the cards and the scores. Counts and names
# only: no check's text.
SUMMARY_KEY = "cloud_benchmark_results"
# The most files one upload may carry: Django's own limit on a request
# (DATA_UPLOAD_MAX_NUMBER_FILES).
MAX_FILES_PER_UPLOAD = 100


# In a platform's summary: result files are held, and what they come to
# could not be worked out for this request. Never stored.
UNAVAILABLE_KEY = "unavailable"


def platform_summary(artifacts: Any, platform: str) -> Optional[Mapping[str, Any]]:
    """The summary of one platform as the rebuild left it, or ``None`` with no result file.

    An entry marked :data:`UNAVAILABLE_KEY` stands for result files that
    are held and not counted (:func:`summary_unavailable`): it is returned
    too, so the platform is not taken for one with no file.
    """

    held = artifacts.get(SUMMARY_KEY) if isinstance(artifacts, Mapping) else None
    entry = held.get(platform) if isinstance(held, Mapping) else None
    if isinstance(entry, Mapping) and (entry.get("runs") or entry.get(UNAVAILABLE_KEY)):
        return entry
    return None


def summary_unavailable(results: Any) -> bool:
    """Whether a platform's summary says only that files are held, with no count of them."""

    return isinstance(results, Mapping) and bool(results.get(UNAVAILABLE_KEY))


class UnknownResultFile(ValueError):
    """The file's name is not one a benchmark script of this platform writes."""


def get_platform(key: str) -> Optional[BenchmarkPlatform]:
    return PLATFORMS.get(str(key or "").lower())


def default_benchmark_title(platform_key: str) -> Optional[str]:
    """The name and version the report gives the platform's benchmark, before one is typed."""

    platform = get_platform(platform_key)
    if platform is None or not platform.benchmarks:
        return None
    return platform.benchmarks[0].title


def expected_file_names(platform: BenchmarkPlatform, limit: int = 3) -> List[str]:
    """A few of the names the platform's scripts write, for a refusal to quote."""

    names: List[str] = []
    for benchmark in platform.benchmarks:
        area = benchmark.areas[0]
        extension = "tsv" if platform.key in ("m365", "azure") else "csv"
        prefix = "<tenant>-" if platform.key in ("m365", "azure") else "<client>--<account>--<date>--"
        names.append(f"{prefix}{benchmark.marker}-{area.suffix}.{extension}")
        if len(names) == limit:
            break
    return names


def split_extension(file_name: str) -> Tuple[str, str]:
    base = str(file_name or "").replace("\\", "/").rsplit("/", 1)[-1].strip()
    stem, dot, extension = base.rpartition(".")
    if not dot:
        return base, ""
    return stem, extension.lower()


def is_ignored_file(platform: BenchmarkPlatform, file_name: str) -> bool:
    """Whether the file is one a script writes beside its results that holds no check."""

    stem, _extension = split_extension(file_name)
    for benchmark in platform.benchmarks:
        marker = f"-{benchmark.marker}-"
        index = stem.rfind(marker)
        if index >= 0 and stem[index + len(marker) :].lower() in IGNORED_SUFFIXES:
            return True
    return False


def match_file(platform: BenchmarkPlatform, file_name: str) -> FileMatch:
    """Return the benchmark, area and run a result file's name gives.

    Raises :class:`UnknownResultFile` with a message for the analyst when the
    name is not one of the platform's.
    """

    stem, extension = split_extension(file_name)
    examples = ", ".join(expected_file_names(platform))
    if extension not in RESULT_EXTENSIONS:
        raise UnknownResultFile(
            f"This is not a {platform.label} result file. The script writes names like {examples}."
        )
    for benchmark in platform.benchmarks:
        marker = f"-{benchmark.marker}-"
        index = stem.rfind(marker)
        if index < 0:
            continue
        run = stem[:index].rstrip("-").strip()
        area = benchmark.area(stem[index + len(marker) :])
        if not run:
            raise UnknownResultFile(
                "The file name has nothing before the benchmark's name, so it does not say whose "
                "environment was assessed. Upload the file under the name the script gave it."
            )
        if area is None:
            known = ", ".join(area.suffix for area in benchmark.areas)
            raise UnknownResultFile(
                f"The file name does not end in an area of the {benchmark.name}. Its areas are: {known}."
            )
        return FileMatch(platform.key, benchmark.key, area.key, run)
    raise UnknownResultFile(
        f"This is not a {platform.label} result file. The script writes names like {examples}."
    )
