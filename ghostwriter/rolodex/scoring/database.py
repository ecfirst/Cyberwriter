"""Database review figures from ``db_assess.py`` and the AD SQL Server inventory.

Master spec section 7.5. The files are described in
``Database_Assessment_Spec.md``, sections 5.11 and 8. Nothing here is scored:
the option's score stays typed by the analyst.

Only the columns the counts need are kept. Database, index and login names,
service accounts, descriptions and evidence text are not stored.

A count is of the rows that say "yes". A row that says neither yes nor no
(``Unknown``, a blank, a probe that got no answer) is not a finding and is
not a clean result: it is left out of the count and named in ``warnings``.
When no row of a file gives an answer the count is ``None``, never 0.
"""

from __future__ import annotations

import re
from typing import Any, Callable, Dict, Iterable, Iterator, List, Mapping, Optional, Set, Tuple

from ghostwriter.rolodex.option_uploads import stored_upload, upload_present, upload_rows
from ghostwriter.rolodex.scoring.common import norm
from ghostwriter.rolodex.scoring.context import option_flag
from ghostwriter.rolodex.scoring.types import CellRule, OptionDefinition, UploadSpec

OPTION_ID = "internal.sql"
WORKBOOK_KEY = "sql"
ARTIFACT_KEY = "database"

_REQUIRED_TEXT = CellRule("text", required=True)

DB_INVENTORY = UploadSpec(
    key="db_inventory",
    label="Listener inventory",
    artifact_key=ARTIFACT_KEY,
    artifact_subkey="db_inventory",
    required_headers=(
        "IP",
        "Port",
        "Engine",
        "DefaultPort",
        "Internet",
        "EndOfSupport",
        "EncryptionOffered",
        "UnauthAccess",
    ),
    optional_headers=(
        "Version",
        "OnWorkstation",
        "InAD",
        "EndOfSupportDate",
        "Transport",
        "EncryptionRequired",
        "ProbeStatus",
    ),
    file_hint="<site>_DB-Inventory.csv",
    scope="site",
    help_text="From db_assess.py probe. One row per database listener.",
    # The spec fixes the words of two columns (sections 5.6 and 5.7). It writes the others
    # (DefaultPort, Internet, EncryptionOffered) only as "Yes when" or "No when", so they carry
    # no rule here and anything that is not a yes or a no is read as unknown below.
    cell_rules={
        "IP": _REQUIRED_TEXT,
        "Engine": _REQUIRED_TEXT,
        "UnauthAccess": CellRule("choice", ("Yes", "No", "Unknown", "Not Applicable"), required=True),
        "EndOfSupport": CellRule("choice", ("Yes", "No", "Unknown"), required=True),
    },
)
DB_OPEN_DATA_STORES = UploadSpec(
    key="db_open_data_stores",
    label="Open data stores",
    artifact_key=ARTIFACT_KEY,
    artifact_subkey="db_open_data_stores",
    required_headers=("IP", "Port", "Engine"),
    optional_headers=("Version", "Transport", "ContainerCount", "ItemCount"),
    file_hint="<site>_DB-OpenDataStores.csv",
    scope="site",
    help_text="One row per data store that answered with no login.",
    cell_rules={"IP": _REQUIRED_TEXT, "Engine": _REQUIRED_TEXT},
)
DB_AD_RECONCILE = UploadSpec(
    key="db_ad_reconcile",
    label="Active Directory reconciliation",
    artifact_key=ARTIFACT_KEY,
    artifact_subkey="db_ad_reconcile",
    required_headers=("Source", "Result"),
    optional_headers=("Host", "Port", "Instance", "AccountType"),
    file_hint="<site>_DB-AD-Reconcile.csv",
    scope="site",
    help_text="Written when db_assess.py was given the AD SQL Server inventory.",
    # ``Result`` is a sentence for a row that could not be matched either way, so it has no list.
    cell_rules={"Source": _REQUIRED_TEXT, "Result": _REQUIRED_TEXT},
)
DB_SQL_ACCESS = UploadSpec(
    key="db_sql_access",
    label="SQL Server access as an ordinary domain user",
    artifact_key=ARTIFACT_KEY,
    artifact_subkey="db_sql_access",
    required_headers=("LoginResult", "IsSysadmin"),
    optional_headers=("IP", "Port", "Instance", "MixedMode"),
    file_hint="<site>_DB-SqlAccess.csv",
    scope="site",
    flag="user_access",
    help_text="Comprehensive only. One row per SQL Server instance tried.",
    # The spec lists four results; db_assess.py also writes "Not attempted (...)" for an
    # instance it stopped before trying, so the column has no list. ``IsSysadmin`` is only
    # known where the login succeeded.
    cell_rules={"LoginResult": _REQUIRED_TEXT},
)
AD_SQL_INSTANCES = UploadSpec(
    key="ad_sql_instances",
    label="SQL Server instances registered in Active Directory",
    artifact_key=ARTIFACT_KEY,
    artifact_subkey="ad_sql_instances",
    required_headers=("Host", "AccountType"),
    optional_headers=("Domain", "Port", "Instance", "Enabled", "Tier0", "Kerberoastable"),
    file_hint="_AD_SQL-Instances.csv",
    help_text="From IAM_Audit.ps1. One file for the project.",
)

# What the tested engines are called in the "DB types" box.
ENGINE_LABELS = {
    "mssql": "MSSQL",
    "mysql": "MySQL",
    "postgres": "PostgreSQL",
    "oracle": "Oracle",
    "mongodb": "MongoDB",
    "redis": "Redis",
    "elasticsearch": "Elasticsearch",
    "memcached": "Memcached",
}

ENGINE_MAX = 40
VERSION_MAX = 80
VERSIONS_MAX = 50
# The list the report prints, and what the assessor typed in its place.
UNSUPPORTED_VERSIONS_KEY = "unsupported_versions"
UNSUPPORTED_VERSIONS_FIELD = "unsupported_versions_typed"
_LINE_SPLIT_RE = re.compile(r"[\r\n;]+")

_AD_NOT_SEEN = "notseenonthenetwork"
_AD_MATCHED = "matchedalistener"
_NOT_IN_AD = "notinad"
_LOGIN_SUCCESS = "success"
# The results that say the ordinary user was refused. An error, or an instance that was not
# tried, says nothing either way.
_LOGIN_REFUSED = ("denied", "windowsauthenticationunavailable")

# What the 7.5 counts are, for the sentence that says how many rows a count leaves out.
_UNREAD_SENTENCES: Dict[str, str] = {
    "non_default_port": (
        "{rows} of the listener inventory {do} not say whether the port is the engine's default. "
        "{they} not counted as on a non-default port."
    ),
    "unencrypted": (
        "{rows} of the listener inventory {do} not say whether encryption in transit is offered "
        "(the probe got no answer). {they} not counted as offering none."
    ),
    "unsupported": (
        "For {rows} of the listener inventory the version or its end-of-support date is not known. "
        "{they} not counted as end-of-support."
    ),
    "internet_exposed": (
        "{rows} of the listener inventory {do} not say whether the listener is reachable from the "
        "internet (not checked). {they} not counted as reachable."
    ),
    "open_data_stores": (
        "{rows} of the listener inventory, at a site with no open data stores file, {do} not say whether "
        "the data store answers with no login. {they} not counted as open."
    ),
    "reconcile": (
        "{rows} of the Active Directory reconciliation could not be matched either way. "
        "{they} not counted in either figure."
    ),
    "sql_login_allowed": (
        "{rows} of the SQL Server access file {do} not say whether the login was refused (an error, or "
        "an instance that was not tried). {they} not counted as allowing the login."
    ),
    "sql_elevated": (
        "{rows} of the SQL Server access file {do} not say whether the user is a sysadmin. "
        "{they} not counted as elevated."
    ),
}


def _count(rows: List[Mapping[str, Any]], column: str, value: str) -> int:
    return sum(1 for row in rows if norm(row.get(column)) == value)


def _tally(
    rows: List[Mapping[str, Any]],
    found: Callable[[Mapping[str, Any]], bool],
    clear: Callable[[Mapping[str, Any]], bool],
) -> Tuple[Optional[int], int]:
    """Return ``(count, rows that say neither)``.

    The count is of the rows ``found`` accepts. It is ``None`` when there are
    rows, none is found and none is ``clear``: nothing in the file says "no".
    """

    hits = sum(1 for row in rows if found(row))
    unread = sum(1 for row in rows if not found(row) and not clear(row))
    if rows and not hits and unread == len(rows):
        return None, unread
    return hits, unread


def _answer(column: str, *words: str) -> Callable[[Mapping[str, Any]], bool]:
    return lambda row: norm(row.get(column)) in words


def _unread_sentence(key: str, unread: int) -> str:
    one = unread == 1
    return _UNREAD_SENTENCES[key].format(
        rows=f"{unread} {'row' if one else 'rows'}",
        do="does" if one else "do",
        they="It is" if one else "They are",
    )


def unread_warnings(unread: Mapping[str, int]) -> List[str]:
    """Return one sentence for each count that leaves rows out, in the order of the card."""

    return [_unread_sentence(key, unread[key]) for key in _UNREAD_SENTENCES if unread.get(key)]


def _sites(artifacts: Any, spec: UploadSpec) -> Dict[str, List[Mapping[str, Any]]]:
    """Return the rows of a per-site file, by site."""

    stored = stored_upload(artifacts, spec)
    sites: Dict[str, List[Mapping[str, Any]]] = {}
    if isinstance(stored, Mapping):
        for site, rows in stored.items():
            if isinstance(rows, list):
                sites[str(site)] = [row for row in rows if isinstance(row, Mapping)]
    return sites


def _open_data_stores(artifacts: Any, warnings: Optional[List[str]] = None) -> Tuple[Optional[int], int]:
    """Count the open data stores, site by site. Returns ``(count, inventory rows that do not say)``.

    A site's count is its open data stores file. A site with an inventory
    but no such file is counted from the inventory's ``UnauthAccess`` column,
    which holds the same answer. Where a site has both and they disagree, the
    larger is used and the site is named: a finding in either is kept.
    """

    stores = _sites(artifacts, DB_OPEN_DATA_STORES)
    inventories = _sites(artifacts, DB_INVENTORY)
    if not stores and not inventories:
        return None, 0
    total = 0
    unread = 0
    answered = False
    disagree: List[str] = []
    for site in sorted(set(stores) | set(inventories)):
        from_inventory = (
            _tally(
                inventories[site],
                _answer("UnauthAccess", "yes"),
                _answer("UnauthAccess", "no", "notapplicable"),
            )
            if site in inventories
            else None
        )
        if site in stores:
            # The file is the tool's own list of the open stores; an empty one means none.
            answered = True
            listed = len(stores[site])
            in_inventory, not_said = (from_inventory[0] or 0, from_inventory[1]) if from_inventory else (0, 0)
            # Fewer in the inventory is no disagreement while some of its rows do not say.
            if in_inventory > listed or (from_inventory is not None and in_inventory < listed and not not_said):
                disagree.append(site)
            total += max(listed, in_inventory)
            continue
        count, site_unread = from_inventory if from_inventory is not None else (0, 0)
        unread += site_unread
        if count is not None:
            answered = True
            total += count
    if warnings is not None and disagree:
        warnings.append(
            "The open data stores file and the listener inventory do not agree on the number of open data "
            "stores for: " + ", ".join(disagree) + ". The larger number is used; upload both files of the "
            "same run."
        )
    if not answered and not total:
        return None, unread
    return total, unread


def engine_labels(rows: List[Mapping[str, Any]]) -> str:
    """Return the engines in the inventory as the "DB types" text, in a fixed order."""

    found: Dict[str, str] = {}
    for row in rows:
        engine = str(row.get("Engine") or "").strip()
        if engine:
            found.setdefault(norm(engine), engine[:ENGINE_MAX])
    known = [label for engine, label in ENGINE_LABELS.items() if engine in found]
    other = sorted(engine for key, engine in found.items() if key not in ENGINE_LABELS)
    return ", ".join(known + other)


def _refused(row: Mapping[str, Any]) -> bool:
    return norm(row.get("LoginResult")) in _LOGIN_REFUSED


def read_files(artifacts: Any) -> Tuple[Dict[str, Optional[int]], Dict[str, int], List[str]]:
    """Return the 7.5 counts, the rows each count leaves out, and where two files disagree.

    A count whose file is not uploaded is ``None``. So is a count whose file
    holds rows of which none says yes or no.
    """

    warnings: List[str] = []
    unread: Dict[str, int] = {}
    metrics: Dict[str, Optional[int]] = {
        "listeners": None,
        "non_default_port": None,
        "open_data_stores": None,
        "unencrypted": None,
        "unsupported": None,
        "internet_exposed": None,
        "not_in_ad": None,
        "ad_not_seen": None,
        "sql_login_allowed": None,
        "sql_elevated": None,
    }
    metrics["open_data_stores"], unread["open_data_stores"] = _open_data_stores(artifacts, warnings)
    if upload_present(artifacts, DB_INVENTORY):
        inventory = upload_rows(artifacts, DB_INVENTORY)
        metrics["listeners"] = len(inventory)
        for key, column, yes_word, no_word in (
            ("non_default_port", "DefaultPort", "no", "yes"),
            ("unencrypted", "EncryptionOffered", "no", "yes"),
            ("unsupported", "EndOfSupport", "yes", "no"),
            ("internet_exposed", "Internet", "yes", "no"),
        ):
            metrics[key], unread[key] = _tally(inventory, _answer(column, yes_word), _answer(column, no_word))
    if upload_present(artifacts, DB_AD_RECONCILE):
        reconcile = upload_rows(artifacts, DB_AD_RECONCILE)
        known = _answer("Result", _NOT_IN_AD, _AD_NOT_SEEN, _AD_MATCHED)
        unread["reconcile"] = sum(1 for row in reconcile if not known(row))
        if reconcile and unread["reconcile"] == len(reconcile):
            # No row is a match, a listener missing from AD or an instance not seen.
            metrics["not_in_ad"] = metrics["ad_not_seen"] = None
        else:
            metrics["not_in_ad"] = _count(reconcile, "Result", _NOT_IN_AD)
            metrics["ad_not_seen"] = _count(reconcile, "Result", _AD_NOT_SEEN)
    if upload_present(artifacts, DB_SQL_ACCESS):
        access = upload_rows(artifacts, DB_SQL_ACCESS)
        metrics["sql_login_allowed"], unread["sql_login_allowed"] = _tally(
            access, _answer("LoginResult", _LOGIN_SUCCESS), _refused
        )
        # A user who was refused the login holds no role on the instance.
        metrics["sql_elevated"], unread["sql_elevated"] = _tally(
            access,
            _answer("IsSysadmin", "yes"),
            lambda row: norm(row.get("IsSysadmin")) == "no" or _refused(row),
        )
    return metrics, unread, warnings


def build_metrics(artifacts: Any) -> Dict[str, Optional[int]]:
    """Return the 7.5 counts. A count whose file is not uploaded is ``None``."""

    return read_files(artifacts)[0]


def _unsupported_typed(area: Any) -> bool:
    """Return ``True`` when the analyst has answered the unsupported databases question."""

    typed = area.get("unsupported_dbs") if isinstance(area, Mapping) else None
    return isinstance(typed, Mapping) and typed.get("confirm") not in (None, "")


def _unique(labels: Iterable[Any], limit: int = VERSIONS_MAX) -> Tuple[List[str], bool]:
    """Return the first ``limit`` different labels in order, and whether there are more.

    ``labels`` is read only as far as the label after the last one kept, so a
    large inventory costs no more than the list it fills.
    """

    kept: List[str] = []
    seen: Set[str] = set()
    for label in labels:
        text = " ".join(str(label or "").split())[: ENGINE_MAX + VERSION_MAX + 1]
        key = text.lower()
        if not text or key in seen:
            continue
        if len(kept) == limit:
            return kept, True
        seen.add(key)
        kept.append(text)
    return kept, False


def _inventory_version_labels(artifacts: Any) -> Iterator[str]:
    """Yield the engine and version of each listener the inventory marks as past its end of support."""

    ended = _answer("EndOfSupport", "yes")
    for row in upload_rows(artifacts, DB_INVENTORY):
        if not ended(row):
            continue
        engine = str(row.get("Engine") or "").strip()
        engine = ENGINE_LABELS.get(norm(engine), engine[:ENGINE_MAX])
        version = str(row.get("Version") or "").strip()[:VERSION_MAX]
        yield f"{engine} {version}".strip()


def unsupported_version_list(area: Mapping[str, Any], artifacts: Any) -> Tuple[List[str], bool]:
    """Return the database versions past their end of support, and whether the list was cut short.

    What the assessor typed (one a line) is used as it is. With nothing
    typed, each engine and version the listener inventory marks as past its
    end of support is listed once.
    """

    typed = area.get(UNSUPPORTED_VERSIONS_FIELD) if isinstance(area, Mapping) else None
    if isinstance(typed, str) and typed.strip():
        return _unique(_LINE_SPLIT_RE.split(typed))
    if not upload_present(artifacts, DB_INVENTORY):
        return [], False
    return _unique(_inventory_version_labels(artifacts))


def unsupported_versions(area: Mapping[str, Any], artifacts: Any) -> List[str]:
    """The list alone, for the report."""

    return unsupported_version_list(area, artifacts)[0]


def derive(area: Dict[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]) -> Dict[str, Any]:
    """Return the 7.5 counts, and fill the two existing fields the inventory answers.

    ``unsupported_dbs`` and ``db_types`` are filled only while the analyst has
    typed nothing there. ``weak_creds`` and ``total_open`` are never touched.
    "No unsupported databases" is filled only when every listener's row says
    so: with a version that is not known the question is left to the analyst.
    ``unsupported_versions`` is the list of versions the report names. It is
    kept apart from ``unsupported_dbs``, whose answer and count it never changes.
    """

    metrics, unread, warnings = read_files(artifacts)
    values: Dict[str, Any] = dict(metrics)
    if option_flag(context, OPTION_ID, "user_access") is False:
        # The check is outside the project's scope: no count, whatever was uploaded before.
        for key in ("sql_login_allowed", "sql_elevated"):
            values[key] = None
            unread.pop(key, None)
    values["warnings"] = warnings + unread_warnings(unread)
    if upload_present(artifacts, DB_INVENTORY):
        inventory = upload_rows(artifacts, DB_INVENTORY)
        unsupported = values["unsupported"]
        if not _unsupported_typed(area) and (unsupported or (unsupported == 0 and not unread.get("unsupported"))):
            values["unsupported_dbs"] = {"confirm": "Yes" if unsupported else "No", "count": unsupported}
        if area.get("db_types") in (None, ""):
            labels = engine_labels(inventory)
            if labels:
                values["db_types"] = labels
    values[UNSUPPORTED_VERSIONS_KEY], more_versions = unsupported_version_list(area, artifacts)
    if more_versions:
        values["warnings"] = values["warnings"] + [
            f"Only the first {VERSIONS_MAX} database versions past their end of support are listed."
        ]
    return values


CARD: Dict[str, Any] = {
    "intro": "Upload the db_assess.py files once per site, and the Active Directory inventory once.",
    "sections": [
        {"type": "warnings", "title": "Rows the counts leave out", "path": "warnings"},
        {
            "type": "uploads",
            "title": "Database review files",
            "keys": ["db_inventory", "db_open_data_stores", "db_ad_reconcile", "db_sql_access"],
        },
        {"type": "uploads", "title": "From IAM_Audit.ps1", "keys": ["ad_sql_instances"]},
        {
            "type": "metrics",
            "title": "Listeners",
            "items": [
                {"path": "listeners", "label": "Database listeners"},
                {"path": "non_default_port", "label": "On a non-default port"},
                {"path": "open_data_stores", "label": "Open data stores (no login needed)"},
                {"path": "unencrypted", "label": "No encryption in transit offered"},
                {"path": "unsupported", "label": "End-of-support versions"},
                {"path": "internet_exposed", "label": "Reachable from the internet"},
            ],
        },
        {
            "type": "fields",
            "title": "Unsupported versions named in the report",
            "fields": [
                {
                    "path": UNSUPPORTED_VERSIONS_FIELD,
                    "label": "Unsupported database versions",
                    "type": "textarea",
                    "help": (
                        'One a line, for example "MySQL 5.5". Left empty, the versions the listener '
                        "inventory marks as past their end of support are listed."
                    ),
                },
            ],
        },
        {
            "type": "metrics",
            "title": "Listed in the report",
            "items": [{"path": UNSUPPORTED_VERSIONS_KEY, "label": "Unsupported versions"}],
        },
        {
            "type": "metrics",
            "title": "Active Directory reconciliation",
            "items": [
                {"path": "not_in_ad", "label": "SQL Server listeners Active Directory does not list"},
                {"path": "ad_not_seen", "label": "Active Directory instances not seen on the network"},
            ],
        },
        {
            "type": "metrics",
            "title": "Access as an ordinary domain user",
            "flag": "user_access",
            "items": [
                {"path": "sql_login_allowed", "label": "Instances the user can log in to"},
                {"path": "sql_elevated", "label": "Instances where the user is a sysadmin"},
            ],
        },
    ],
}

DEFINITIONS = (
    OptionDefinition(
        area="internal",
        option="sql",
        workbook_key=WORKBOOK_KEY,
        label="Database",
        uploads=(DB_INVENTORY, DB_OPEN_DATA_STORES, DB_AD_RECONCILE, DB_SQL_ACCESS, AD_SQL_INSTANCES),
        card=CARD,
        derive=derive,
    ),
)
