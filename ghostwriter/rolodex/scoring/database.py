"""Database review figures from ``db_assess.py`` and the AD SQL Server inventory.

Master spec section 7.5. The files are described in
``Database_Assessment_Spec.md``, sections 5.11 and 8. Nothing here is scored:
the option's score stays typed by the analyst.

Only the columns the counts need are kept. Database, index and login names,
service accounts, descriptions and evidence text are not stored.
"""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional

from ghostwriter.rolodex.option_uploads import stored_upload, upload_present, upload_rows
from ghostwriter.rolodex.scoring.common import norm
from ghostwriter.rolodex.scoring.context import option_flag
from ghostwriter.rolodex.scoring.types import OptionDefinition, UploadSpec

OPTION_ID = "internal.sql"
WORKBOOK_KEY = "sql"
ARTIFACT_KEY = "database"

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

_AD_NOT_SEEN = "notseenonthenetwork"
_NOT_IN_AD = "notinad"
_LOGIN_SUCCESS = "success"


def _count(rows: List[Mapping[str, Any]], column: str, value: str) -> int:
    return sum(1 for row in rows if norm(row.get(column)) == value)


def _sites(artifacts: Any, spec: UploadSpec) -> Dict[str, List[Mapping[str, Any]]]:
    """Return the rows of a per-site file, by site."""

    stored = stored_upload(artifacts, spec)
    sites: Dict[str, List[Mapping[str, Any]]] = {}
    if isinstance(stored, Mapping):
        for site, rows in stored.items():
            if isinstance(rows, list):
                sites[str(site)] = [row for row in rows if isinstance(row, Mapping)]
    return sites


def _open_data_stores(artifacts: Any) -> Optional[int]:
    """Count the open data stores, site by site.

    A site's count is its open data stores file. A site with an inventory
    but no such file is counted from the inventory's ``UnauthAccess`` column,
    which holds the same answer.
    """

    stores = _sites(artifacts, DB_OPEN_DATA_STORES)
    inventories = _sites(artifacts, DB_INVENTORY)
    if not stores and not inventories:
        return None
    total = sum(len(rows) for rows in stores.values())
    for site, rows in inventories.items():
        if site not in stores:
            total += _count(rows, "UnauthAccess", "yes")
    return total


def _internet_exposed(rows: List[Mapping[str, Any]]) -> Optional[int]:
    """Count the listeners seen from the internet. ``None`` when no listener was checked for it."""

    if rows and not any(norm(row.get("Internet")) in ("yes", "no") for row in rows):
        return None
    return _count(rows, "Internet", "yes")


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


def build_metrics(artifacts: Any) -> Dict[str, Optional[int]]:
    """Return the 7.5 counts. A count whose file is not uploaded is ``None``."""

    metrics: Dict[str, Optional[int]] = {
        "listeners": None,
        "non_default_port": None,
        "open_data_stores": _open_data_stores(artifacts),
        "unencrypted": None,
        "unsupported": None,
        "internet_exposed": None,
        "not_in_ad": None,
        "ad_not_seen": None,
        "sql_login_allowed": None,
        "sql_elevated": None,
    }
    if upload_present(artifacts, DB_INVENTORY):
        inventory = upload_rows(artifacts, DB_INVENTORY)
        metrics["listeners"] = len(inventory)
        metrics["non_default_port"] = _count(inventory, "DefaultPort", "no")
        metrics["unencrypted"] = _count(inventory, "EncryptionOffered", "no")
        metrics["unsupported"] = _count(inventory, "EndOfSupport", "yes")
        metrics["internet_exposed"] = _internet_exposed(inventory)
    if upload_present(artifacts, DB_AD_RECONCILE):
        reconcile = upload_rows(artifacts, DB_AD_RECONCILE)
        metrics["not_in_ad"] = _count(reconcile, "Result", _NOT_IN_AD)
        metrics["ad_not_seen"] = _count(reconcile, "Result", _AD_NOT_SEEN)
    if upload_present(artifacts, DB_SQL_ACCESS):
        access = upload_rows(artifacts, DB_SQL_ACCESS)
        metrics["sql_login_allowed"] = _count(access, "LoginResult", _LOGIN_SUCCESS)
        metrics["sql_elevated"] = _count(access, "IsSysadmin", "yes")
    return metrics


def _unsupported_typed(area: Any) -> bool:
    """Return ``True`` when the analyst has answered the unsupported databases question."""

    typed = area.get("unsupported_dbs") if isinstance(area, Mapping) else None
    return isinstance(typed, Mapping) and typed.get("confirm") not in (None, "")


def derive(area: Dict[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]) -> Dict[str, Any]:
    """Return the 7.5 counts, and fill the two existing fields the inventory answers.

    ``unsupported_dbs`` and ``db_types`` are filled only while the analyst has
    typed nothing there. ``weak_creds`` and ``total_open`` are never touched.
    """

    values: Dict[str, Any] = dict(build_metrics(artifacts))
    if option_flag(context, OPTION_ID, "user_access") is False:
        # The check is outside the project's scope: no count, whatever was uploaded before.
        values["sql_login_allowed"] = None
        values["sql_elevated"] = None
    if upload_present(artifacts, DB_INVENTORY):
        inventory = upload_rows(artifacts, DB_INVENTORY)
        if not _unsupported_typed(area):
            unsupported = values["unsupported"] or 0
            values["unsupported_dbs"] = {"confirm": "Yes" if unsupported else "No", "count": unsupported}
        if area.get("db_types") in (None, ""):
            labels = engine_labels(inventory)
            if labels:
                values["db_types"] = labels
    return values


CARD: Dict[str, Any] = {
    "intro": "Upload the db_assess.py files once per site, and the Active Directory inventory once.",
    "sections": [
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
