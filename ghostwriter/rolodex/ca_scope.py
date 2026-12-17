"""Scope resolver for the Profile, Depth and Size Cybersecurity Assessment model.

This is a port of the first script block of ``CA_ScopingForm_Reference.html``
(``caNormalize``, ``caQuoteDepth``, ``caScopingFile``, ``caScopingParse``)
without hours, rates or prices: Cyberwriter holds what is in scope, never
what it costs. The model data is ``ca/ca_model.json``, a pricing-free copy of
the reference build's ``MODEL``.

A project's scope is stored on ``Project.ca_scope`` in the shape of Tracer's
scope record: ``model_version``, ``depth``, ``users``, ``answers``, ``counts``,
``cloud``, ``addons``, ``adjustments`` and the cached ``resolved`` result.
"""

# Standard Libraries
import json
import re
from collections import OrderedDict
from copy import deepcopy
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple

CA_MODEL_PATH = Path(__file__).resolve().parent / "ca" / "ca_model.json"

CA_SCOPING_SCHEMA = "ecfirst.ca.scoping"
CA_SCOPING_VERSION = 1
CA_SCOPING_FILE_MAX_BYTES = 200 * 1024
CA_PACKAGE_MAX_BYTES = 5 * 1024 * 1024

CA_PROJECT_TYPE_NAME = "Cybersecurity Assessment"
LEGACY_TIER_TYPE_NAMES = (
    "silver",
    "gold",
    "platinum",
    "titanium",
    "platinum & titanium",
    "cloudfirst",
)

DEPTH_EXPRESS = "express"
DEPTH_COMPREHENSIVE = "comprehensive"

EXPRESS_STATEMENT = (
    "This Express Cybersecurity Assessment covers every assessment area applicable to the "
    "organization's environment, at reduced depth. It is not a comprehensive assessment. The "
    "activities listed in Not Performed were outside the scope of this engagement and no "
    "conclusion should be drawn about them."
)

_EXT_ADDR_CHOICES = ("16", "64", "256", "more")
_NUMBER_CAP = 1000000
_ADJUSTMENT_STATES = ("added", "removed")
_INT_RE = re.compile(r"^\s*([+-]?\d+)")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")

CA_PRESETS: Dict[str, Dict[str, Any]] = {
    "On-Premises": {
        "q1": True, "facilities": 1, "q2": True, "adDomains": 1, "q3": False, "q4": True,
        "hvPlatforms": 1, "q5": True, "wifiSites": 1, "q6": True, "firewalls": 1, "q7": True,
        "iotAddresses": 8, "q8": False, "q9": False, "providers": {}, "q10": False,
    },
    "Hybrid": {
        "q1": True, "facilities": 1, "q2": True, "adDomains": 1, "q3": True, "q4": True,
        "hvPlatforms": 1, "q5": True, "wifiSites": 1, "q6": True, "firewalls": 1, "q7": True,
        "iotAddresses": 8, "q8": True, "q9": False, "providers": {}, "q10": False,
    },
    "Cloud-Native": {
        "q1": False, "q2": False, "q3": False, "q4": False, "q5": False, "q6": False,
        "q7": False, "q8": True, "q9": True, "providers": {"azure": True}, "q10": False,
    },
}


class CaScopeError(ValueError):
    """Raised when a scope, scoping file or adjustment cannot be accepted."""


@lru_cache(maxsize=1)
def load_model() -> Dict[str, Any]:
    """Return the vendored model data."""

    with CA_MODEL_PATH.open(encoding="utf-8") as handle:
        return json.load(handle)


def model_version() -> str:
    return str(load_model().get("version") or "")


# ---------------------------------------------------------------------------
# Small helpers that mirror the reference build
# ---------------------------------------------------------------------------


def _int(value: Any, minimum: int, default: int) -> int:
    """``caInt``: parse a whole number, fall back to ``default``, raise to ``minimum``."""

    number: Optional[int] = None
    if isinstance(value, bool):
        number = None
    elif isinstance(value, int):
        number = value
    elif isinstance(value, float):
        if value == value and value not in (float("inf"), float("-inf")):
            number = int(value)
    elif isinstance(value, str):
        match = _INT_RE.match(value)
        if match:
            number = int(match.group(1))
    if number is None:
        number = default
    return minimum if number < minimum else number


def _num(value: Any, minimum: int, default: int) -> int:
    return min(_int(value, minimum, default), _NUMBER_CAP)


def _clean(value: Any, max_length: int) -> str:
    """``caClean`` for single-line text."""

    if isinstance(value, bool):
        text = ""
    elif isinstance(value, str):
        text = value
    elif isinstance(value, (int, float)):
        text = str(value)
    else:
        text = ""
    text = _CONTROL_RE.sub(" ", text).strip()
    return text[:max_length]


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _provider_ids() -> List[str]:
    return [provider["id"] for provider in load_model()["providers"]]


def _platform_ids() -> List[str]:
    return ["m365"] + _provider_ids()


def _flag_map(value: Any, allowed: Iterable[str], *, strict: bool) -> Dict[str, bool]:
    """Read a list of ids, or a map of id to boolean, keeping only ``allowed`` ids.

    With ``strict`` an id counts only when its value is the boolean ``True``,
    which is the rule for an untrusted scoping file.
    """

    if isinstance(value, (list, tuple)):
        chosen = [item for item in value if isinstance(item, str)]
    elif isinstance(value, Mapping):
        if strict:
            chosen = [key for key, flag in value.items() if flag is True]
        else:
            chosen = [key for key, flag in value.items() if flag]
    else:
        chosen = []
    return {item: True for item in allowed if item in chosen}


def platform_name(platform_id: str) -> str:
    if platform_id == "m365":
        return "Microsoft 365"
    for provider in load_model()["providers"]:
        if provider["id"] == platform_id:
            return provider["name"]
    return platform_id


def band_for_users(users: int) -> Dict[str, Any]:
    """``caBand``: the size band for a number of enabled users."""

    bands = load_model()["bands"]
    for band in bands:
        if band.get("maxUsers") is None or users <= band["maxUsers"]:
            return band
    return bands[-1]


# ---------------------------------------------------------------------------
# Normalising answers
# ---------------------------------------------------------------------------


def normalize(answers: Optional[Mapping[str, Any]]) -> Dict[str, Any]:
    """``caNormalize``: apply the gates. A gated question is treated as "no"."""

    a = _mapping(answers)
    providers_in = _flag_map(a.get("providers"), _provider_ids(), strict=False)
    n: Dict[str, Any] = {}
    n["depth"] = DEPTH_COMPREHENSIVE if a.get("depth") == DEPTH_COMPREHENSIVE else DEPTH_EXPRESS
    n["q1"] = bool(a.get("q1"))
    n["providers"] = [p for p in _provider_ids() if a.get("q9") and providers_in.get(p)]
    n["otherProvider"] = bool(a.get("q9") and a.get("otherProvider"))
    n["q9"] = len(n["providers"]) > 0
    n["q10"] = bool(a.get("q9") and (n["q9"] or n["otherProvider"]) and a.get("q10"))
    n["q2"] = bool((n["q1"] or n["q10"]) and a.get("q2"))
    n["q3"] = bool(n["q2"] and a.get("q3"))
    n["q4"] = bool(n["q1"] and a.get("q4"))
    n["q5"] = bool(n["q1"] and a.get("q5"))
    n["q6"] = bool(n["q1"] and a.get("q6"))
    n["q7"] = bool(n["q1"] and a.get("q7"))
    n["q8"] = bool(a.get("q8") or n["q3"])
    n["facilities"] = _int(a.get("facilities"), 1, 1) if n["q1"] else 0
    n["wifiSites"] = min(_int(a.get("wifiSites"), 1, 1), n["facilities"]) if n["q5"] else 0
    n["adDomains"] = _int(a.get("adDomains"), 1, 1) if n["q2"] else 0
    n["hvPlatforms"] = _int(a.get("hvPlatforms"), 1, 1) if n["q4"] else 0
    n["firewalls"] = _int(a.get("firewalls"), 1, 1) if n["q6"] else 0
    n["iotAddresses"] = _int(a.get("iotAddresses"), 1, 8) if n["q7"] else 0
    n["extraSites"] = _int(a.get("extraSites"), 0, 0)
    n["users"] = _int(a.get("users"), 1, 1)
    n["extDomains"] = _int(a.get("extDomains"), 1, 1)
    ext_addr = str(a.get("extAddr"))
    n["extAddr"] = ext_addr if ext_addr in _EXT_ADDR_CHOICES else "16"
    n["internal"] = n["q1"] or n["q10"]
    n["footholds"] = _int(a.get("footholds"), 1, 1) if n["internal"] else 0
    n["cisSystems"] = _int(a.get("cisSystems"), 0, 8) if n["internal"] else 0
    n["servers"] = _int(a.get("servers"), 0, 0) if n["internal"] else 0
    # Cloud benchmark choices
    n["platforms"] = (["m365"] if n["q8"] else []) + list(n["providers"])
    included = a.get("includedProvider")
    n["includedProvider"] = (
        included if included in n["providers"] else (n["providers"][0] if n["providers"] else None)
    )
    pick = a.get("expressPick")
    n["expressPick"] = pick if pick in n["platforms"] else (n["platforms"][0] if n["platforms"] else None)
    n["secondL1"] = bool(a.get("secondL1"))
    extra_in = _flag_map(a.get("extraProviders"), _provider_ids(), strict=False)
    l2_in = _flag_map(a.get("l2"), _platform_ids(), strict=False)
    n["extraProviders"] = {p: bool(extra_in.get(p)) for p in n["providers"]}
    n["l2"] = {p: bool(l2_in.get(p)) for p in n["platforms"]}
    n["dbEngines"] = _int(a.get("dbEngines"), 0, 0) if n["internal"] else 0
    n["dbInstances"] = (
        max(_int(a.get("dbInstances"), 0, n["dbEngines"]), n["dbEngines"]) if n["dbEngines"] else 0
    )
    return n


def question_gates(answers: Optional[Mapping[str, Any]]) -> Dict[str, Any]:
    """Say which profile questions are open for a set of raw answers.

    A question that is not open is shown greyed out and is treated as "no".
    ``locked_yes`` lists the questions another answer forces to yes.
    """

    a = _mapping(answers)
    n = normalize(a)
    has_provider = bool(n["providers"]) or n["otherProvider"]
    return {
        "open": {
            "q1": True,
            "q2": bool(n["q1"] or n["q10"]),
            "q3": bool(n["q2"]),
            "q4": bool(n["q1"]),
            "q5": bool(n["q1"]),
            "q6": bool(n["q1"]),
            "q7": bool(n["q1"]),
            "q8": not n["q3"],
            "q9": True,
            "q10": bool(a.get("q9") and has_provider),
            "q11": True,
        },
        "locked_yes": ["q8"] if n["q3"] else [],
        "internal": bool(n["internal"]),
        "platforms": list(n["platforms"]),
        "providers": list(n["providers"]),
    }


def flags(n: Mapping[str, Any]) -> Dict[str, bool]:
    """``caFlags``: the conditions a model item can name in ``when``."""

    return {
        "always": True,
        "q1": n["q1"], "q2": n["q2"], "q3": n["q3"], "q4": n["q4"], "q5": n["q5"],
        "q6": n["q6"], "q7": n["q7"], "q8": n["q8"],
        "internal": n["internal"],
        "endpoint": n["q2"] or n["q8"],
        "entraOnly": n["q8"] and not n["q2"],
        "rogueCheck": n["q1"] and n["q2"],
    }


def profile(n: Mapping[str, Any]) -> Dict[str, str]:
    """``caProfile``: the profile label, with its short qualifiers."""

    if n["q2"]:
        base = "Hybrid" if n["q3"] else "On-Premises"
    else:
        base = "Cloud-Native" if n["q8"] else "Custom combination"
    extra: List[str] = []
    if base == "Cloud-Native":
        extra.append("with an office" if n["q1"] else "fully remote")
    if n["q2"] and not n["q1"]:
        extra.append("AD on hosted or cloud servers")
    if base == "On-Premises" and n["q8"]:
        extra.append("with Microsoft 365")
    if base != "Cloud-Native" and n["q9"]:
        extra.append("with cloud workloads")
    if n["q10"]:
        extra.append("with cloud virtual machines")
    if base == "Custom combination" and not n["q1"] and not n["q9"]:
        extra = ["external only"]
    label = base + (", " + ", ".join(extra) if extra else "")
    return {"base": base, "label": label}


def engagement_name(depth: str) -> str:
    prefix = "Express" if depth != DEPTH_COMPREHENSIVE else "Comprehensive"
    return f"{prefix} Cybersecurity Assessment"


def engagement_name_with_article(depth: str) -> str:
    article = "an" if depth != DEPTH_COMPREHENSIVE else "a"
    return f"{article} {engagement_name(depth)}"


# ---------------------------------------------------------------------------
# Resolving a depth
# ---------------------------------------------------------------------------


def _plural(count: int) -> str:
    return "s" if count > 1 else ""


def resolve_depth(n: Mapping[str, Any], depth: str) -> Dict[str, Any]:
    """``caQuoteDepth`` without hours or prices: what is in scope at ``depth``."""

    model = load_model()
    f = flags(n)
    band = band_for_users(n["users"])
    comp = depth == DEPTH_COMPREHENSIVE
    items: List[Dict[str, Any]] = []
    not_performed: List[str] = []
    # Comprehensive-only items left out of an Express, by id, so that an
    # adjustment can bring one back and take it off the Not Performed list.
    not_performed_items: Dict[str, str] = OrderedDict()
    not_assessed: List[str] = []
    notes: List[str] = []
    custom: List[str] = []
    units: List[Dict[str, Any]] = []
    addons: List[Dict[str, Any]] = []

    for item in model["items"]:
        if not f.get(item["when"]):
            continue
        if item["depth"] == DEPTH_COMPREHENSIVE and not comp:
            if item.get("np") is not False:
                label = item.get("npName") or item["name"]
                not_performed.append(label)
                not_performed_items[item["id"]] = label
            continue
        name = item["name"]
        if item["id"] == "int-sample":
            name += f" ({band['sample']} hosts, picked by ecfirst)"
        if item["id"] == "int-endpoint":
            name += " (from Active Directory)" if n["q2"] else " (from Entra and Intune)"
        items.append({"id": item["id"], "area": item["area"], "name": name})

    if comp:
        # At Comprehensive the full scan replaces the sample: one line.
        ids = [row["id"] for row in items]
        if "int-sample" in ids and "int-full" in ids:
            items.pop(ids.index("int-sample"))

    # Cloud benchmarks
    l1: List[str] = []
    cloud: List[Dict[str, Any]] = []
    if n["platforms"]:
        if comp:
            if n["q8"]:
                l1.append("m365")
            if n["includedProvider"]:
                l1.append(n["includedProvider"])
        else:
            l1.append(n["expressPick"])
        for platform in l1:
            cloud.append(
                {
                    "id": f"cloud-l1-{platform}",
                    "area": "Cloud",
                    "name": f"{platform_name(platform)} CIS Level 1 benchmark",
                    "platform": platform,
                }
            )

    def add_on(name: str, qty: int) -> None:
        if qty > 0:
            addons.append({"name": name, "qty": qty})

    def unit(key: str, qty: int) -> None:
        if qty > 0:
            units.append({"key": key, "name": model["units"][key]["name"], "qty": qty})

    if comp:
        second = None
    elif n["expressPick"] == "m365":
        second = n["includedProvider"]
    else:
        second = "m365" if n["q8"] else None
    second_allowed = (not comp) and n["q2"] and bool(second)
    l1_all = list(l1)
    if not comp and len(n["platforms"]) > 1:
        if second_allowed and n["secondL1"]:
            add_on(f"Second CIS Level 1 benchmark at Express: {platform_name(second)}", 1)
            l1_all.append(second)
    if comp:
        for provider in n["providers"]:
            if provider != n["includedProvider"] and n["extraProviders"].get(provider):
                add_on(f"Additional cloud provider, CIS Level 1: {platform_name(provider)}", 1)
                l1_all.append(provider)
    for platform in n["platforms"]:
        if platform in l1_all:
            continue
        if comp:
            not_assessed.append(platform_name(platform))
        else:
            not_performed.append(f"{platform_name(platform)} CIS Level 1 benchmark (not picked)")
    l2: List[str] = []
    for platform in l1_all:
        if n["l2"].get(platform):
            add_on(f"CIS Level 2: {platform_name(platform)}", 1)
            l2.append(platform)
    if n["dbEngines"] > 0:
        add_on(model["addons"]["dbFirst"]["name"], n["dbEngines"])
        add_on(model["addons"]["dbFurther"]["name"], n["dbInstances"] - n["dbEngines"])

    # Extra units
    included = model["included"]
    unit("extDomain", n["extDomains"] - included["extDomains"])
    if n["extAddr"] == "64":
        unit("extAddr64", 1)
    if n["extAddr"] == "256":
        unit("extAddr256", 1)
    if n["extraSites"] > 0:
        if comp:
            unit("webSite", n["extraSites"])
        else:
            count = n["extraSites"]
            not_performed.append(
                f"Web application scanning of {count} additional web site{_plural(count)} "
                f"or application{_plural(count)}"
            )
    if n["q2"]:
        unit("adDomainComprehensive" if comp else "adDomainExpress", n["adDomains"] - included["adDomains"])
    if n["q6"]:
        unit("firewallComprehensive" if comp else "firewallExpress", n["firewalls"] - included["firewalls"])
    if n["q1"]:
        extra_wifi = n["wifiSites"] - 1 if n["q5"] else 0
        unit("facilityWirelessComprehensive" if comp else "facilityWirelessExpress", extra_wifi)
        unit("facility", n["facilities"] - included["facilities"] - extra_wifi)
    if n["q7"]:
        unit("iotBlock", -(-max(0, n["iotAddresses"] - included["iotAddresses"]) // 8))
    if n["internal"]:
        unit("foothold", n["footholds"] - included["footholds"])
    if n["internal"] and comp:
        unit("cisBlock", -(-max(0, n["cisSystems"] - included["cisSystems"]) // 4))
    if n["q4"] and comp:
        unit("hvPlatform", n["hvPlatforms"] - included["hvPlatforms"])

    # Custom-scope triggers and notes
    if band.get("custom"):
        custom.append("More than 5,000 enabled users (band XL)")
    if n["extAddr"] == "more":
        custom.append("More than 256 external IP addresses")
    if n["otherProvider"]:
        custom.append("A cloud provider other than Azure, AWS, OCI or GCP (not currently supported)")
    if comp and n["internal"] and n["servers"] > model["scannedAssetCap"]:
        custom.append("More than 1,024 servers and infrastructure devices at Comprehensive")
    if not comp and len(n["providers"]) > 1:
        notes.append("More than one cloud provider at Express is handled case by case.")
    if not comp and len(n["platforms"]) > 1 and not n["q2"]:
        notes.append(
            "A second Level 1 benchmark cannot be added to an Express Cloud-Native assessment. "
            "Wanting both is the move to Comprehensive."
        )
    if comp and n["q1"]:
        notes.append(
            "Comprehensive includes SNMP write testing, which changes and then restores settings "
            "on the client's devices. Name it in the SOW."
        )
    if comp and n["q5"]:
        notes.append(
            "Comprehensive includes wireless key capture, which can briefly disconnect devices "
            "from the client's wireless networks. Name it in the SOW."
        )
    if n["q1"] and n["q10"] and n["footholds"] < 2:
        notes.append(
            "Offices plus cloud virtual machines usually need two scanning footholds. "
            "Check the foothold count."
        )

    return {
        "depth": depth,
        "band": band["id"],
        "sample": band["sample"],
        "items": items,
        "cloud": cloud,
        "units": units,
        "addons": addons,
        "not_performed": not_performed,
        "not_performed_items": dict(not_performed_items),
        "not_assessed": not_assessed,
        "notes": notes,
        "custom": custom,
        "l1": l1_all,
        "l2": l2,
        "second_allowed": bool(second_allowed),
        "second_name": platform_name(second) if second else None,
    }


# ---------------------------------------------------------------------------
# The scope record
# ---------------------------------------------------------------------------


def record_from_answers(n: Mapping[str, Any]) -> Dict[str, Any]:
    """``caScopingFile`` without the envelope: normalised answers in Tracer's field names."""

    return {
        "depth": n["depth"],
        "users": n["users"],
        "answers": {
            "q1": n["q1"], "q2": n["q2"], "q3": n["q3"], "q4": n["q4"], "q5": n["q5"],
            "q6": n["q6"], "q7": n["q7"], "q8": n["q8"],
            "q9": bool(n["q9"] or n["otherProvider"]),
            "q10": n["q10"],
            "q11": n["extraSites"] > 0,
            "providers": list(n["providers"]),
            "otherProvider": n["otherProvider"],
        },
        "counts": {
            "extDomains": n["extDomains"], "extAddr": n["extAddr"], "extraSites": n["extraSites"],
            "adDomains": n["adDomains"], "facilities": n["facilities"], "wifiSites": n["wifiSites"],
            "firewalls": n["firewalls"], "iotAddresses": n["iotAddresses"],
            "footholds": n["footholds"], "cisSystems": n["cisSystems"],
            "hvPlatforms": n["hvPlatforms"], "servers": n["servers"],
        },
        "cloud": {"expressPick": n["expressPick"], "includedProvider": n["includedProvider"]},
        "addons": {
            "secondL1": n["secondL1"],
            "extraProviders": [p for p in n["providers"] if n["extraProviders"].get(p)],
            "l2": [p for p in n["platforms"] if n["l2"].get(p)],
            "dbEngines": n["dbEngines"],
            "dbInstances": n["dbInstances"],
        },
    }


def answers_from_record(record: Any) -> Tuple[Dict[str, Any], List[str]]:
    """Read a scope record into flat answers, treating every value as untrusted.

    This is the body of ``caScopingParse``: only known fields are read, a
    boolean is true only when it is the JSON value ``true``, numbers are
    clamped, and ids that are not in the model are dropped. Returns the
    answers in the shape :func:`normalize` takes, and any warnings.
    """

    o = _mapping(record)
    answers_in = _mapping(o.get("answers"))
    counts = _mapping(o.get("counts"))
    cloud = _mapping(o.get("cloud"))
    addons = _mapping(o.get("addons"))
    warnings: List[str] = []
    provider_ids = _provider_ids()
    platform_ids = _platform_ids()
    a: Dict[str, Any] = {}

    if o.get("depth") not in (DEPTH_EXPRESS, DEPTH_COMPREHENSIVE):
        warnings.append("The file does not say which depth. Express is assumed.")
    a["depth"] = DEPTH_COMPREHENSIVE if o.get("depth") == DEPTH_COMPREHENSIVE else DEPTH_EXPRESS
    for key in ("q1", "q2", "q3", "q4", "q5", "q6", "q7", "q8", "q10"):
        a[key] = answers_in.get(key) is True
    a["providers"] = _flag_map(answers_in.get("providers"), provider_ids, strict=True)
    a["otherProvider"] = answers_in.get("otherProvider") is True
    a["q9"] = answers_in.get("q9") is True or bool(a["providers"]) or a["otherProvider"]
    if not _int(o.get("users"), 0, 0) >= 1:
        warnings.append("The file has no enabled user count. 1 is assumed: enter the real number.")
    a["users"] = _num(o.get("users"), 1, 1)
    a["extDomains"] = _num(counts.get("extDomains"), 1, 1)
    ext_addr = str(counts.get("extAddr"))
    a["extAddr"] = ext_addr if ext_addr in _EXT_ADDR_CHOICES else "16"
    extra_sites = _num(counts.get("extraSites"), 0, 0)
    a["q11"] = extra_sites > 0
    a["extraSites"] = max(1, extra_sites) if a["q11"] else 0
    a["adDomains"] = _num(counts.get("adDomains"), 1, 1)
    a["facilities"] = _num(counts.get("facilities"), 1, 1)
    a["wifiSites"] = _num(counts.get("wifiSites"), 1, 1)
    a["firewalls"] = _num(counts.get("firewalls"), 1, 1)
    a["hvPlatforms"] = _num(counts.get("hvPlatforms"), 1, 1)
    a["iotAddresses"] = _num(counts.get("iotAddresses"), 1, 8) if a["q7"] else 8
    a["footholds"] = _num(counts.get("footholds"), 1, 1)
    a["cisSystems"] = _num(counts.get("cisSystems"), 0, 8) if (a["q1"] or a["q10"]) else 8
    a["servers"] = _num(counts.get("servers"), 0, 0)
    pick = cloud.get("expressPick")
    a["expressPick"] = pick if isinstance(pick, str) and pick in platform_ids else "m365"
    included = cloud.get("includedProvider")
    a["includedProvider"] = included if isinstance(included, str) and included in provider_ids else None
    a["secondL1"] = addons.get("secondL1") is True
    a["extraProviders"] = _flag_map(addons.get("extraProviders"), provider_ids, strict=True)
    a["l2"] = _flag_map(addons.get("l2"), platform_ids, strict=True)
    a["dbEngines"] = _num(addons.get("dbEngines"), 0, 0)
    a["dbInstances"] = _num(addons.get("dbInstances"), 0, 0)
    return a, warnings


def clean_adjustments(value: Any) -> Dict[str, Dict[str, str]]:
    """Keep only well-formed item adjustments: a known state and a reason."""

    cleaned: Dict[str, Dict[str, str]] = OrderedDict()
    for item_id, entry in _mapping(value).items():
        if not isinstance(item_id, str) or not isinstance(entry, Mapping):
            continue
        state = entry.get("state")
        if state not in _ADJUSTMENT_STATES:
            continue
        cleaned[_clean(item_id, 80)] = {
            "state": state,
            "reason": _clean(entry.get("reason"), 500),
            "by": _clean(entry.get("by"), 120),
            "at": _clean(entry.get("at"), 40),
        }
    return cleaned


def _apply_adjustments(
    resolved: Dict[str, Any],
    n: Mapping[str, Any],
    adjustments: Mapping[str, Mapping[str, str]],
    *,
    strict: bool,
) -> Tuple[Dict[str, Dict[str, str]], List[str]]:
    """Apply item adjustments to ``resolved`` in place.

    Returns the adjustments that were kept, and a message for each one that
    was dropped. With ``strict`` a bad adjustment raises instead.
    """

    model_items = OrderedDict((item["id"], item) for item in load_model()["items"])
    item_flags = flags(n)
    kept: Dict[str, Dict[str, str]] = OrderedDict()
    dropped: List[str] = []
    excluded: List[Dict[str, str]] = []

    def refuse(message: str) -> None:
        if strict:
            raise CaScopeError(message)
        dropped.append(message)

    for item_id, entry in adjustments.items():
        state = entry.get("state")
        reason = (entry.get("reason") or "").strip()
        if not reason:
            refuse(f"The adjustment to {item_id} has no reason.")
            continue
        in_scope_ids = [row["id"] for row in resolved["items"]]
        cloud_ids = [row["id"] for row in resolved["cloud"]]
        if state == "removed":
            if item_id in in_scope_ids:
                row = resolved["items"].pop(in_scope_ids.index(item_id))
            elif item_id in cloud_ids:
                row = resolved["cloud"].pop(cloud_ids.index(item_id))
                if row.get("platform") in resolved["l1"]:
                    resolved["l1"].remove(row["platform"])
                if row.get("platform") in resolved["l2"]:
                    resolved["l2"].remove(row["platform"])
            else:
                refuse(f"{item_id} is not in scope, so it cannot be removed.")
                continue
            excluded.append({"id": item_id, "item": row["name"], "reason": reason})
            kept[item_id] = dict(entry)
        elif state == "added":
            item = model_items.get(item_id)
            if item is None:
                refuse(f"{item_id} is not an item in the model.")
                continue
            if not item_flags.get(item["when"]):
                refuse(f"{item['name']} does not apply to this client, so it cannot be added.")
                continue
            if item_id in in_scope_ids:
                refuse(f"{item['name']} is already in scope.")
                continue
            resolved["items"].append(
                {"id": item_id, "area": item["area"], "name": item["name"], "added": True}
            )
            label = resolved["not_performed_items"].pop(item_id, None)
            if label in resolved["not_performed"]:
                resolved["not_performed"].remove(label)
            kept[item_id] = dict(entry)
    resolved["excluded_by_agreement"] = excluded
    return kept, dropped


# Model item ids that switch each scoping option on (spec section 5.3).
_OPTION_ITEMS: "OrderedDict[Tuple[str, str], Tuple[str, ...]]" = OrderedDict(
    [
        (("external", "osint"), ("ext-osint", "ext-osint-depth")),
        (("external", "dns"), ("ext-dns",)),
        (("external", "nexpose"), ("ext-vuln", "ext-validation")),
        (("external", "web"), ("ext-web",)),
        (("internal", "nexpose"), ("int-discovery", "int-sample", "int-full", "int-validation")),
        (("internal", "iot_iomt"), ("int-iot",)),
        (("internal", "endpoint"), ("int-endpoint",)),
        (("internal", "snmp"), ("int-db", "int-snmp-write")),
        (("internal", "sql"), ("int-db", "int-sql-user")),
        (("internal", "shares"), ("int-shares", "int-share-content")),
        (("internal", "virt_backup"), ("int-virt", "int-hv-review", "int-backup-q", "int-backup-ev")),
        (("internal", "system_configuration"), ("int-cis",)),
        (("iam", "ad"), ("iam-ad",)),
        (("iam", "ad_attack_paths"), ("iam-ad",)),
        (("iam", "password"), ("iam-ad", "iam-hash")),
        (("iam", "entra_identity"), ("iam-entra", "iam-entra-hygiene", "iam-hybrid")),
        (("wireless", "walkthru"), ("wl-survey", "wl-rogue-check", "wl-settings", "wl-psk-crack")),
        (("wireless", "segmentation"), ("wl-segmentation",)),
        (("firewall", "os"), ("fw-config",)),
        (("firewall", "configuration"), ("fw-config",)),
        (("firewall", "rules"), ("fw-rules",)),
    ]
)


def _scoping_from_resolved(resolved: Mapping[str, Any], n: Mapping[str, Any]) -> Dict[str, Dict[str, bool]]:
    # Imported here: ``models`` imports this module for the ``Project`` helpers.
    from ghostwriter.rolodex.models import (  # pylint: disable=import-outside-toplevel
        default_project_scoping,
    )

    item_ids = {row["id"] for row in resolved["items"]}
    scoping = default_project_scoping()
    for (category, option), ids in _OPTION_ITEMS.items():
        if option in scoping.get(category, {}) and item_ids.intersection(ids):
            scoping[category][option] = True
    if n["dbEngines"] > 0 and "db_benchmark" in scoping.get("internal", {}):
        scoping["internal"]["db_benchmark"] = True
    for platform in resolved["l1"]:
        if platform in scoping.get("cloud", {}):
            scoping["cloud"][platform] = True
    for category, state in scoping.items():
        state["selected"] = any(value for key, value in state.items() if key != "selected")
    return scoping


def _option_flags(resolved: Mapping[str, Any], n: Mapping[str, Any]) -> Dict[str, Dict[str, Any]]:
    """Per-option details the cards and the report read (spec section 5.3)."""

    item_ids = {row["id"] for row in resolved["items"]}
    express = resolved["depth"] != DEPTH_COMPREHENSIVE
    option_flags: Dict[str, Dict[str, Any]] = {
        "external.nexpose": {"validation": "ext-validation" in item_ids},
        "external.osint": {"depth_pass": "ext-osint-depth" in item_ids},
        "internal.nexpose": {
            "validation": "int-validation" in item_ids,
            "selection": "full" if "int-full" in item_ids else "sample",
            "sample_size": resolved["sample"],
        },
        "internal.endpoint": {"endpoint_mode": "ad" if n["q2"] else "cloud"},
        "internal.snmp": {"write_tested": "int-snmp-write" in item_ids},
        "internal.sql": {"user_access": "int-sql-user" in item_ids},
        "internal.shares": {"content_sampling": "int-share-content" in item_ids},
        "internal.virt_backup": {
            "virtualization": "int-virt" in item_ids,
            "platform_review": "int-hv-review" in item_ids,
            "backup_evidence": "self_reported" if express else "reviewed",
        },
        "iam.password": {"hashes_cracked": "iam-hash" in item_ids},
        "wireless.walkthru": {
            "rogue_validation": "wl-rogue-check" in item_ids,
            "client_networks": "wl-settings" in item_ids,
            "psk_crack": "wl-psk-crack" in item_ids,
        },
    }
    for platform in resolved["l1"]:
        option_flags[f"cloud.{platform}"] = {
            "cis_level": "1+2" if platform in resolved["l2"] else "1"
        }
    return option_flags


def build_scope(
    answers: Optional[Mapping[str, Any]],
    adjustments: Optional[Mapping[str, Any]] = None,
    *,
    strict_adjustments: bool = False,
    extra: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    """Return the scope record to store on ``Project.ca_scope``.

    ``answers`` are flat answers as :func:`normalize` takes them. The record
    is rebuilt from them in full, so nothing a browser sends as ``resolved``
    is ever trusted.
    """

    n = normalize(answers)
    resolved = resolve_depth(n, n["depth"])
    kept, dropped = _apply_adjustments(
        resolved, n, clean_adjustments(adjustments), strict=strict_adjustments
    )
    label = profile(n)
    resolved.update(
        {
            "profile_base": label["base"],
            "profile_label": label["label"],
            "engagement_name": engagement_name(n["depth"]),
            "item_ids": [row["id"] for row in resolved["items"]],
            "dropped_adjustments": dropped,
        }
    )
    resolved["scoping"] = _scoping_from_resolved(resolved, n)
    resolved["option_flags"] = _option_flags(resolved, n)
    record = record_from_answers(n)
    scope: Dict[str, Any] = OrderedDict()
    scope["model_version"] = model_version()
    scope.update(record)
    scope["adjustments"] = kept
    scope["resolved"] = resolved
    for key, value in _mapping(extra).items():
        if key not in scope:
            scope[key] = value
    return scope


def rebuild_scope(scope: Any) -> Optional[Dict[str, Any]]:
    """Re-resolve a stored or submitted scope record from its answers."""

    if not isinstance(scope, Mapping) or not scope:
        return None
    answers, _warnings = answers_from_record(scope)
    extra = {}
    if isinstance(scope.get("package_answers"), Mapping):
        extra["package_answers"] = deepcopy(dict(scope["package_answers"]))
    return build_scope(answers, scope.get("adjustments"), extra=extra)


def scoping_from_scope(scope: Any) -> Dict[str, Dict[str, bool]]:
    """Return the ``Project.scoping`` structure a scope record resolves to."""

    rebuilt = rebuild_scope(scope)
    if rebuilt is None:
        from ghostwriter.rolodex.models import (  # pylint: disable=import-outside-toplevel
            default_project_scoping,
        )

        return default_project_scoping()
    return rebuilt["resolved"]["scoping"]


def scoping_differences(scope: Any, scoping: Any) -> List[Dict[str, Any]]:
    """List the options where ``scoping`` differs from what ``scope`` resolves to."""

    from ghostwriter.rolodex.models import (  # pylint: disable=import-outside-toplevel
        PROJECT_SCOPING_CONFIGURATION,
        normalize_project_scoping,
    )

    if not isinstance(scope, Mapping) or not scope:
        return []
    expected = _mapping(_mapping(scope.get("resolved")).get("scoping"))
    if not expected:
        expected = scoping_from_scope(scope)
    actual = normalize_project_scoping(scoping if isinstance(scoping, Mapping) else {})
    differences: List[Dict[str, Any]] = []
    for category, config in PROJECT_SCOPING_CONFIGURATION.items():
        for option, option_label in config.get("options", {}).items():
            sold = bool(_mapping(expected.get(category)).get(option))
            reported = bool(
                _mapping(actual.get(category)).get("selected")
                and _mapping(actual.get(category)).get(option)
            )
            if sold != reported:
                differences.append(
                    {
                        "category": category,
                        "option": option,
                        "label": f"{config.get('label', category)}: {option_label}",
                        "in_scope": sold,
                        "selected": reported,
                    }
                )
    return differences


# ---------------------------------------------------------------------------
# Reading uploads
# ---------------------------------------------------------------------------


def parse_scoping_file(obj: Any) -> Dict[str, Any]:
    """Read a scoping file (``CA_ScopingForm_Spec.md`` section 8.9)."""

    if not isinstance(obj, Mapping) or obj.get("schema") != CA_SCOPING_SCHEMA:
        raise CaScopeError("This is not a Cybersecurity Assessment scoping file.")
    version = obj.get("schema_version")
    if isinstance(version, bool) or version != CA_SCOPING_VERSION:
        raise CaScopeError(
            f"This scoping file is version {_clean(version, 10)}. "
            f"Cyberwriter reads version {CA_SCOPING_VERSION}."
        )
    answers, warnings = answers_from_record(obj)
    return {
        "kind": "scoping_file",
        "answers": answers,
        "adjustments": {},
        "warnings": warnings,
        "package_answers": None,
        "organization": _clean(_mapping(obj.get("contact")).get("organization"), 120),
    }


def parse_engagement_package(obj: Any) -> Dict[str, Any]:
    """Read the scope record out of a Tracer engagement package.

    The package carries the scope record and the client's non-secret answers
    keyed by question ID. The scope record is read from ``scope`` when that
    key is present, otherwise from the top level.
    """

    if not isinstance(obj, Mapping):
        raise CaScopeError("This is not a Cybersecurity Assessment engagement package.")
    nested = obj.get("scope")
    record = nested if isinstance(nested, Mapping) else obj
    if not isinstance(record.get("answers"), Mapping) or "depth" not in record:
        raise CaScopeError("This engagement package has no scope record.")
    answers, warnings = answers_from_record(record)
    package_answers = None
    if isinstance(nested, Mapping) and isinstance(obj.get("answers"), Mapping):
        package_answers = dict(obj["answers"])
    return {
        "kind": "engagement_package",
        "answers": answers,
        "adjustments": clean_adjustments(record.get("adjustments")),
        "warnings": warnings,
        "package_answers": package_answers,
        "organization": "",
    }


def parse_upload(raw: bytes) -> Dict[str, Any]:
    """Read an uploaded scoping file or engagement package, whichever it is."""

    if len(raw) > CA_PACKAGE_MAX_BYTES:
        raise CaScopeError("The file is too large to be a scoping file or an engagement package.")
    try:
        obj = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise CaScopeError("The file is not JSON.") from exc
    if isinstance(obj, Mapping) and "schema" in obj:
        if len(raw) > CA_SCOPING_FILE_MAX_BYTES:
            raise CaScopeError("The scoping file is larger than 200 KB.")
        return parse_scoping_file(obj)
    return parse_engagement_package(obj)
