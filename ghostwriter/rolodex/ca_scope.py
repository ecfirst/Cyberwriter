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
import math
import re
from collections import OrderedDict
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple

CA_MODEL_PATH = Path(__file__).resolve().parent / "ca" / "ca_model.json"

CA_SCOPING_SCHEMA = "ecfirst.ca.scoping"
CA_SCOPING_VERSION = 1
# Size limits, in one place. A scoping file is small by design; an engagement
# package also carries the client's answers. The preview request and the
# hidden form field carry only the scope answers, never the package.
CA_SCOPING_FILE_MAX_BYTES = 200 * 1024
CA_PACKAGE_MAX_BYTES = 5 * 1024 * 1024
CA_PREVIEW_MAX_BYTES = 64 * 1024
CA_FORM_FIELD_MAX_BYTES = 64 * 1024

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
# Every count, including enabled users, is a whole number up to this value.
_NUMBER_CAP = 1000000
# Longest text read as a number. Longer text is never converted.
_NUMBER_TEXT_MAX = 12
_ADJUSTMENT_STATES = ("added", "removed")
_REASON_MAX = 500
_INT_RE = re.compile(r"^\s*([+-]?\d+)")
_WHOLE_RE = re.compile(r"^\d+$")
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
    """Raised when a scope, scoping file or adjustment cannot be accepted.

    ``messages`` lists every problem found, for a form to show.
    """

    def __init__(self, message: str, messages: Optional[Iterable[str]] = None):
        super().__init__(message)
        self.messages: List[str] = list(messages) if messages else [str(message)]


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
    """``caInt``: parse a whole number, fall back to ``default``, keep it in range.

    This is the lenient reading used to draw a preview and to read a stored
    record. It never raises: text longer than ``_NUMBER_TEXT_MAX`` is not
    converted, and the result is held between ``minimum`` and ``_NUMBER_CAP``.
    :func:`validate_answers` is the strict reading used before a save.
    """

    number: Optional[int] = None
    if isinstance(value, bool):
        number = None
    elif isinstance(value, int):
        number = max(-_NUMBER_CAP, min(value, _NUMBER_CAP))
    elif isinstance(value, float):
        if math.isfinite(value):
            number = int(max(-_NUMBER_CAP, min(value, _NUMBER_CAP)))
    elif isinstance(value, str) and len(value) <= _NUMBER_TEXT_MAX:
        match = _INT_RE.match(value)
        if match:
            number = int(match.group(1))
    if number is None:
        number = default
    return max(minimum, min(number, _NUMBER_CAP))


def _num(value: Any, minimum: int, default: int) -> int:
    return _int(value, minimum, default)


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

    # Depth and enabled users are never assumed: a missing one is left empty
    # for the analyst to enter, and the save refuses it until they do.
    if o.get("depth") not in (DEPTH_EXPRESS, DEPTH_COMPREHENSIVE):
        warnings.append("The file does not say which depth. Choose Express or Comprehensive.")
        a["depth"] = None
    else:
        a["depth"] = o["depth"]
    for key in ("q1", "q2", "q3", "q4", "q5", "q6", "q7", "q8", "q10"):
        a[key] = answers_in.get(key) is True
    a["providers"] = _flag_map(answers_in.get("providers"), provider_ids, strict=True)
    a["otherProvider"] = answers_in.get("otherProvider") is True
    a["q9"] = answers_in.get("q9") is True or bool(a["providers"]) or a["otherProvider"]
    a["users"] = _strict_whole(o.get("users"), "Enabled users", 1, [])
    if a["users"] is None:
        warnings.append("The file has no usable enabled user count. Enter the number of enabled users.")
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


# ---------------------------------------------------------------------------
# Strict validation: the one way a scope gets saved
# ---------------------------------------------------------------------------

_BOOLEAN_KEYS = (
    "q1", "q2", "q3", "q4", "q5", "q6", "q7", "q8", "q9", "q10", "q11",
    "otherProvider", "secondL1",
)

# Count -> (what to call it, least value when its question applies, the
# normalised answer that says it applies). A count whose question does not
# apply may be 0, which is how a stored record holds it.
_COUNT_RULES: "OrderedDict[str, Tuple[str, int, str]]" = OrderedDict(
    [
        ("extDomains", ("External domains", 1, "always")),
        ("extraSites", ("Additional web sites", 0, "always")),
        ("facilities", ("Facilities", 1, "q1")),
        ("wifiSites", ("Facilities with wireless", 1, "q5")),
        ("adDomains", ("Active Directory domains", 1, "q2")),
        ("hvPlatforms", ("Hypervisor platforms", 1, "q4")),
        ("firewalls", ("Firewalls", 1, "q6")),
        ("iotAddresses", ("IoT addresses", 1, "q7")),
        ("footholds", ("Footholds", 1, "internal")),
        ("cisSystems", ("CIS systems", 0, "internal")),
        ("servers", ("Servers", 0, "internal")),
        ("dbEngines", ("Database engines", 0, "internal")),
        ("dbInstances", ("Database instances", 0, "internal")),
    ]
)

ANSWER_KEYS = (
    ("depth", "users", "extAddr", "expressPick", "includedProvider", "providers", "extraProviders", "l2")
    + _BOOLEAN_KEYS
    + tuple(_COUNT_RULES)
)


def _strict_whole(value: Any, label: str, minimum: int, errors: List[str]) -> Optional[int]:
    """Read a whole number exactly. Returns ``None`` when the value is blank."""

    if value is None:
        return None
    number: Optional[int] = None
    if isinstance(value, bool):
        number = None
    elif isinstance(value, int):
        number = value
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        # The length is checked first, so a very long run of digits is
        # refused without ever being converted.
        if len(text) <= _NUMBER_TEXT_MAX and _WHOLE_RE.match(text):
            number = int(text)
    if number is None:
        errors.append(f"{label} must be a whole number.")
        return None
    if number < minimum or number > _NUMBER_CAP:
        errors.append(f"{label} must be between {minimum:,} and {_NUMBER_CAP:,}.")
        return None
    return number


def _strict_flag_map(value: Any, allowed: Iterable[str], label: str, errors: List[str]) -> Dict[str, bool]:
    allowed = list(allowed)
    chosen: List[str] = []
    if value is None:
        return {}
    if isinstance(value, (list, tuple)):
        for item in value:
            if not isinstance(item, str) or item not in allowed:
                errors.append(f"{label} names something that is not in the model.")
                return {}
            chosen.append(item)
    elif isinstance(value, Mapping):
        for key, flag in value.items():
            if not isinstance(key, str) or key not in allowed or not isinstance(flag, bool):
                errors.append(f"{label} names something that is not in the model.")
                return {}
            if flag:
                chosen.append(key)
    else:
        errors.append(f"{label} is malformed.")
        return {}
    return {item: True for item in allowed if item in chosen}


def validate_answers(raw: Any) -> Dict[str, Any]:
    """Check flat answers exactly and return them typed, or raise :class:`CaScopeError`.

    Nothing is assumed for the two answers the scope cannot do without:
    the depth, and the number of enabled users. A count that is left blank
    takes the model's default; a count that is present must be a whole
    number in range. Unknown keys are ignored and never stored.
    """

    if not isinstance(raw, Mapping):
        raise CaScopeError("The scope has no answers.")
    errors: List[str] = []
    a: Dict[str, Any] = {}

    depth = raw.get("depth")
    if depth not in (DEPTH_EXPRESS, DEPTH_COMPREHENSIVE):
        errors.append("Choose the depth: Express or Comprehensive.")
    a["depth"] = depth

    users = _strict_whole(raw.get("users"), "Enabled users", 1, errors)
    if users is None and not any(message.startswith("Enabled users") for message in errors):
        errors.append("Enter the number of enabled users.")
    a["users"] = users

    for key in _BOOLEAN_KEYS:
        value = raw.get(key)
        if value is None:
            a[key] = False
        elif isinstance(value, bool):
            a[key] = value
        else:
            errors.append(f"The answer to {key} must be yes or no.")
            a[key] = False

    provider_ids = _provider_ids()
    platform_ids = _platform_ids()
    a["providers"] = _strict_flag_map(raw.get("providers"), provider_ids, "The cloud providers answer", errors)
    a["extraProviders"] = _strict_flag_map(
        raw.get("extraProviders"), provider_ids, "The additional providers answer", errors
    )
    a["l2"] = _strict_flag_map(raw.get("l2"), platform_ids, "The CIS Level 2 answer", errors)

    for key, allowed, label in (
        ("expressPick", platform_ids, "The Express benchmark"),
        ("includedProvider", provider_ids, "The included provider"),
    ):
        value = raw.get(key)
        if value in (None, ""):
            a[key] = None
        elif isinstance(value, str) and value in allowed:
            a[key] = value
        else:
            errors.append(f"{label} is not a platform in the model.")
            a[key] = None

    ext_addr = raw.get("extAddr")
    if ext_addr in (None, ""):
        a["extAddr"] = "16"
    elif isinstance(ext_addr, (str, int)) and not isinstance(ext_addr, bool) and str(ext_addr) in _EXT_ADDR_CHOICES:
        a["extAddr"] = str(ext_addr)
    else:
        errors.append("External IP addresses must be 16, 64, 256 or more.")
        a["extAddr"] = "16"

    gates = normalize({key: a[key] for key in _BOOLEAN_KEYS + ("providers",)})
    for key, (label, minimum, gate) in _COUNT_RULES.items():
        applies = True if gate == "always" else bool(gates[gate])
        value = _strict_whole(raw.get(key), label, minimum if applies else 0, errors)
        if value is not None:
            a[key] = value
    if raw.get("q11") is True and not a.get("extraSites"):
        a["extraSites"] = 1
    elif raw.get("q11") is False:
        a["extraSites"] = 0

    if errors:
        raise CaScopeError(errors[0], errors)
    return a


def _raw_answers_from_record(record: Mapping[str, Any]) -> Dict[str, Any]:
    """Lay a scope record out as flat answers, without changing any value."""

    errors: List[str] = []

    def section(name: str, required: bool = False) -> Mapping[str, Any]:
        value = record.get(name)
        if value is None and not required:
            return {}
        if not isinstance(value, Mapping):
            errors.append(f"The scope record's {name} are missing or malformed.")
            return {}
        return value

    answers = section("answers", required=True)
    counts = section("counts")
    cloud = section("cloud")
    addons = section("addons")
    version = record.get("model_version")
    if version is not None and (not isinstance(version, str) or len(version) > 200):
        errors.append("The scope record's model version is malformed.")
    if errors:
        raise CaScopeError(errors[0], errors)

    raw: Dict[str, Any] = {"depth": record.get("depth"), "users": record.get("users")}
    for key in ("q1", "q2", "q3", "q4", "q5", "q6", "q7", "q8", "q9", "q10", "otherProvider"):
        if key in answers:
            raw[key] = answers[key]
    raw["providers"] = answers.get("providers")
    # A record says "yes" to Q9 by naming a provider.
    if answers.get("q9") is not True and (answers.get("providers") or answers.get("otherProvider") is True):
        raw["q9"] = True
    for key in ("extAddr",) + tuple(_COUNT_RULES):
        if key in counts:
            raw[key] = counts[key]
    for key in ("expressPick", "includedProvider"):
        raw[key] = cloud.get(key)
    for key in ("secondL1", "extraProviders", "l2", "dbEngines", "dbInstances"):
        if key in addons:
            raw[key] = addons[key]
    return raw


def adjustable_item_ids() -> List[str]:
    """Every id an adjustment may name: a model item, or a cloud benchmark."""

    return [item["id"] for item in load_model()["items"]] + [
        f"cloud-l1-{platform}" for platform in _platform_ids()
    ]


def _clean_imported(value: Any) -> Optional[Dict[str, Any]]:
    """Attribution carried by an import. Kept apart, and never called verified."""

    if not isinstance(value, Mapping):
        return None
    by = _clean(value.get("by"), 120)
    at = _clean(value.get("at"), 40)
    if not by and not at:
        return None
    return {"by": by, "at": at, "verified": False}


def clean_adjustments(value: Any) -> Dict[str, Dict[str, Any]]:
    """Keep only well-formed item adjustments: a known state and a reason.

    This is the lenient reading, for a preview and for a stored record.
    ``by`` and ``at`` are read as stored: :func:`validated_scope` is what
    decides them when a scope is saved.
    """

    cleaned: Dict[str, Dict[str, Any]] = OrderedDict()
    for item_id, entry in _mapping(value).items():
        if not isinstance(item_id, str) or not isinstance(entry, Mapping):
            continue
        state = entry.get("state")
        if state not in _ADJUSTMENT_STATES:
            continue
        row: Dict[str, Any] = {
            "state": state,
            "reason": _clean(entry.get("reason"), _REASON_MAX),
            "by": _clean(entry.get("by"), 120),
            "at": _clean(entry.get("at"), 40),
        }
        imported = _clean_imported(entry.get("imported"))
        if imported:
            row["imported"] = imported
        cleaned[_clean(item_id, 80)] = row
    return cleaned


def validate_adjustments(value: Any) -> Dict[str, Dict[str, Any]]:
    """Check submitted adjustments exactly, or raise :class:`CaScopeError`.

    Each must name an item in the model, a known state and a reason. Whether
    an adjustment still applies to the answers is decided later, when it is
    applied: one that does not is listed in ``resolved.dropped_adjustments``.
    """

    if value is None:
        return OrderedDict()
    if not isinstance(value, Mapping):
        raise CaScopeError("The scope's adjustments are malformed.")
    known = adjustable_item_ids()
    if len(value) > len(known):
        raise CaScopeError("The scope has more adjustments than the model has items.")
    errors: List[str] = []
    checked: Dict[str, Dict[str, Any]] = OrderedDict()
    for item_id, entry in value.items():
        if not isinstance(item_id, str) or item_id not in known:
            errors.append("An adjustment names an item that is not in the model.")
            continue
        if not isinstance(entry, Mapping) or entry.get("state") not in _ADJUSTMENT_STATES:
            errors.append(f"The adjustment to {item_id} must say added or removed.")
            continue
        reason = entry.get("reason")
        if not isinstance(reason, str) or not _clean(reason, _REASON_MAX):
            errors.append(f"The adjustment to {item_id} has no reason.")
            continue
        if len(reason) > _REASON_MAX:
            errors.append(f"The reason for the adjustment to {item_id} is longer than {_REASON_MAX} characters.")
            continue
        row: Dict[str, Any] = {"state": entry["state"], "reason": _clean(reason, _REASON_MAX)}
        imported = _clean_imported(entry.get("imported"))
        if imported:
            row["imported"] = imported
        checked[item_id] = row
    if errors:
        raise CaScopeError(errors[0], errors)
    return checked


def _user_label(user: Any) -> str:
    if user is None or not getattr(user, "is_authenticated", False):
        return ""
    return _clean(user.get_username(), 120)


def _attribute_adjustments(
    adjustments: Mapping[str, Mapping[str, Any]],
    existing: Any,
    user: Any,
    now: Any,
) -> Dict[str, Dict[str, Any]]:
    """Say who made each adjustment and when, from the server's own knowledge.

    An adjustment that is stored already, with the same state and reason,
    keeps the attribution it has. A new or changed one is stamped with the
    signed-in user and the server's clock. Whatever ``by`` and ``at`` the
    browser sent is never read. Attribution an import carried is kept under
    ``imported``, marked unverified: it records what the file claimed, and is
    not evidence that the client agreed.
    """

    stored = clean_adjustments(_mapping(existing).get("adjustments"))
    stamped: Dict[str, Dict[str, Any]] = OrderedDict()
    for item_id, entry in adjustments.items():
        before = stored.get(item_id)
        if before and before["state"] == entry["state"] and before["reason"] == entry["reason"]:
            stamped[item_id] = dict(before)
            continue
        row: Dict[str, Any] = {
            "state": entry["state"],
            "reason": entry["reason"],
            "by": _user_label(user),
            "at": now.isoformat(),
        }
        if entry.get("imported"):
            row["imported"] = dict(entry["imported"])
        stamped[item_id] = row
    return stamped


# Answers from an engagement package that Cyberwriter keeps, by question id,
# with the kind of value each must hold: "bool", "int", "text" or
# "backup_questionnaire". Nothing is kept that is not listed here: add an id
# with the feature that needs it.
#
# The backup questionnaire answers (BKQ-01 to BKQ-16) feed the backup controls
# of the Virtualization & Backup card. Each is an object, and is kept only as
# far as ``backup_questionnaire.clean_answers`` accepts it: the fields and
# stored values the questionnaire defines, with free text capped.
#
# WLS-01 names the facilities whose wireless is surveyed, to pre-fill the
# Wireless card's facility list (CA collection additions spec D.1). Each
# entry is kept as a name and an address only, from a string or from an
# object's ``name`` (or ``facility``) and ``address`` (or ``street_address``).
# The shape is assumed until the engagement package is confirmed to carry it.
PACKAGE_ANSWER_BACKUP_QUESTIONNAIRE = "backup_questionnaire"
PACKAGE_ANSWER_FACILITY_LIST = "facility_list"
PACKAGE_ANSWER_SCHEMA: Dict[str, str] = {
    **{f"BKQ-{number:02d}": PACKAGE_ANSWER_BACKUP_QUESTIONNAIRE for number in range(1, 17)},
    "WLS-01": PACKAGE_ANSWER_FACILITY_LIST,
}
_PACKAGE_TEXT_MAX = 200
FACILITY_NAME_MAX = 120
FACILITY_ADDRESS_MAX = 200
FACILITY_LIST_MAX = 200


def clean_facility_list(value: Any) -> List[Dict[str, str]]:
    """The facilities a WLS-01 answer names: a name and an address each, no name twice, at most 200."""

    from ghostwriter.rolodex.option_uploads import clean_scope

    facilities: List[Dict[str, str]] = []
    seen = set()
    for entry in value[:FACILITY_LIST_MAX] if isinstance(value, list) else []:
        if isinstance(entry, str):
            name, address = entry, ""
        elif isinstance(entry, Mapping):
            name = entry.get("name") if entry.get("name") is not None else entry.get("facility")
            address = entry.get("address") if entry.get("address") is not None else entry.get("street_address")
        else:
            continue
        name = _clean(name if isinstance(name, str) else "", FACILITY_NAME_MAX)
        address = _clean(address if isinstance(address, str) else "", FACILITY_ADDRESS_MAX)
        key = clean_scope(name).casefold()
        if not key or key in seen:
            continue
        seen.add(key)
        facilities.append({"name": name, "address": address})
    return facilities


def clean_package_answers(value: Any) -> Tuple[Dict[str, Any], int]:
    """Keep the package answers named in ``PACKAGE_ANSWER_SCHEMA``.

    Returns the answers kept and the number left out.
    """

    kept: Dict[str, Any] = OrderedDict()
    if not isinstance(value, Mapping):
        return kept, 0
    for question_id, kind in PACKAGE_ANSWER_SCHEMA.items():
        if question_id not in value:
            continue
        answer = value[question_id]
        if kind == "bool" and isinstance(answer, bool):
            kept[question_id] = answer
        elif kind == "int" and isinstance(answer, int) and not isinstance(answer, bool):
            if 0 <= answer <= _NUMBER_CAP:
                kept[question_id] = answer
        elif kind == "text" and isinstance(answer, str) and len(answer) <= _PACKAGE_TEXT_MAX:
            kept[question_id] = _clean(answer, _PACKAGE_TEXT_MAX)
        elif kind == PACKAGE_ANSWER_FACILITY_LIST and isinstance(answer, list):
            facilities = clean_facility_list(answer)
            if facilities:
                kept[question_id] = facilities
        elif kind == PACKAGE_ANSWER_BACKUP_QUESTIONNAIRE and isinstance(answer, Mapping):
            from ghostwriter.rolodex import backup_questionnaire

            cleaned = backup_questionnaire.clean_answers({question_id: answer}).get(question_id)
            if cleaned:
                kept[question_id] = cleaned
    return kept, len(value) - len(kept)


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
            "backup_evidence": backup_evidence(item_ids),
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


BACKUP_EVIDENCE_REVIEWED = "reviewed"
BACKUP_EVIDENCE_SELF_REPORTED = "self_reported"
BACKUP_EVIDENCE_NOT_ASSESSED = "not_assessed"


def backup_evidence(item_ids: Iterable[str]) -> str:
    """How backups are evidenced, from the items in scope and not from the depth.

    ``reviewed`` when the evidence review is in scope, ``self_reported`` when
    only the questionnaire is, ``not_assessed`` when neither is.
    """

    item_ids = set(item_ids)
    if "int-backup-ev" in item_ids:
        return BACKUP_EVIDENCE_REVIEWED
    if "int-backup-q" in item_ids:
        return BACKUP_EVIDENCE_SELF_REPORTED
    return BACKUP_EVIDENCE_NOT_ASSESSED


NIPPER_AUDIT_VULNERABILITY = "VULNAUDIT"
NIPPER_AUDIT_SECURITY = "SECURITYAUDIT"
NIPPER_AUDIT_COMPLEXITY = "COMPLEXITY"
_FIREWALL_CONFIG_ITEM = "fw-config"
_FIREWALL_RULES_ITEM = "fw-rules"


def firewall_audits(scope: Any) -> Optional[List[str]]:
    """The Nipper audits a scope allows, or ``None`` when there is no scope.

    The items in scope decide, so an adjustment counts: the configuration
    review reads the vulnerability and security audits, and the rule review
    reads the complexity audit. A scope whose answers have no client-managed
    firewall names neither item; a firewall report uploaded anyway is read at
    the depth's default, and the scoping difference notice reports it.
    """

    if not isinstance(scope, Mapping) or not scope:
        return None
    resolved = _mapping(scope.get("resolved"))
    in_scope = set(resolved.get("item_ids") or [])
    named = set(in_scope)
    named.update(_mapping(resolved.get("not_performed_items")))
    named.update(
        item_id
        for item_id, entry in _mapping(scope.get("adjustments")).items()
        if isinstance(entry, Mapping) and entry.get("state") == "removed"
    )
    if named.intersection((_FIREWALL_CONFIG_ITEM, _FIREWALL_RULES_ITEM)):
        config = _FIREWALL_CONFIG_ITEM in in_scope
        rules = _FIREWALL_RULES_ITEM in in_scope
    else:
        config = True
        rules = scope.get("depth") == DEPTH_COMPREHENSIVE
    audits: List[str] = []
    if config:
        audits.extend([NIPPER_AUDIT_VULNERABILITY, NIPPER_AUDIT_SECURITY])
    if rules:
        audits.append(NIPPER_AUDIT_COMPLEXITY)
    return audits


def build_scope(
    answers: Optional[Mapping[str, Any]],
    adjustments: Optional[Mapping[str, Any]] = None,
    *,
    strict_adjustments: bool = False,
    extra: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    """Return a scope record resolved from ``answers``.

    ``answers`` are flat answers as :func:`normalize` takes them, read
    leniently. The record is rebuilt from them in full, so nothing a browser
    sends as ``resolved`` is ever trusted. This draws a preview; a record that
    is going to be saved comes from :func:`validated_scope`.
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
    """Re-resolve a stored scope record from its answers, reading it leniently.

    For reading only. A record that is going to be saved goes through
    :func:`validated_scope`.
    """

    if not isinstance(scope, Mapping) or not scope:
        return None
    answers, _warnings = answers_from_record(scope)
    extra = {}
    package_answers, _left_out = clean_package_answers(scope.get("package_answers"))
    if package_answers:
        extra["package_answers"] = package_answers
    return build_scope(answers, scope.get("adjustments"), extra=extra)


def validated_scope(
    submission: Any,
    *,
    user: Any = None,
    existing: Any = None,
    now: Any = None,
) -> Dict[str, Any]:
    """Return the scope record to store, or raise :class:`CaScopeError`.

    Every path that saves ``Project.ca_scope`` comes through here. A
    submission is either what the project form posts, ``{"form": flat
    answers, "adjustments": ...}``, or a scope record. Its answers are
    checked exactly (:func:`validate_answers`), its adjustments are checked
    and attributed from ``user`` and the clock (``existing`` is the record
    stored now, so an unchanged adjustment keeps its attribution), and
    ``resolved`` is always worked out again here.
    """

    if not isinstance(submission, Mapping) or not submission:
        raise CaScopeError("Enter the scope: the profile answers, the depth and the number of enabled users.")
    if "form" in submission:
        if not isinstance(submission["form"], Mapping):
            raise CaScopeError("The scope's answers are malformed.")
        raw = submission["form"]
    else:
        raw = _raw_answers_from_record(submission)
    answers = validate_answers(raw)
    adjustments = validate_adjustments(submission.get("adjustments"))
    if now is None:
        from django.utils import timezone  # pylint: disable=import-outside-toplevel

        now = timezone.now()
    adjustments = _attribute_adjustments(adjustments, existing, user, now)
    extra = {}
    package_answers, _left_out = clean_package_answers(submission.get("package_answers"))
    if package_answers:
        extra["package_answers"] = package_answers
    return build_scope(answers, adjustments, extra=extra)


def scoping_from_scope(scope: Any) -> Dict[str, Dict[str, bool]]:
    """Return the ``Project.scoping`` structure a scope record resolves to."""

    rebuilt = rebuild_scope(scope)
    if rebuilt is None:
        from ghostwriter.rolodex.models import (  # pylint: disable=import-outside-toplevel
            default_project_scoping,
        )

        return default_project_scoping()
    return rebuilt["resolved"]["scoping"]


def merge_submitted_scoping(posted: Any, base: Any, derived: Any) -> Dict[str, Dict[str, bool]]:
    """Return the scoping options to store for a submitted project form.

    ``derived`` is what the scope just validated resolves to. ``posted`` is
    the state of the checkboxes, and ``base`` is what those checkboxes were
    last set to from a scope: the options the panel applied, or the stored
    scope's, or nothing on a new project.

    A box that differs from ``base`` was changed by the analyst, and is kept
    as posted. A box that still matches ``base`` was not, so it only reflects
    the answers ``base`` came from, and takes the value the final answers
    give. That keeps a deliberate override and drops a stale tick left by a
    preview that never came back.
    """

    from ghostwriter.rolodex.models import (  # pylint: disable=import-outside-toplevel
        normalize_project_scoping,
    )

    posted_state = normalize_project_scoping(posted if isinstance(posted, Mapping) else None)
    derived_state = normalize_project_scoping(derived if isinstance(derived, Mapping) else None)
    base_state = normalize_project_scoping(base if isinstance(base, Mapping) else None)
    merged: Dict[str, Dict[str, bool]] = {
        category: dict(options) for category, options in derived_state.items()
    }
    for category, options in posted_state.items():
        for option, value in options.items():
            if bool(value) != bool(base_state.get(category, {}).get(option)):
                merged.setdefault(category, {})[option] = bool(value)
    return normalize_project_scoping(merged)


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


def loads_untrusted(raw: bytes, message: str, *, encoding: str = "utf-8") -> Any:
    """Parse JSON that someone sent, or raise :class:`CaScopeError` with ``message``.

    ``RecursionError`` is what very deeply nested JSON raises, and
    ``ValueError`` covers malformed JSON and a number too long to convert.
    """

    try:
        return json.loads(raw.decode(encoding))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise CaScopeError(message) from exc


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
        package_answers, left_out = clean_package_answers(obj["answers"])
        if left_out:
            warnings.append(
                f"{left_out} client answer{_plural(left_out)} in the package "
                f"{'were' if left_out > 1 else 'was'} not kept: Cyberwriter reads only the scope from a package."
            )
    # Who made an adjustment, and when, is the package's claim. It is kept
    # apart from the local record, which the save writes itself.
    known = adjustable_item_ids()
    adjustments: Dict[str, Dict[str, Any]] = OrderedDict()
    for item_id, entry in clean_adjustments(record.get("adjustments")).items():
        if item_id not in known or not entry["reason"]:
            warnings.append(
                f"The adjustment to {_clean(item_id, 80)} was not read: "
                "it has no reason, or names no model item."
            )
            continue
        row: Dict[str, Any] = {"state": entry["state"], "reason": entry["reason"]}
        imported = _clean_imported({"by": entry["by"], "at": entry["at"]})
        if imported:
            row["imported"] = imported
        adjustments[item_id] = row
    return {
        "kind": "engagement_package",
        "answers": answers,
        "adjustments": adjustments,
        "warnings": warnings,
        "package_answers": package_answers or None,
        "organization": "",
    }


def parse_upload(raw: bytes) -> Dict[str, Any]:
    """Read an uploaded scoping file or engagement package, whichever it is."""

    if len(raw) > CA_PACKAGE_MAX_BYTES:
        raise CaScopeError("The file is too large to be a scoping file or an engagement package.")
    obj = loads_untrusted(raw, "The file is not JSON.", encoding="utf-8-sig")
    if isinstance(obj, Mapping) and "schema" in obj:
        if len(raw) > CA_SCOPING_FILE_MAX_BYTES:
            raise CaScopeError("The scoping file is larger than 200 KB.")
        return parse_scoping_file(obj)
    return parse_engagement_package(obj)
