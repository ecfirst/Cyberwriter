"""The Cybersecurity Assessment backup questionnaire (model spec 7.1).

``ca/backup_questionnaire.json`` is a copy of ``Docs/CA_Backup_Questionnaire.json``:
the sixteen questions, their fields, the stored value of every choice and the
rule that says when a follow-up is shown. Everything here is driven by it.

An answer set is a mapping keyed ``BKQ-01`` to ``BKQ-16``. Each answer is an
object keyed by field, in the shape the questionnaire saves:

``select``/``choice``  one stored value, for example ``"yes"``
``multi``              a list of stored values, for example ``["immutable"]``
``grid``               an object keyed by row, for example ``{"stored": "yes"}``
``text``               a short string
``checkbox``           ``True``

The answers come from a client, so nothing is trusted: :func:`clean_answers`
keeps only the questions, fields and stored values the JSON defines and never
raises. Free text is plain text; whatever shows it must escape it.

A card has no input that holds a list, so a card types a ``multi`` field as
one checkbox per choice (``{"immutable": True, "other": False}``).
:func:`clean_answers` reads that shape too and :func:`answers_for_card` writes
it.
"""

# Standard Libraries
import json
import math
import re
from collections import OrderedDict
from functools import lru_cache
from itertools import islice
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

QUESTIONNAIRE_PATH = Path(__file__).resolve().parent / "ca" / "backup_questionnaire.json"


def _load() -> Dict[str, Any]:
    with QUESTIONNAIRE_PATH.open(encoding="utf-8") as handle:
        return json.load(handle)


QUESTIONNAIRE: Dict[str, Any] = _load()
QUESTIONNAIRE_VERSION: str = str(QUESTIONNAIRE.get("version") or "")
QUESTION_IDS: Tuple[str, ...] = tuple(question["id"] for question in QUESTIONNAIRE["questions"])

TEXT_MAX = 500
DEFAULT_BASE_PATH = "backup.questionnaire.answers"
SECRETS_NOTICE = "Never record backup encryption passwords, stored credentials or keys here."

MEETS = "Meets"
DOES_NOT_MEET = "Does not meet"
NOT_SURE = "Not sure"
NOT_APPLICABLE = "N/A"

# The questions each control is decided from (questionnaire section 3.1).
# BK-15 is the Veeam analyzer result, which no question supplies.
CONTROL_QUESTIONS: Dict[str, Tuple[str, ...]] = OrderedDict(
    [
        ("bk_01", ("BKQ-01", "BKQ-03")),
        ("bk_02", ("BKQ-04",)),
        ("bk_03", ("BKQ-05",)),
        ("bk_04", ("BKQ-06",)),
        ("bk_05", ("BKQ-07",)),
        ("bk_06", ("BKQ-08",)),
        ("bk_07", ("BKQ-09",)),
        ("bk_08", ("BKQ-10",)),
        ("bk_09", ("BKQ-11",)),
        ("bk_10", ("BKQ-12",)),
        ("bk_11", ("BKQ-13",)),
        ("bk_12", ("BKQ-14",)),
        ("bk_13", ("BKQ-15",)),
        ("bk_14", ("BKQ-16",)),
        ("bk_16", ("BKQ-02",)),
    ]
)

# The fields that only decide an outcome. Every other field is context: it is
# passed to the assessor and can be quoted in the report. All of BKQ-01 and
# BKQ-02 is context.
OUTCOME_FIELDS: Dict[str, Tuple[str, ...]] = {
    "BKQ-03": ("supported", "updated"),
    "BKQ-04": ("has", "period"),
    "BKQ-05": ("has", "deletable"),
    "BKQ-06": ("encrypted", "keys"),
    "BKQ-07": ("has", "where"),
    "BKQ-08": ("mfa",),
    "BKQ-09": ("has",),
    "BKQ-10": ("joined",),
    "BKQ-11": ("has", "how"),
    "BKQ-12": ("when",),
    "BKQ-13": ("has", "met"),
    "BKQ-14": ("ad",),
    "BKQ-15": ("has", "where"),
    "BKQ-16": ("failure",),
}

_REQUIRES_AD = "q2"
_MULTI_SCAN = 64
_PACKAGE_SCAN = 200
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_CLAUSE_RE = re.compile(
    r"^\s*(?:(BKQ-\d{2})\.)?([a-z0-9_]+)(?:\.([a-z0-9_]+))?\s+(=|!=|includes)\s+([a-z0-9_]+)\s*$"
)

_QUESTIONS: Dict[str, Dict[str, Any]] = OrderedDict(
    (question["id"], question) for question in QUESTIONNAIRE["questions"]
)

Clause = Tuple[Optional[str], str, Optional[str], str, str]


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


# ---------------------------------------------------------------------------
# Reading the JSON
# ---------------------------------------------------------------------------


def _part(question_id: str, key: str) -> Dict[str, Any]:
    for part in _QUESTIONS.get(question_id, {}).get("parts", []):
        if part.get("key") == key:
            return part
    return {}


def _options(part: Mapping[str, Any]) -> List[Tuple[str, str, bool]]:
    """Return a field's choices as ``(stored value, label, clears the others)``."""

    raw: List[Any] = []
    if part.get("list"):
        raw.extend(_mapping(QUESTIONNAIRE.get("lists")).get(part["list"]) or [])
    if part.get("choices"):
        raw.extend(_mapping(QUESTIONNAIRE.get("choices")).get(part["choices"]) or [])
    raw.extend(part.get("options") or [])
    raw.extend(part.get("extra_options") or [])
    return [(str(item[0]), str(item[1]), "exclusive" in item[2:]) for item in raw]


def _values(part: Mapping[str, Any]) -> List[str]:
    return [value for value, _label, _exclusive in _options(part)]


def _labels(part: Mapping[str, Any]) -> Dict[str, str]:
    return {value: label for value, label, _exclusive in _options(part)}


@lru_cache(maxsize=None)
def _parse_rule(text: Optional[str]) -> Optional[Tuple[Clause, ...]]:
    """Read a show rule: clauses joined by ``or``, any of which shows the field.

    A clause is ``field = value``, ``field != value`` or ``field includes
    value``. ``field`` may name a grid row (``covered.m365``) or a field of
    another question (``BKQ-05.has``). ``None`` when the rule cannot be read.
    """

    if not text:
        return ()
    clauses: List[Clause] = []
    for chunk in str(text).split(" or "):
        match = _CLAUSE_RE.match(chunk)
        if not match:
            return None
        clauses.append(match.groups())  # type: ignore[arg-type]
    return tuple(clauses)


def _rule_met(text: Optional[str], question_id: str, answers: Mapping[str, Any]) -> bool:
    """Return ``True`` when the show rule ``text`` holds for ``answers``.

    A rule that cannot be read shows nothing.
    """

    clauses = _parse_rule(text)
    if clauses is None:
        return False
    if not clauses:
        return True
    for other, field, row, operator, target in clauses:
        value = _mapping(answers.get(other or question_id)).get(field)
        if row is not None:
            value = _mapping(value).get(row)
        if operator == "includes":
            met = isinstance(value, list) and target in value
        elif operator == "=":
            met = value == target
        else:
            met = value != target
        if met:
            return True
    return False


def _shown_rows(question_id: str, key: str, answers: Mapping[str, Any]) -> List[str]:
    """Return the rows of a grid that are shown, given the other answers."""

    return [
        row["key"]
        for row in _part(question_id, key).get("rows", [])
        if _rule_met(row.get("show_when"), question_id, answers)
    ]


# ---------------------------------------------------------------------------
# Cleaning
# ---------------------------------------------------------------------------


def _clean_text(value: Any) -> Optional[str]:
    if isinstance(value, bool):
        return None
    if isinstance(value, int) or (isinstance(value, float) and math.isfinite(value)):
        value = str(value)
    if not isinstance(value, str):
        return None
    return _CONTROL_RE.sub(" ", value).strip()[:TEXT_MAX].rstrip() or None


def _clean_choice(value: Any, part: Mapping[str, Any]) -> Optional[str]:
    return value if isinstance(value, str) and value in _values(part) else None


def _clean_multi(value: Any, part: Mapping[str, Any]) -> Optional[List[str]]:
    """Return the chosen values in the JSON's order, from a list or from a card's checkboxes."""

    if isinstance(value, Mapping):
        chosen = [key for key, ticked in islice(value.items(), _MULTI_SCAN) if ticked is True]
    elif isinstance(value, (list, tuple)):
        chosen = list(value[:_MULTI_SCAN])
    else:
        return None
    picked = {item for item in chosen if isinstance(item, str)}
    options = _options(part)
    exclusive = [option for option, _label, clears in options if clears and option in picked]
    # A choice marked exclusive clears the others.
    return exclusive or [option for option, _label, _clears in options if option in picked] or None


def _clean_grid(
    value: Any, part: Mapping[str, Any], question_id: str, answers: Mapping[str, Any]
) -> Optional[Dict[str, str]]:
    if not isinstance(value, Mapping):
        return None
    allowed = _values(part)
    rows: Dict[str, str] = OrderedDict()
    for row in part.get("rows", []):
        answer = value.get(row["key"])
        if not isinstance(answer, str) or answer not in allowed:
            continue
        if _rule_met(row.get("show_when"), question_id, answers):
            rows[row["key"]] = answer
    return rows or None


def _clean_part(part: Mapping[str, Any], value: Any, question_id: str, answers: Mapping[str, Any]) -> Any:
    kind = part.get("type")
    if kind == "text":
        return _clean_text(value)
    if kind == "checkbox":
        return True if value is True else None
    if kind in ("select", "choice"):
        return _clean_choice(value, part)
    if kind == "multi":
        return _clean_multi(value, part)
    if kind == "grid":
        return _clean_grid(value, part, question_id, answers)
    return None


def _spellings(question_id: str) -> Tuple[str, ...]:
    """``BKQ-01`` and the spellings of it a path segment or a template may use."""

    underscored = question_id.replace("-", "_")
    return (question_id, underscored.lower(), underscored, question_id.lower())


def _raw_answer(obj: Mapping[str, Any], question_id: str) -> Optional[Mapping[str, Any]]:
    for name in _spellings(question_id):
        answer = obj.get(name)
        if isinstance(answer, Mapping):
            return answer
    return None


def clean_answers(obj: Any) -> Dict[str, Dict[str, Any]]:
    """Return the answers in ``obj`` that the questionnaire defines.

    Unknown questions, fields and stored values are dropped, and so is a
    follow-up whose show rule the other answers do not meet. Text is trimmed
    and cut to ``TEXT_MAX`` characters. Never raises: anything that is not a
    set of answers gives ``{}``.
    """

    cleaned: Dict[str, Dict[str, Any]] = OrderedDict()
    if not isinstance(obj, Mapping):
        return cleaned
    for question_id, question in _QUESTIONS.items():
        raw = _raw_answer(obj, question_id)
        if raw is None:
            continue
        # Fields are read in the JSON's order, so a follow-up is judged
        # against the cleaned value of the field that shows it.
        answer: Dict[str, Any] = OrderedDict()
        cleaned[question_id] = answer
        for part in question.get("parts", []):
            key = part.get("key")
            if key not in raw or not _rule_met(part.get("show_when"), question_id, cleaned):
                continue
            value = _clean_part(part, raw[key], question_id, cleaned)
            if value is not None:
                answer[key] = value
        if not answer:
            del cleaned[question_id]
    return cleaned


def answers_from_package(package_answers: Any) -> Dict[str, Dict[str, Any]]:
    """Return the backup answers held in an engagement package's answers.

    Reads a mapping keyed by question ID (the shape ``ca_scope`` stores as
    ``package_answers``), a whole package with the same mapping under
    ``answers``, and a mapping that groups the questions one level down.
    """

    if not isinstance(package_answers, Mapping):
        return {}
    candidates: List[Mapping[str, Any]] = [package_answers]
    if isinstance(package_answers.get("answers"), Mapping):
        candidates.append(package_answers["answers"])
    for candidate in list(candidates):
        candidates.extend(
            value for value in islice(candidate.values(), _PACKAGE_SCAN) if isinstance(value, Mapping)
        )
    found: Dict[str, Mapping[str, Any]] = {}
    for candidate in candidates:
        for question_id in QUESTION_IDS:
            if question_id not in found:
                answer = _raw_answer(candidate, question_id)
                if answer is not None:
                    found[question_id] = answer
    return clean_answers(found)


def answers_for_card(answers: Any) -> Dict[str, Dict[str, Any]]:
    """Return cleaned answers in the shape a card's inputs read.

    The same as :func:`clean_answers`, with each ``multi`` field as one
    ``True`` or ``False`` per choice.
    """

    card: Dict[str, Dict[str, Any]] = OrderedDict()
    for question_id, answer in clean_answers(answers).items():
        entry: Dict[str, Any] = OrderedDict()
        for key, value in answer.items():
            part = _part(question_id, key)
            if part.get("type") == "multi":
                entry[key] = OrderedDict((option, option in value) for option in _values(part))
            elif isinstance(value, Mapping):
                entry[key] = dict(value)
            else:
                entry[key] = value
        card[question_id] = entry
    return card


# ---------------------------------------------------------------------------
# Outcomes (questionnaire section 3.1)
# ---------------------------------------------------------------------------


def _field(answers: Mapping[str, Any], question_id: str, key: str) -> Any:
    return _mapping(answers.get(question_id)).get(key)


def _row_values(answers: Mapping[str, Any], question_id: str, key: str) -> List[Optional[str]]:
    rows = _mapping(_field(answers, question_id, key))
    return [rows.get(row) for row in _shown_rows(question_id, key, answers)]


def _bk_01(answers: Mapping[str, Any]) -> Optional[str]:
    product = _field(answers, "BKQ-01", "product")
    supported = _field(answers, "BKQ-03", "supported")
    updated = _field(answers, "BKQ-03", "updated")
    if supported == "no" or updated == "over_12m":
        return DOES_NOT_MEET
    if "not_sure" in (supported, updated) or product == "provider_unknown":
        return NOT_SURE
    if product and supported == "yes" and updated in ("within_12m", "vendor_managed"):
        return MEETS
    return None


def _bk_02(answers: Mapping[str, Any]) -> Optional[str]:
    has = _field(answers, "BKQ-04", "has")
    period = _field(answers, "BKQ-04", "period")
    if has == "no":
        return DOES_NOT_MEET
    if "not_sure" in (has, period):
        return NOT_SURE
    # A period under 7 days still meets the control; the report says how short it is.
    if has == "yes" and period:
        return MEETS
    return None


def _bk_03(answers: Mapping[str, Any]) -> Optional[str]:
    has = _field(answers, "BKQ-05", "has")
    deletable = _field(answers, "BKQ-05", "deletable")
    if has == "no" or deletable == "yes":
        return DOES_NOT_MEET
    if "not_sure" in (has, deletable):
        return NOT_SURE
    if has == "yes" and deletable == "no":
        return MEETS
    return None


_KEY_KEPT_ELSEWHERE = ("vault", "kms", "paper", "provider")


def _bk_04(answers: Mapping[str, Any]) -> Optional[str]:
    rows = _row_values(answers, "BKQ-06", "encrypted")
    keys = _field(answers, "BKQ-06", "keys") or []
    if "no" in rows or keys == ["backup_server"]:
        return DOES_NOT_MEET
    if "not_sure" in rows or "not_sure" in keys:
        return NOT_SURE
    # "Other" alone does not say where the key is: the assessor reads it.
    if rows and all(row == "yes" for row in rows) and any(key in _KEY_KEPT_ELSEWHERE for key in keys):
        return MEETS
    return None


def _bk_05(answers: Mapping[str, Any]) -> Optional[str]:
    has = _field(answers, "BKQ-07", "has")
    where = _field(answers, "BKQ-07", "where")
    if has == "na":
        return NOT_APPLICABLE
    if has == "no" or where == "backup_server":
        return DOES_NOT_MEET
    if "not_sure" in (has, where):
        return NOT_SURE
    if has == "yes" and where in ("other_server", "offsite"):
        return MEETS
    return None


def _bk_06(answers: Mapping[str, Any]) -> Optional[str]:
    return {"no": DOES_NOT_MEET, "not_sure": NOT_SURE, "yes": MEETS}.get(_field(answers, "BKQ-08", "mfa"))


def _bk_07(answers: Mapping[str, Any]) -> Optional[str]:
    return {"yes": DOES_NOT_MEET, "not_sure": NOT_SURE, "no": MEETS}.get(_field(answers, "BKQ-09", "has"))


def _grid_outcome(rows: List[Optional[str]], fails: str, meets: str) -> Optional[str]:
    if fails in rows:
        return DOES_NOT_MEET
    if "not_sure" in rows:
        return NOT_SURE
    if rows and all(row == meets for row in rows):
        return MEETS
    return None


def _bk_08(answers: Mapping[str, Any]) -> Optional[str]:
    return _grid_outcome(_row_values(answers, "BKQ-10", "joined"), "yes", "no")


def _bk_09(answers: Mapping[str, Any]) -> Optional[str]:
    has = _field(answers, "BKQ-11", "has")
    how = _field(answers, "BKQ-11", "how") or []
    if has == "no":
        return DOES_NOT_MEET
    if has == "not_sure" or (has == "yes" and "dont_check" in how):
        return NOT_SURE
    if has == "yes" and how:
        return MEETS
    return None


def _bk_10(answers: Mapping[str, Any]) -> Optional[str]:
    return {
        "over_12m": DOES_NOT_MEET,
        "never": DOES_NOT_MEET,
        "not_sure": NOT_SURE,
        "within_3m": MEETS,
        "3_12m": MEETS,
    }.get(_field(answers, "BKQ-12", "when"))


def _bk_11(answers: Mapping[str, Any]) -> Optional[str]:
    has = _field(answers, "BKQ-13", "has")
    met = _field(answers, "BKQ-13", "met")
    if has == "no" or met in ("no", "not_tested"):
        return DOES_NOT_MEET
    if "not_sure" in (has, met):
        return NOT_SURE
    if has == "yes" and met == "yes":
        return MEETS
    return None


def _bk_12(answers: Mapping[str, Any]) -> Optional[str]:
    return _grid_outcome(_row_values(answers, "BKQ-14", "ad"), "no", "yes")


_CREDENTIALS_NEED_AD = ("vault_ad", "network_file")
_CREDENTIALS_WITHOUT_AD = ("vault_independent", "paper", "provider")


def _bk_13(answers: Mapping[str, Any]) -> Optional[str]:
    has = _field(answers, "BKQ-15", "has")
    where = _field(answers, "BKQ-15", "where") or []
    if has == "no" or (has == "yes" and where and all(place in _CREDENTIALS_NEED_AD for place in where)):
        return DOES_NOT_MEET
    if has == "not_sure":
        return NOT_SURE
    # "Other" beside places that need Active Directory is read by the assessor.
    if has == "yes" and any(place in _CREDENTIALS_WITHOUT_AD for place in where):
        return MEETS
    return None


def _bk_14(answers: Mapping[str, Any]) -> Optional[str]:
    failure = _field(answers, "BKQ-16", "failure") or []
    if "nobody" in failure:
        return DOES_NOT_MEET
    if "not_sure" in failure:
        return NOT_SURE
    if failure:
        return MEETS
    return None


def _bk_16(answers: Mapping[str, Any]) -> Optional[str]:
    covered = _mapping(_field(answers, "BKQ-02", "covered")).get("m365")
    how = _field(answers, "BKQ-02", "m365_how")
    if how in ("native_only", "not_backed_up"):
        return DOES_NOT_MEET
    if how == "not_sure":
        return NOT_SURE
    if covered == "yes" or how in ("third_party", "m365_backup"):
        return MEETS
    return None


_RULES: Dict[str, Callable[[Mapping[str, Any]], Optional[str]]] = {
    "bk_01": _bk_01,
    "bk_02": _bk_02,
    "bk_03": _bk_03,
    "bk_04": _bk_04,
    "bk_05": _bk_05,
    "bk_06": _bk_06,
    "bk_07": _bk_07,
    "bk_08": _bk_08,
    "bk_09": _bk_09,
    "bk_10": _bk_10,
    "bk_11": _bk_11,
    "bk_12": _bk_12,
    "bk_13": _bk_13,
    "bk_14": _bk_14,
    "bk_16": _bk_16,
}


def outcomes_from_answers(answers: Any, has_ad: bool, has_m365: bool) -> Dict[str, str]:
    """Return each backup control's outcome, keyed ``bk_01`` to ``bk_16``.

    The rules of the questionnaire's section 3.1 are applied in order: Does
    not meet, then Not sure, then Meets. A control whose question this client
    is not shown is ``N/A``. A control whose question is unanswered, or whose
    answers do not settle it, is left out. ``bk_15`` is never set.
    """

    cleaned = clean_answers(answers)
    outcomes: Dict[str, str] = OrderedDict()
    for control, question_ids in CONTROL_QUESTIONS.items():
        needs_ad = any(_QUESTIONS[item].get("requires") == _REQUIRES_AD for item in question_ids)
        if (needs_ad and not has_ad) or (control == "bk_16" and not has_m365):
            outcome: Optional[str] = NOT_APPLICABLE
        else:
            outcome = _RULES[control](cleaned)
        if outcome:
            outcomes[control] = outcome
    return outcomes


# ---------------------------------------------------------------------------
# Context for the assessor and the report
# ---------------------------------------------------------------------------


def display_value(question_id: str, field_key: str, value: Any) -> str:
    """Return a stored value as the questionnaire words it. Unknown values give ``""``."""

    part = _part(question_id, field_key)
    kind = part.get("type")
    labels = _labels(part)
    if kind in ("select", "choice"):
        return labels.get(value, "") if isinstance(value, str) else ""
    if kind == "multi":
        chosen = value if isinstance(value, (list, tuple)) else []
        return "; ".join(labels[item] for item in chosen if isinstance(item, str) and item in labels)
    if kind == "grid":
        rows = _mapping(value)
        return "; ".join(
            f"{row['label']}: {labels[rows[row['key']]]}"
            for row in part.get("rows", [])
            if isinstance(rows.get(row["key"]), str) and rows[row["key"]] in labels
        )
    if kind == "checkbox":
        return "Yes" if value is True else ""
    if kind == "text":
        return _clean_text(value) or ""
    return ""


def context_rows(answers: Any) -> List[Dict[str, str]]:
    """Return the answers that are context, in questionnaire order.

    These are all of BKQ-01 and BKQ-02 (the product, and what protects staff
    computers, Microsoft 365, other cloud services and databases) and every
    field no outcome rule reads. Each row is ``{"question", "label",
    "value"}``: the question ID, what was asked and the answer in words.
    """

    rows: List[Dict[str, str]] = []
    for question_id, answer in clean_answers(answers).items():
        question = _QUESTIONS[question_id]
        skipped = OUTCOME_FIELDS.get(question_id, ())
        for part in question.get("parts", []):
            key = part["key"]
            if key in skipped or key not in answer:
                continue
            if part.get("type") == "grid":
                labels = _labels(part)
                for row in part.get("rows", []):
                    if row["key"] in answer[key]:
                        rows.append(
                            {
                                "question": question_id,
                                "label": row["label"],
                                "value": labels[answer[key][row["key"]]],
                            }
                        )
                continue
            rows.append(
                {
                    "question": question_id,
                    "label": part.get("label") or question["text"],
                    "value": display_value(question_id, key, answer[key]),
                }
            )
    return rows


# ---------------------------------------------------------------------------
# The card
# ---------------------------------------------------------------------------


def _show_if(text: Optional[str], question_id: str, base_path: str) -> Optional[Dict[str, Any]]:
    """Return a show rule as a card ``show_if``, or ``None`` when a card cannot say it.

    A card rule reads one path, so a rule that joins two fields with ``or``
    has no card form: the field is then always shown.
    """

    clauses = _parse_rule(text)
    if not clauses:
        return None
    paths = {(other or question_id, field, row) for other, field, row, _operator, _target in clauses}
    if len(paths) != 1:
        return None
    owner, field, row = next(iter(paths))
    path = f"{base_path}.{owner}.{field}" + (f".{row}" if row else "")
    operators = {operator for _other, _field_key, _row, operator, _target in clauses}
    targets = [target for _other, _field_key, _row, _operator, target in clauses]
    if operators == {"="}:
        return {"path": path, "equals": targets[0]} if len(targets) == 1 else {"path": path, "in": targets}
    if len(clauses) != 1:
        return None
    if operators == {"includes"}:
        return {"path": f"{path}.{targets[0]}", "equals": True}
    # "not this value" is written as "one of the others".
    return {"path": path, "in": [value for value in _values(_part(owner, field)) if value != targets[0]]}


def _joined_label(label: str, choice: str) -> str:
    return f"{label} {choice}" if label.endswith(("?", ".")) else f"{label}: {choice}"


def _card_fields(
    question: Mapping[str, Any], part: Mapping[str, Any], base_path: str
) -> List[Dict[str, Any]]:
    question_id = question["id"]
    path = f"{base_path}.{question_id}.{part['key']}"
    label = part.get("label") or question["text"]
    kind = part.get("type")
    choices = [[value, text] for value, text, _exclusive in _options(part)]
    fields: List[Dict[str, Any]] = []
    if kind in ("select", "choice"):
        fields.append({"path": path, "label": label, "type": "select", "choices": choices})
    elif kind == "multi":
        for value, text in choices:
            fields.append(
                {"path": f"{path}.{value}", "label": _joined_label(label, text), "type": "checkbox"}
            )
    elif kind == "grid":
        for row in part.get("rows", []):
            field = {
                "path": f"{path}.{row['key']}",
                "label": row["label"],
                "type": "select",
                "choices": choices,
            }
            row_rule = _show_if(row.get("show_when"), question_id, base_path)
            if row_rule:
                field["show_if"] = row_rule
            fields.append(field)
    elif kind == "checkbox":
        fields.append({"path": path, "label": label, "type": "checkbox"})
    elif kind == "text":
        fields.append({"path": path, "label": label, "type": "text", "max_length": TEXT_MAX})
    rule = _show_if(part.get("show_when"), question_id, base_path)
    for field in fields:
        if rule and "show_if" not in field:
            field["show_if"] = rule
    if fields and part.get("help"):
        fields[0]["help"] = part["help"]
    return fields


def card_sections(base_path: str = DEFAULT_BASE_PATH) -> List[Dict[str, Any]]:
    """Return the card sections for typing the sixteen answers.

    A notice, then one ``fields`` section per question. A field's path is
    ``base_path.<question ID>.<field>``; a ``multi`` field is one checkbox per
    choice at ``...<field>.<stored value>`` and a ``grid`` field one select
    per row at ``...<field>.<row>``.
    """

    sections: List[Dict[str, Any]] = [{"type": "notice", "text": SECRETS_NOTICE}]
    for question in _QUESTIONS.values():
        section: Dict[str, Any] = {"type": "fields", "title": question["text"], "fields": []}
        if question.get("help"):
            section["help"] = question["help"]
        for part in question.get("parts", []):
            section["fields"].extend(_card_fields(question, part, base_path))
        sections.append(section)
    return sections
