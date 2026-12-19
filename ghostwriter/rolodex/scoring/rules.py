"""Scoring an option from the rule table (CA model spec, sections 8.2 and 8.3).

A rule is a condition, a score from 1 to 6 and a sentence that explains the
score. An option's rules are read in order and the first one whose
condition holds gives the score. The conditions are text an administrator
can edit, so they are a small language of their own and are never run as
code: a condition is parsed into a tree and the tree is checked against a
short list of what it may hold before anything is worked out.

What a condition may say::

    unique_high > 0
    cracked_pct >= 10 and not lockout_set
    reach in ("domain_controller", "database")
    1 <= cve_medium < 5 or known_exploited > 0

Names are the values the option's ``inputs`` function returns. A value that
is not known is ``None``; a comparison with it is neither true nor false,
and a rule whose condition is not known to be true does not fire. A missing
value is therefore never read as a 0 or as a pass.

Three things follow from that, and all three are kept here and not left to
whoever writes a rule:

* ``in`` and ``not in`` are neither true nor false when the value cannot be
  compared with the list (a number against quoted text, say).
* A check that is not part of the project's scope is not an unknown: there
  is nothing to find. Its value is :data:`NOT_IN_SCOPE`, which compares as
  a count of none (and as a no), and is shown as "not in scope".
* A rule that holds while a rule above it could not be decided gives a
  *floor*: the score is at least that. A floor of 1 says nothing, so the
  metric is then not assessed; a higher floor is given as the score and
  the explanation says what was not recorded. A rule can be undecided
  because a value it reads is not recorded, because the values it compares
  cannot be compared (a number against quoted text), or because it cannot
  be read at all. All three count: none of them is passed over in silence.

**Kinds.** Each name is a number, a yes or no, or text
(``OptionDefinition.input_kinds``). A rule that compares two kinds can
never be decided, so the screens and the import refuse it
(:func:`validate_rule`). The engine does not rely on that: a stored rule
that cannot be decided is handled as above.

**Working a score out again.** The values a score was worked out from are
stored with it exactly as they were read (``details.inputs``), with the
engine's :data:`ENGINE_VERSION` and the version of the rules.
:func:`replay_grade` reads them back and scores them by that version of
the rules. It says so, and works nothing out, when the rules or the
values are not kept in a form that gives the same answer.
"""

from __future__ import annotations

import ast
import hashlib
import json
import math
import re
from collections import OrderedDict
from decimal import Decimal
from typing import Any, Dict, Iterable, List, Mapping, NamedTuple, Optional, Sequence, Set, Tuple

from ghostwriter.rolodex.scoring.types import OptionDefinition, OptionScore

MODE_ADVISORY = "advisory"
MODE_PREFILL = "prefill"
SCORING_MODES = (MODE_ADVISORY, MODE_PREFILL)
# The metric of an option that has one list of rules.
DEFAULT_METRIC = "score"
MAX_CONDITION_LENGTH = 500
MAX_EXPLANATION_LENGTH = 500
# The version of the rules that ship with the code, used while an option has
# no rules of its own in the table.
DEFAULT_RULES_VERSION = "rules-default"
NOTHING_TO_ASSESS = "Nothing has been entered or uploaded for this option yet."
NO_RULE_MATCHED = "No rule matched what was entered, so no score was worked out."

# Appended to an explanation; the sentences the page and the report show.
NOT_RECORDED = "Not recorded: {names}."
COULD_BE_HIGHER = "The score could be higher."
NOTHING_FOUND_SO_FAR = "Nothing was found in what is recorded, but that is not all of it, so no score was worked out."
# A key an ``inputs`` function may add: sentences about the evidence
# itself (out of date, could not be read). Not a name a rule can use.
NOTES_KEY = "_notes"
LOWEST_SCORE = 1
NOT_DECIDED = "A rule above the one that applies could not be decided, so no score was worked out."

# How conditions are worked out and how the values they read are stored.
# Raised whenever either changes what a stored score would come to, so a
# score stored by another engine is never said to be reproducible by this one.
#   1: the first rule engine.
#   2: a check that is not in scope; a rule that holds while one above it
#      could not be decided is a floor.
#   3: values stored exactly as read; a rule that cannot be compared or
#      read counts as undecided.
ENGINE_VERSION = 3
ENGINE_KEY = "engine"

# What a name holds.
KIND_NUMBER = "number"
KIND_YES_NO = "yes_no"
KIND_TEXT = "text"
KIND_WORDS = {KIND_NUMBER: "a number", KIND_YES_NO: "a yes or no", KIND_TEXT: "text"}
# The largest number a condition may hold or a value may be.
MAX_VALUE = 1e15


class _NotInScope:
    """The value of a check that the project's scope does not include."""

    __slots__ = ()

    def __repr__(self) -> str:
        return "NOT_IN_SCOPE"

    def __bool__(self) -> bool:
        return False


NOT_IN_SCOPE = _NotInScope()
NOT_IN_SCOPE_TEXT = "not in scope"
# How "not in scope" is stored with a score. Never text: a value that reads
# "not in scope" is text like any other.
_STORED_MARK = "__scoring__"
_STORED_NOT_IN_SCOPE = "not_in_scope"

_NAME = re.compile(r"^[a-z][a-z0-9_]*$")
_PLACEHOLDER = re.compile(r"\{([^{}]*)\}")
_CONSTANT_NAMES = {"true": True, "false": False}
_COMPARISONS = (ast.Eq, ast.NotEq, ast.Lt, ast.LtE, ast.Gt, ast.GtE, ast.In, ast.NotIn)


class RuleError(ValueError):
    """A condition or an explanation that cannot be used."""


# ---------------------------------------------------------------------------
# Conditions
# ---------------------------------------------------------------------------


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float, Decimal)) and not isinstance(value, bool)


def _check_number(value: Any) -> None:
    """Refuse a number no value could be compared with: not finite, or past :data:`MAX_VALUE`."""

    try:
        usable = math.isfinite(value) and abs(value) <= MAX_VALUE
    except (OverflowError, ArithmeticError, TypeError, ValueError):
        usable = False
    if not usable:
        raise RuleError("A number in a condition must be an ordinary number, no larger than 1,000,000,000,000,000.")


def _check_constant(node: ast.AST) -> None:
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
        node = node.operand
        if not (isinstance(node, ast.Constant) and _is_number(node.value)):
            raise RuleError("A minus sign may only stand before a number.")
        _check_number(node.value)
        return
    if not isinstance(node, ast.Constant) or not (
        isinstance(node.value, (str, bool)) or _is_number(node.value)
    ):
        raise RuleError("A list may hold only numbers and quoted text.")
    if _is_number(node.value):
        _check_number(node.value)


def _check(node: ast.AST) -> None:
    """Raise :class:`RuleError` unless ``node`` holds only what a condition may hold."""

    if isinstance(node, ast.BoolOp):
        for value in node.values:
            _check(value)
        return
    if isinstance(node, ast.UnaryOp):
        if isinstance(node.op, ast.Not):
            _check(node.operand)
            return
        _check_constant(node)
        return
    if isinstance(node, ast.Compare):
        if len(node.ops) > 1 and any(isinstance(operator, (ast.In, ast.NotIn)) for operator in node.ops):
            # ``a in (1, 2) < 3`` would compare a list. Each "in" stands on its own.
            raise RuleError('"in" cannot be chained with another comparison. Join the two with "and".')
        for operator, right in zip(node.ops, node.comparators):
            if not isinstance(operator, _COMPARISONS):
                raise RuleError("Only ==, !=, <, <=, >, >=, in and not in may be used to compare.")
            if isinstance(operator, (ast.In, ast.NotIn)):
                if not isinstance(right, (ast.Tuple, ast.List)) or not right.elts:
                    raise RuleError('"in" needs a list in brackets, such as ("a", "b").')
                for element in right.elts:
                    _check_constant(element)
            else:
                _check_operand(right)
        _check_operand(node.left)
        return
    _check_operand(node)


def _check_operand(node: ast.AST) -> None:
    if isinstance(node, ast.Name):
        if not _NAME.match(node.id.lower()):
            raise RuleError(f'"{node.id}" is not a name a condition can use.')
        return
    if isinstance(node, ast.Constant) or isinstance(node, ast.UnaryOp):
        _check_constant(node)
        return
    if isinstance(node, (ast.BoolOp, ast.Compare)):
        _check(node)
        return
    raise RuleError(
        "A condition may hold only names, numbers, quoted text, comparisons, and, or, not and brackets."
    )


def parse_condition(condition: Any) -> ast.AST:
    """Return the checked tree of ``condition``, or raise :class:`RuleError`."""

    text = str(condition or "").strip()
    if not text:
        raise RuleError("A rule needs a condition. Use true for a rule that always applies.")
    if len(text) > MAX_CONDITION_LENGTH:
        raise RuleError(f"A condition may be at most {MAX_CONDITION_LENGTH} characters long.")
    if "\n" in text or "\r" in text:
        raise RuleError("A condition must be written on one line.")
    try:
        tree = ast.parse(text, mode="eval")
    except (SyntaxError, ValueError, MemoryError, RecursionError) as exc:
        raise RuleError("The condition could not be read. Check the brackets, quotes and operators.") from exc
    _check(tree.body)
    return tree.body


def condition_names(condition: Any) -> Set[str]:
    """Return the names ``condition`` reads (``true`` and ``false`` are not names)."""

    tree = parse_condition(condition)
    return {
        node.id.lower()
        for node in ast.walk(tree)
        if isinstance(node, ast.Name) and node.id.lower() not in _CONSTANT_NAMES
    }


def _text(value: Any) -> str:
    return str(value).strip().lower()


def _value(node: ast.AST, values: Mapping[str, Any]) -> Any:
    if isinstance(node, ast.Name):
        name = node.id.lower()
        if name in _CONSTANT_NAMES:
            return _CONSTANT_NAMES[name]
        return values.get(name)
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
        return -node.operand.value  # type: ignore[attr-defined]
    if isinstance(node, ast.Constant):
        return node.value
    return _truth(node, values)


def _in_scope_pair(left: Any, right: Any) -> Tuple[Any, Any]:
    """Stand a check that is not in scope beside what it is compared with: none found, or a no."""

    def stand_in(other: Any) -> Any:
        if other is NOT_IN_SCOPE:
            return 0
        if isinstance(other, bool):
            return False
        return 0 if _is_number(other) else None

    if left is NOT_IN_SCOPE:
        return stand_in(right), (0 if right is NOT_IN_SCOPE else right)
    if right is NOT_IN_SCOPE:
        return left, stand_in(left)
    return left, right


def _same(left: Any, right: Any) -> Optional[bool]:
    left, right = _in_scope_pair(left, right)
    if left is None or right is None:
        return None
    if isinstance(left, bool) or isinstance(right, bool):
        return left is right if isinstance(left, bool) and isinstance(right, bool) else None
    if _is_number(left) and _is_number(right):
        return float(left) == float(right)
    if isinstance(left, str) and isinstance(right, str):
        return _text(left) == _text(right)
    return None


def _compare(operator: ast.AST, left: Any, right: Any) -> Optional[bool]:
    """Compare two known values; ``None`` when they cannot be compared."""

    if isinstance(operator, ast.Eq):
        return _same(left, right)
    if isinstance(operator, ast.NotEq):
        same = _same(left, right)
        return None if same is None else not same
    left, right = _in_scope_pair(left, right)
    if not (_is_number(left) and _is_number(right)):
        return None
    left, right = float(left), float(right)
    if isinstance(operator, ast.Lt):
        return left < right
    if isinstance(operator, ast.LtE):
        return left <= right
    if isinstance(operator, ast.Gt):
        return left > right
    return left >= right


def _truth(node: ast.AST, values: Mapping[str, Any]) -> Optional[bool]:
    """Work out ``node``: true, false, or ``None`` when it cannot be known."""

    if isinstance(node, ast.BoolOp):
        results = [_truth(value, values) for value in node.values]
        if isinstance(node.op, ast.And):
            if any(result is False for result in results):
                return False
            return None if any(result is None for result in results) else True
        if any(result is True for result in results):
            return True
        return None if any(result is None for result in results) else False
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        result = _truth(node.operand, values)
        return None if result is None else not result
    if isinstance(node, ast.Compare):
        left = _value(node.left, values)
        outcome: Optional[bool] = True
        for operator, right_node in zip(node.ops, node.comparators):
            if isinstance(operator, (ast.In, ast.NotIn)):
                if left is None:
                    result: Optional[bool] = None
                else:
                    options = [_value(element, values) for element in right_node.elts]  # type: ignore[attr-defined]
                    matches = [_same(left, option) for option in options]
                    # In the list if it equals one of them. Not in it only
                    # if it is known to differ from every one: a value that
                    # cannot be compared with an entry may or may not be it.
                    found: Optional[bool]
                    if any(match is True for match in matches):
                        found = True
                    elif any(match is None for match in matches):
                        found = None
                    else:
                        found = False
                    if found is None:
                        result = None
                    else:
                        result = found if isinstance(operator, ast.In) else not found
                right = None
            else:
                right = _value(right_node, values)
                result = None if left is None or right is None else _compare(operator, left, right)
            if result is False:
                return False
            if result is None:
                outcome = None
            left = right
        return outcome
    value = _value(node, values)
    if value is None:
        return None
    if value is NOT_IN_SCOPE:
        return False
    if isinstance(value, bool):
        return value
    if _is_number(value):
        return float(value) != 0
    return None


def evaluate_condition(condition: Any, values: Optional[Mapping[str, Any]]) -> Optional[bool]:
    """Return whether ``condition`` holds for ``values``; ``None`` when that is not known."""

    tree = condition if isinstance(condition, ast.AST) else parse_condition(condition)
    lowered = {str(key).lower(): value for key, value in (values or {}).items()}
    return _truth(tree, lowered)


# ---------------------------------------------------------------------------
# Explanations
# ---------------------------------------------------------------------------


def explanation_names(explanation: Any) -> List[str]:
    """Return what stands between braces in ``explanation``, in order."""

    return [match.group(1) for match in _PLACEHOLDER.finditer(str(explanation or ""))]


def _shown(value: Any) -> str:
    if value is None:
        return "unknown"
    if value is NOT_IN_SCOPE:
        return NOT_IN_SCOPE_TEXT
    if isinstance(value, bool):
        return "yes" if value else "no"
    if _is_number(value):
        number = float(value)
        if number == int(number):
            return str(int(number))
        return f"{number:.1f}"
    return str(value)


def render_explanation(explanation: Any, values: Optional[Mapping[str, Any]]) -> str:
    """Fill the ``{name}`` places of ``explanation`` from ``values``.

    Plain substitution of the names the values hold: nothing else between
    braces is read, so the text cannot reach anything but those values.
    """

    lowered = {str(key).lower(): value for key, value in (values or {}).items()}

    def _fill(match: "re.Match[str]") -> str:
        name = match.group(1).strip().lower()
        return _shown(lowered[name]) if name in lowered else match.group(0)

    return _PLACEHOLDER.sub(_fill, str(explanation or "")).strip()


def _operand_kind(node: ast.AST, kinds: Mapping[str, str]) -> Optional[str]:
    """Return what kind of value ``node`` gives; ``None`` for a name whose kind is not declared."""

    if isinstance(node, ast.Name):
        name = node.id.lower()
        return KIND_YES_NO if name in _CONSTANT_NAMES else kinds.get(name)
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
        return KIND_NUMBER
    if isinstance(node, ast.Constant):
        if isinstance(node.value, bool):
            return KIND_YES_NO
        if _is_number(node.value):
            return KIND_NUMBER
        return KIND_TEXT if isinstance(node.value, str) else None
    # A comparison, or comparisons joined by and, or, not.
    return KIND_YES_NO


def _operand_text(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id.lower()
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
        return f"-{node.operand.value}"  # type: ignore[attr-defined]
    if isinstance(node, ast.Constant):
        if isinstance(node.value, bool):
            return "true" if node.value else "false"
        return f'"{node.value}"' if isinstance(node.value, str) else str(node.value)
    return "a comparison"


def kind_problems(condition: Any, kinds: Optional[Mapping[str, str]]) -> List[str]:
    """Return why ``condition`` could never be decided, given what kind of value each name holds.

    A number can be set beside a number, a yes or no beside a yes or no,
    text beside text; ``<``, ``<=``, ``>`` and ``>=`` need numbers. A
    comparison of two kinds is neither true nor false whatever the values
    are, so a rule that makes one would be undecided on every project. A
    name whose kind is not declared is not judged.
    """

    kinds = {str(name).lower(): str(kind) for name, kind in (kinds or {}).items()}
    try:
        tree = parse_condition(condition)
    except RuleError:
        return []
    problems: List[str] = []

    def said(node: ast.AST, kind: str) -> str:
        return f"{_operand_text(node)} is {KIND_WORDS.get(kind, kind)}"

    def differ(left: ast.AST, right: ast.AST, how: str) -> None:
        left_kind, right_kind = _operand_kind(left, kinds), _operand_kind(right, kinds)
        if left_kind is None or right_kind is None or left_kind == right_kind:
            return
        problems.append(
            f"{said(left, left_kind)} and {said(right, right_kind)}, so {how} can never be decided."
        )

    def truth(node: ast.AST) -> None:
        if isinstance(node, ast.BoolOp):
            for value in node.values:
                truth(value)
            return
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            truth(node.operand)
            return
        if isinstance(node, ast.Compare):
            left = node.left
            for operator, right in zip(node.ops, node.comparators):
                if isinstance(operator, (ast.In, ast.NotIn)):
                    for element in right.elts:  # type: ignore[attr-defined]
                        differ(left, element, "whether it is in the list")
                elif isinstance(operator, (ast.Eq, ast.NotEq)):
                    differ(left, right, "whether they are equal")
                else:
                    for side in (left, right):
                        kind = _operand_kind(side, kinds)
                        if kind is not None and kind != KIND_NUMBER:
                            problems.append(
                                f"{said(side, kind)}, and <, <=, > and >= compare numbers only."
                            )
                for side in (left, right):
                    if isinstance(side, (ast.BoolOp, ast.Compare)) or (
                        isinstance(side, ast.UnaryOp) and isinstance(side.op, ast.Not)
                    ):
                        truth(side)
                left = right
            return
        if _operand_kind(node, kinds) == KIND_TEXT:
            problems.append(
                f"{_operand_text(node)} is text and cannot stand alone as a condition. Compare it with quoted text."
            )

    truth(tree)
    # The same sentence once, in the order found.
    return list(OrderedDict.fromkeys(problems))


def validate_rule(
    input_names: Iterable[str],
    condition: Any,
    explanation: Any = "",
    kinds: Optional[Mapping[str, str]] = None,
) -> List[str]:
    """Return what is wrong with a rule, as sentences; empty when it can be used.

    The condition must parse and read only names the option declares. With
    ``kinds`` (what each name holds), it must also be one that can be
    decided: see :func:`kind_problems`. The explanation may name only the
    option's names too.
    """

    known = {str(name).lower() for name in input_names}
    problems: List[str] = []
    try:
        names = condition_names(condition)
    except RuleError as exc:
        problems.append(str(exc))
    else:
        unknown = sorted(names - known)
        if unknown:
            problems.append(
                "The condition uses "
                + ", ".join(f'"{name}"' for name in unknown)
                + ", which this option does not provide. It provides: "
                + (", ".join(sorted(known)) or "nothing")
                + "."
            )
        else:
            problems.extend(kind_problems(condition, kinds))
    text = str(explanation or "")
    if len(text) > MAX_EXPLANATION_LENGTH:
        problems.append(f"An explanation may be at most {MAX_EXPLANATION_LENGTH} characters long.")
    bad = sorted({name for name in explanation_names(text) if name.strip().lower() not in known})
    if bad:
        problems.append(
            "The explanation names "
            + ", ".join("{" + name + "}" for name in bad)
            + ", which this option does not provide."
        )
    return problems


# ---------------------------------------------------------------------------
# The rules of an option
# ---------------------------------------------------------------------------


def rule_payload(
    area: str,
    option: str,
    condition: str,
    score: int,
    explanation: str = "",
    *,
    metric: str = DEFAULT_METRIC,
    position: int = 1,
    active: bool = True,
) -> Dict[str, Any]:
    return {
        "area": area,
        "option": option,
        "metric": metric or DEFAULT_METRIC,
        "position": int(position),
        "condition": condition,
        "score": int(score),
        "explanation": explanation or "",
        "active": bool(active),
    }


def default_rules() -> "OrderedDict[Tuple[str, str], List[Dict[str, Any]]]":
    """Return the rules that ship with the code, by option, in the order they are read."""

    from ghostwriter.rolodex.scoring.rule_defaults import DEFAULT_SCORING_RULES

    by_option: "OrderedDict[Tuple[str, str], List[Dict[str, Any]]]" = OrderedDict()
    for area, option, rules in DEFAULT_SCORING_RULES:
        entries = by_option.setdefault((area, option), [])
        for position, (condition, score, explanation) in enumerate(rules, start=1):
            entries.append(rule_payload(area, option, condition, score, explanation, position=position))
    return by_option


def version_label(version: Any) -> str:
    return f"rules-{int(version)}"


def rules_digest(rules: Sequence[Mapping[str, Any]]) -> str:
    """Return a short fingerprint of a list of rules: the same rules always give the same one."""

    rows = [
        [
            str(rule.get("metric") or DEFAULT_METRIC),
            int(rule.get("position") or 0),
            str(rule.get("condition") or ""),
            int(rule.get("score") or 0),
            str(rule.get("explanation") or ""),
            bool(rule.get("active", True)),
        ]
        for rule in rules
    ]
    text = json.dumps(sorted(rows), ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]


def default_rules_version(area: str, option: str) -> str:
    """Return the version a score is stored with when the shipped rules produced it.

    The shipped rules change from one release to the next, so the label
    carries a fingerprint of the option's shipped rules: a score stored
    with it can be worked out again only by a release that ships the same
    ones (``rules-default.3f9c0a1b2c4d``).
    """

    return f"{DEFAULT_RULES_VERSION}.{rules_digest(default_rules().get((area, option), []))}"


def _snapshot_rules(snapshot: Any) -> List[Dict[str, Any]]:
    """Return the rules a revision holds, in the order they are read."""

    rows = [dict(row) for row in snapshot if isinstance(row, Mapping)] if isinstance(snapshot, list) else []
    return sorted(rows, key=lambda row: (str(row.get("metric") or DEFAULT_METRIC), int(row.get("position") or 0)))


def load_scoring_rules() -> Dict[str, Any]:
    """Return every option's rules and their version, read once.

    ``{"rules": {(area, option): [rule, ...]}, "versions": {(area, option): label}}``.

    **A version and its rules are read as one thing.** Each change to an
    option's rules writes a ``ScoringRuleRevision``: the version number and
    a copy of the rules as they then stood, in one row that is never
    edited. The rules an option is scored by are the copy in its latest
    revision, so the version stored with a score always names the rules
    that produced it, whatever is being changed at the same moment. (The
    rows of ``ScoringRule`` are what the screens edit; reading them and the
    version in two steps could pair one version's rules with the next
    version's number.)

    * An option whose latest revision holds no rules (an administrator
      removed them all) has none, and is not given the shipped ones back.
    * An option with rows in the table and no revision at all (rows put
      there by hand) is scored by those rows as version 0. They are read
      together with their revision number in one statement, so the two
      cannot belong to different changes either.
    * An option with neither takes the rules that ship with the code.

    The shipped rules stand in only where there is nothing configured. They
    are not a fallback for a database that cannot be read: that error is
    raised, not hidden behind a set of rules nobody chose. A table that
    does not exist yet (before its migration) is the one exception.
    """

    from django.db import connection, transaction
    from django.db.models import OuterRef, Subquery
    from django.db.utils import ProgrammingError

    from ghostwriter.rolodex.models import ScoringRule, ScoringRuleRevision

    rules: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
    versions: Dict[Tuple[str, str], str] = {}
    try:
        # A savepoint, so a missing table does not end the caller's transaction.
        with transaction.atomic():
            revisions = ScoringRuleRevision.objects.order_by("area", "option", "-version")
            if connection.vendor == "postgresql":
                revisions = revisions.distinct("area", "option")
            for area, option, version, snapshot in revisions.values_list("area", "option", "version", "rules"):
                key = (area, option)
                if key in rules:
                    continue  # an older revision (only met where DISTINCT ON is not available)
                rules[key] = _snapshot_rules(snapshot)
                versions[key] = version_label(version)
            latest = (
                ScoringRuleRevision.objects.filter(area=OuterRef("area"), option=OuterRef("option"))
                .order_by("-version")
                .values("version")[:1]
            )
            unversioned: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
            numbers_seen: Dict[Tuple[str, str], int] = {}
            for row in (
                ScoringRule.objects.annotate(revision=Subquery(latest))
                .order_by("area", "option", "metric", "position", "pk")
                .values(
                    "area", "option", "metric", "position", "condition", "score", "explanation", "active",
                    "revision",
                )
            ):
                key = (row["area"], row["option"])
                if key in rules:
                    continue
                numbers_seen[key] = int(row.pop("revision") or 0)
                unversioned.setdefault(key, []).append(dict(row))
            for key, rows in unversioned.items():
                rules[key] = rows
                versions[key] = version_label(numbers_seen.get(key, 0))
    except ProgrammingError:  # pragma: no cover - the tables are not there yet
        rules, versions = {}, {}

    for key, defaults in default_rules().items():
        if key not in rules:
            rules[key] = defaults
            versions[key] = f"{DEFAULT_RULES_VERSION}.{rules_digest(defaults)}"
    return {"rules": rules, "versions": versions}


def load_scoring_modes() -> Dict[Tuple[str, str], str]:
    """Return the scoring mode an administrator set, by option. An option not named keeps its default.

    A database that cannot be read raises: falling back to the defaults
    would quietly turn an option an administrator moved to pre-fill back
    to advisory, or the other way round.
    """

    from django.db import transaction
    from django.db.utils import ProgrammingError

    from ghostwriter.rolodex.models import OptionScoringMode

    try:
        with transaction.atomic():
            return {
                (area, option): mode
                for area, option, mode in OptionScoringMode.objects.values_list("area", "option", "mode")
                if mode in SCORING_MODES
            }
    except ProgrammingError:  # pragma: no cover - the table is not there yet
        return {}


def option_mode(definition: OptionDefinition, modes: Optional[Mapping[Tuple[str, str], str]] = None) -> Optional[str]:
    """Return ``"prefill"`` or ``"advisory"`` for an option with a scorer, ``None`` for one without."""

    if not definition.has_scorer:
        return None
    mode = (modes or {}).get((definition.area, definition.option))
    if mode in SCORING_MODES:
        return mode
    return definition.default_mode if definition.default_mode in SCORING_MODES else MODE_PREFILL


def prefill_options(modes: Optional[Mapping[Tuple[str, str], str]] = None) -> Set[Tuple[str, str]]:
    """Return the options whose computed score is their score."""

    from ghostwriter.rolodex.scoring import registry

    if modes is None:
        modes = load_scoring_modes()
    return {
        (definition.area, definition.option)
        for definition in registry.all_definitions()
        if option_mode(definition, modes) == MODE_PREFILL
    }


def option_version(definition: OptionDefinition, ruleset: Optional[Mapping[str, Any]] = None) -> str:
    """Return the version a computed score of ``definition`` is stored with."""

    if not definition.rule_scored:
        return definition.version
    versions = (ruleset or {}).get("versions") or {}
    return versions.get((definition.area, definition.option), DEFAULT_RULES_VERSION)


def usable_value(value: Any) -> Any:
    """Return ``value`` as the conditions work with it; ``None`` for anything they cannot.

    A number is kept exactly as it is (never rounded), a decimal as the
    number it is compared as. A number that is not finite, or too large to
    compare, and anything that is not a number, a yes or no, text or "not
    in scope" is not known. Scoring reads only what this returns, so what
    is stored with a score is exactly what the score was worked out from.
    """

    if value is None or value is NOT_IN_SCOPE or isinstance(value, (bool, str)):
        return value
    if isinstance(value, Decimal):
        try:
            value = float(value) if value.is_finite() else None
        except (OverflowError, ArithmeticError, ValueError):
            return None
    if isinstance(value, int):
        return value if abs(value) <= MAX_VALUE else None
    if isinstance(value, float):
        return value if math.isfinite(value) and abs(value) <= MAX_VALUE else None
    return None


def stored_inputs(inputs: Mapping[str, Any]) -> Dict[str, Any]:
    """Return the values a score was worked out from, in a form JSON holds without loss.

    Numbers, yes and no, text and "not known" are stored as they are.
    "Not in scope" has no JSON form of its own and is stored as a small
    marked object, which no value read from evidence can be.
    """

    return {
        str(key): ({_STORED_MARK: _STORED_NOT_IN_SCOPE} if value is NOT_IN_SCOPE else value)
        for key, value in inputs.items()
    }


def read_stored_inputs(stored: Any) -> Optional[Dict[str, Any]]:
    """Return stored values as the conditions read them; ``None`` when they are not in that form."""

    if not isinstance(stored, Mapping):
        return None
    values: Dict[str, Any] = {}
    for key, value in stored.items():
        if isinstance(value, Mapping):
            if dict(value) != {_STORED_MARK: _STORED_NOT_IN_SCOPE}:
                return None
            value = NOT_IN_SCOPE
        elif isinstance(value, (list, tuple)):
            return None
        values[str(key)] = usable_value(value)
    return values


def _unknown_names(condition: Any, inputs: Mapping[str, Any]) -> Set[str]:
    """Return the names ``condition`` reads that ``inputs`` holds no value for."""

    lowered = {str(key).lower(): value for key, value in inputs.items()}
    try:
        return {name for name in condition_names(condition) if lowered.get(name) is None}
    except RuleError:
        return set()


def _named(names: Iterable[str], labels: Optional[Mapping[str, str]]) -> str:
    labels = labels or {}
    return ", ".join(str(labels.get(name) or name).rstrip(".") for name in sorted(names))


def _positions(positions: Sequence[Any]) -> str:
    shown = [str(position) for position in positions]
    if len(shown) == 1:
        return f"The rule at position {shown[0]}"
    return "The rules at positions " + ", ".join(shown[:-1]) + " and " + shown[-1]


def _undecided_sentences(cannot_compare: Sequence[Any], unreadable: Sequence[Any]) -> List[str]:
    """Say which rules above the one that applies could not be decided for a reason other than a missing value."""

    sentences: List[str] = []
    if cannot_compare:
        verb = "compares" if len(cannot_compare) == 1 else "compare"
        sentences.append(
            f"{_positions(cannot_compare)} {verb} values that cannot be compared with each other, "
            "so it is not known whether it applies. The rule needs correcting."
        )
    if unreadable:
        sentences.append(f"{_positions(unreadable)} cannot be read. The rule needs correcting.")
    return sentences


def score_from_rules(
    inputs: Optional[Mapping[str, Any]],
    rules: Sequence[Mapping[str, Any]],
    version: str = DEFAULT_RULES_VERSION,
    labels: Optional[Mapping[str, str]] = None,
) -> OptionScore:
    """Score an option from its rules: per metric, the first active rule that holds.

    ``inputs`` of ``None`` means there is nothing to assess: every metric is
    not assessed and the option has no score. A metric no rule holds for is
    not assessed either. Neither is ever a 1.

    A rule above the one that holds may not have been decidable: a value
    it reads is not recorded, the values it compares cannot be compared, or
    the rule cannot be read. The score is then a floor: what is recorded
    proves at least that much. A floor of 1 proves nothing ("nothing found"
    in half the evidence is not "nothing found"), so that metric is not
    assessed. The explanation says which, and ``extra`` keeps it:
    ``incomplete`` names the values that were missing and ``undecided`` the
    rules that could not be compared or read, per metric.

    ``labels`` are the option's ``input_names``, used to name what is
    missing. ``inputs`` may carry sentences about the evidence under
    :data:`NOTES_KEY`; they are added to every explanation.

    The values are brought to what the conditions can work with first
    (:func:`usable_value`), and that is what is stored in
    ``extra["inputs"]`` (:func:`stored_inputs`), with the engine's version:
    exactly what the score was worked out from, and enough to work it out
    again (:func:`replay_grade`).
    """

    from ghostwriter.rolodex.scoring.common import finalize

    active = [rule for rule in rules if rule.get("active", True)]
    metrics: List[str] = []
    for rule in active:
        metric = str(rule.get("metric") or DEFAULT_METRIC)
        if metric not in metrics:
            metrics.append(metric)
    if not metrics:
        metrics = [DEFAULT_METRIC]
    extra: Dict[str, Any] = {"rule_version": version, ENGINE_KEY: ENGINE_VERSION}
    scores: Dict[str, Optional[int]] = {}
    explanations: Dict[str, str] = {}
    if inputs is None:
        for metric in metrics:
            scores[metric] = None
            explanations[metric] = NOTHING_TO_ASSESS
        # No workbook values are handed on: a rule-scored option has no metric overrides.
        return finalize(scores, {}, explanations, extra=extra)

    raw_notes = inputs.get(NOTES_KEY)
    notes = [str(note).strip() for note in raw_notes if str(note).strip()] if isinstance(raw_notes, list) else []
    inputs = {str(key): usable_value(value) for key, value in inputs.items() if key != NOTES_KEY}
    extra["inputs"] = stored_inputs(inputs)
    if notes:
        extra["notes"] = notes
    for metric in metrics:
        scores[metric] = None
        missing: Set[str] = set()
        cannot_compare: List[Any] = []
        unreadable: List[Any] = []
        matched: Optional[Mapping[str, Any]] = None
        for rule in active:
            if str(rule.get("metric") or DEFAULT_METRIC) != metric:
                continue
            try:
                holds = evaluate_condition(rule.get("condition"), inputs)
            except (RuleError, OverflowError, ArithmeticError, RecursionError):
                # A rule that cannot be read is never guessed at. It may
                # have applied, so what follows it is a floor at most.
                unreadable.append(rule.get("position"))
                extra.setdefault("unreadable_rules", []).append(rule.get("position"))
                continue
            if holds is True:
                score = int(rule.get("score") or 0)
                if 1 <= score <= 6:
                    matched = rule
                    break
            elif holds is None:
                names = _unknown_names(rule.get("condition"), inputs)
                missing |= names
                if not names:
                    # Every value is there and the rule still cannot be
                    # decided: it compares values of different kinds.
                    cannot_compare.append(rule.get("position"))
        open_above = bool(missing or cannot_compare or unreadable)
        parts: List[str] = []
        if matched is not None and (not open_above or int(matched.get("score")) > LOWEST_SCORE):
            scores[metric] = int(matched.get("score"))
            parts.append(render_explanation(matched.get("explanation"), inputs))
            extra.setdefault("matched", {})[metric] = matched.get("position")
            if missing:
                parts.append(NOT_RECORDED.format(names=_named(missing, labels)))
            parts.extend(_undecided_sentences(cannot_compare, unreadable))
            if open_above:
                parts.append(COULD_BE_HIGHER)
        elif matched is not None:
            if missing:
                parts.append(NOTHING_FOUND_SO_FAR)
                parts.append(NOT_RECORDED.format(names=_named(missing, labels)))
            else:
                parts.append(NOT_DECIDED)
            parts.extend(_undecided_sentences(cannot_compare, unreadable))
        else:
            parts.append(NO_RULE_MATCHED)
            if missing:
                parts.append(NOT_RECORDED.format(names=_named(missing, labels)))
            parts.extend(_undecided_sentences(cannot_compare, unreadable))
        if missing:
            extra.setdefault("incomplete", {})[metric] = sorted(missing)
        if cannot_compare or unreadable:
            extra.setdefault("undecided", {})[metric] = {
                "cannot_compare": list(cannot_compare),
                "unreadable": list(unreadable),
            }
        explanations[metric] = " ".join(part for part in parts + notes if part)
    return finalize(scores, {}, explanations, extra=extra)


def is_floor(extra: Any) -> bool:
    """Whether a result's score is a floor: a rule above the one that applied could not be decided."""

    extra = extra if isinstance(extra, Mapping) else {}
    return bool(extra.get("incomplete") or extra.get("undecided"))


def run_scorer(
    definition: OptionDefinition,
    area_values: Mapping[str, Any],
    artifacts: Mapping[str, Any],
    context: Mapping[str, Any],
    ruleset: Optional[Mapping[str, Any]] = None,
) -> Optional[OptionScore]:
    """Score ``definition`` in code or from its rules; ``None`` when it has no scorer."""

    if definition.score is not None:
        result = definition.score(area_values, artifacts, context)
        result.extra.setdefault("rule_version", definition.version)
        return result
    if definition.inputs is None:
        return None
    if ruleset is None:
        ruleset = load_scoring_rules()
    rules = (ruleset.get("rules") or {}).get((definition.area, definition.option), [])
    return score_from_rules(
        definition.inputs(area_values, artifacts, context),
        rules,
        option_version(definition, ruleset),
        definition.input_names,
    )


def _lock_number(area: str, option: str) -> int:
    """A stable 64-bit number for an option's rules, for an advisory lock."""

    digest = hashlib.sha256(f"rolodex.scoring_rules:{area}.{option}".encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big", signed=True)


def lock_option_rules(keys: Iterable[Tuple[str, str]]) -> None:
    """Make changes to these options' rules happen one at a time, until the transaction ends.

    Call it inside ``transaction.atomic()``, before reading or changing
    the option's rules. Two changes to one option then cannot both read
    the same "latest version", and a change is whole before the next one
    starts. The locks are taken in a fixed order, so an import that
    touches several options cannot deadlock with another.

    A PostgreSQL transaction-level advisory lock: it is held by the
    database, not by a row that could be missing, and it is released when
    the transaction commits or rolls back.
    """

    from django.db import connection, transaction

    if not transaction.get_connection().in_atomic_block:
        raise RuntimeError("An option's rules are changed inside a transaction.")
    if connection.vendor != "postgresql":  # pragma: no cover - the project runs on PostgreSQL
        return
    with connection.cursor() as cursor:
        for area, option in sorted({(str(area), str(option)) for area, option in keys}):
            cursor.execute("SELECT pg_advisory_xact_lock(%s)", [_lock_number(area, option)])


def record_rules_change(area: str, option: str, user: Any = None) -> int:
    """Give an option's rules their next version and keep a copy of them as they now stand.

    Called after any change to the option's rules (a rule added, edited,
    removed or a file imported), inside the change's transaction. The copy
    is what the option is scored by from then on, and what explains a
    score stored with that version later (see ``load_scoring_rules``).

    The option's lock is taken here too (it is the caller's to take first,
    before it changes a rule; taking it twice in one transaction is
    harmless), so the next version number cannot be worked out twice.
    """

    from django.db.models import Max

    from ghostwriter.rolodex.models import ScoringRule, ScoringRuleRevision

    lock_option_rules([(area, option)])
    latest = ScoringRuleRevision.objects.filter(area=area, option=option).aggregate(top=Max("version"))["top"]
    version = int(latest or 0) + 1
    rows = list(
        ScoringRule.objects.filter(area=area, option=option)
        .order_by("metric", "position", "pk")
        .values("metric", "position", "condition", "score", "explanation", "active")
    )
    ScoringRule.objects.filter(area=area, option=option).update(version=version)
    ScoringRuleRevision.objects.create(
        area=area,
        option=option,
        version=version,
        rules=rows,
        changed_by=user if getattr(user, "pk", None) else None,
    )
    return version


def rules_out_of_step() -> List[str]:
    """Name the options whose rows in the table differ from the rules they are scored by.

    An option is scored by the copy in its latest revision, which every
    change made on the screens writes. Rows changed some other way (by
    hand in the database) are therefore not in effect until a rule of the
    option is saved on its screen, which records them. This finds them so
    the rule list can say so. An option with rows and no revision at all
    is scored by its rows and is not out of step.
    """

    from ghostwriter.rolodex.models import ScoringRule, ScoringRuleRevision

    latest: Dict[Tuple[str, str], Any] = {}
    for area, option, snapshot in ScoringRuleRevision.objects.order_by("area", "option", "version").values_list(
        "area", "option", "rules"
    ):
        latest[(area, option)] = snapshot

    def plain(rows: Any) -> List[Tuple[Any, ...]]:
        return sorted(
            (
                str(row.get("metric") or DEFAULT_METRIC),
                int(row.get("position") or 0),
                str(row.get("condition") or ""),
                int(row.get("score") or 0),
                str(row.get("explanation") or ""),
                bool(row.get("active", True)),
            )
            for row in (rows if isinstance(rows, list) else [])
            if isinstance(row, Mapping)
        )

    table: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
    for row in ScoringRule.objects.values(
        "area", "option", "metric", "position", "condition", "score", "explanation", "active"
    ):
        table.setdefault((row["area"], row["option"]), []).append(row)
    return sorted(
        f"{area}.{option}"
        for (area, option), snapshot in latest.items()
        if plain(snapshot) != plain(table.get((area, option), []))
    )


class Replay(NamedTuple):
    """A stored score worked out again, or why it was not.

    ``result`` is ``None`` when nothing was worked out; ``reason`` then
    says why. ``matches`` says whether the result is the stored one: the
    same score, the same score for each metric, the same rule applied and
    the same explanation.
    """

    result: Optional[OptionScore]
    reason: str = ""
    matches: Optional[bool] = None


RULES_NOT_KEPT = "The rules of version {version} are not kept, so the score cannot be worked out again."


def rules_at_version(area: str, option: str, version: Any) -> Tuple[Optional[List[Dict[str, Any]]], str]:
    """Return the rules of ``area.option`` as they stood at ``version``, or ``None`` and why they are not known.

    * ``rules-3`` (or ``3``): the copy kept with revision 3.
    * ``rules-default.<fingerprint>``: the shipped rules, only when this
      release ships the rules that fingerprint names.
    * ``rules-0`` (rows nobody recorded a version for) and the older plain
      ``rules-default`` name no particular rules: nothing is returned for
      them, since any rules handed back would be a guess.
    """

    from ghostwriter.rolodex.models import ScoringRuleRevision

    label = str(version).strip()
    not_kept = RULES_NOT_KEPT.format(version=label or "?")
    if label.startswith(DEFAULT_RULES_VERSION):
        if label == default_rules_version(area, option):
            return default_rules().get((area, option), []), ""
        if label == DEFAULT_RULES_VERSION:
            return None, (
                "The score was worked out from the rules that shipped with an earlier release, "
                "and which release is not recorded, so it cannot be worked out again."
            )
        return None, (
            "The score was worked out from the rules that shipped with another release, "
            "so it cannot be worked out again by this one."
        )
    try:
        number = int(label.rsplit("-", 1)[-1])
    except ValueError:
        return None, not_kept
    if number < 1:
        return None, (
            "The score was worked out from rules that had no recorded version, and no copy of them was kept, "
            "so it cannot be worked out again."
        )
    revision = ScoringRuleRevision.objects.filter(area=area, option=option, version=number).first()
    if revision is None:
        return None, not_kept
    return _snapshot_rules(revision.rules), ""


def replay_rules(area: str, option: str, version: Any, inputs: Optional[Mapping[str, Any]]) -> Optional[OptionScore]:
    """Score ``inputs`` by the rules as they stood at ``version``; ``None`` when those rules are not known.

    ``version`` is a stored ``rule_version`` (``rules-3``,
    ``rules-default.<fingerprint>``) or a revision's number. See
    :func:`rules_at_version` for which versions can be answered for, and
    :func:`replay_grade` for working a stored score out again.
    """

    from ghostwriter.rolodex.scoring import registry

    rules, _reason = rules_at_version(area, option, version)
    if rules is None:
        return None
    definition = registry.get_definition(area, option)
    labels = definition.input_names if definition is not None else None
    label = str(version).strip()
    return score_from_rules(inputs, rules, label if not label.isdigit() else version_label(label), labels)


def replay_grade(area: str, option: str, entry: Any) -> Replay:
    """Work a stored grade's computed score out again from what was stored with it.

    ``entry`` is the option's grade entry as the workbook holds it. Its
    ``details`` carry the values the score was worked out from, the
    sentences about the evidence, and the engine's version; its
    ``rule_version`` names the rules. Nothing is read from the project's
    evidence as it is now, and nothing is written.

    The score is worked out only when that can give the same answer: the
    entry was stored by this engine (:data:`ENGINE_VERSION`), its values
    are in the stored form, and its rules are kept. Otherwise ``result``
    is ``None`` and ``reason`` says which of these is missing. Values
    stored by an earlier engine were rounded and held "not in scope" as
    text; they are not put back together by guessing.
    """

    from ghostwriter.rolodex.scoring import registry

    definition = registry.get_definition(area, option)
    if definition is not None and not definition.rule_scored:
        return Replay(None, "This option is scored in code, not from the rule table.")
    if not isinstance(entry, Mapping):
        return Replay(None, "No score is stored for this option.")
    details = entry.get("details")
    details = details if isinstance(details, Mapping) else {}
    engine = details.get(ENGINE_KEY)
    if engine != ENGINE_VERSION:
        return Replay(
            None,
            "The score was stored by an earlier version of the scoring engine"
            + (f" ({engine})" if engine not in (None, "") else ", before its values were kept exactly")
            + ", so it cannot be worked out again exactly. Rebuild the project to store it afresh.",
        )
    version = entry.get("rule_version") or details.get("rule_version")
    rules, reason = rules_at_version(area, option, version)
    if rules is None:
        return Replay(None, reason)
    inputs: Optional[Dict[str, Any]] = None
    if "inputs" in details:
        inputs = read_stored_inputs(details.get("inputs"))
        if inputs is None:
            return Replay(None, "The values stored with the score are not in a form that can be read back.")
        notes = details.get("notes")
        if isinstance(notes, list) and notes:
            inputs[NOTES_KEY] = [str(note) for note in notes]
    labels = definition.input_names if definition is not None else None
    result = score_from_rules(inputs, rules, str(version), labels)

    def number(value: Any) -> Optional[float]:
        try:
            return None if value is None else round(float(value), 1)
        except (TypeError, ValueError):
            return None

    stored_metrics = entry.get("metric_scores") if isinstance(entry.get("metric_scores"), Mapping) else {}
    stored_explanations = entry.get("explanations") if isinstance(entry.get("explanations"), Mapping) else {}
    matches = (
        number(result.aggregate) == number(entry.get("computed_score"))
        and {key: number(value) for key, value in result.metric_scores.items()}
        == {key: number(value) for key, value in stored_metrics.items()}
        and dict(result.explanations) == dict(stored_explanations)
        and (result.extra.get("matched") or {}) == (details.get("matched") or {})
        and is_floor(result.extra) == is_floor(details)
    )
    return Replay(result, "", matches)
