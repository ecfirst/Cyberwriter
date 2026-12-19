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
  the explanation says what was not recorded.
"""

from __future__ import annotations

import ast
import hashlib
import re
from collections import OrderedDict
from decimal import Decimal
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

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


class _NotInScope:
    """The value of a check that the project's scope does not include."""

    __slots__ = ()

    def __repr__(self) -> str:
        return "NOT_IN_SCOPE"

    def __bool__(self) -> bool:
        return False


NOT_IN_SCOPE = _NotInScope()
NOT_IN_SCOPE_TEXT = "not in scope"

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


def _check_constant(node: ast.AST) -> None:
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
        node = node.operand
        if not (isinstance(node, ast.Constant) and _is_number(node.value)):
            raise RuleError("A minus sign may only stand before a number.")
        return
    if not isinstance(node, ast.Constant) or not (
        isinstance(node.value, (str, bool)) or _is_number(node.value)
    ):
        raise RuleError("A list may hold only numbers and quoted text.")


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


def validate_rule(input_names: Iterable[str], condition: Any, explanation: Any = "") -> List[str]:
    """Return what is wrong with a rule, as sentences; empty when it can be used.

    The condition must parse and read only names the option declares. The
    explanation may name only those too.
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
            versions[key] = DEFAULT_RULES_VERSION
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


def _plain(value: Any) -> Any:
    if value is NOT_IN_SCOPE:
        return NOT_IN_SCOPE_TEXT
    if isinstance(value, Decimal):
        return float(value)
    if isinstance(value, float):
        return round(value, 2)
    return value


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

    A rule above the one that holds may not have been decidable, because a
    value it reads is not recorded. The score is then a floor: what is
    recorded proves at least that much. The values that were missing are
    listed in ``extra["incomplete"]`` and named in the explanation. A floor
    of 1 proves nothing ("nothing found" in half the evidence is not
    "nothing found"), so that metric is not assessed.

    ``labels`` are the option's ``input_names``, used to name what is
    missing. ``inputs`` may carry sentences about the evidence under
    :data:`NOTES_KEY`; they are added to every explanation.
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
    extra: Dict[str, Any] = {"rule_version": version}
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
    inputs = {key: value for key, value in inputs.items() if key != NOTES_KEY}
    extra["inputs"] = {str(key): _plain(value) for key, value in inputs.items()}
    if notes:
        extra["notes"] = notes
    for metric in metrics:
        scores[metric] = None
        missing: Set[str] = set()
        matched: Optional[Mapping[str, Any]] = None
        for rule in active:
            if str(rule.get("metric") or DEFAULT_METRIC) != metric:
                continue
            try:
                holds = evaluate_condition(rule.get("condition"), inputs)
            except RuleError:
                # A rule that cannot be read is passed over, never guessed at.
                extra.setdefault("unreadable_rules", []).append(rule.get("position"))
                continue
            if holds is True:
                score = int(rule.get("score") or 0)
                if 1 <= score <= 6:
                    matched = rule
                    break
            elif holds is None:
                missing |= _unknown_names(rule.get("condition"), inputs)
        parts: List[str] = []
        if matched is not None and (not missing or int(matched.get("score")) > LOWEST_SCORE):
            scores[metric] = int(matched.get("score"))
            parts.append(render_explanation(matched.get("explanation"), inputs))
            extra.setdefault("matched", {})[metric] = matched.get("position")
            if missing:
                parts.append(NOT_RECORDED.format(names=_named(missing, labels)))
                parts.append(COULD_BE_HIGHER)
        elif matched is not None:
            parts.append(NOTHING_FOUND_SO_FAR)
            parts.append(NOT_RECORDED.format(names=_named(missing, labels)))
        else:
            parts.append(NO_RULE_MATCHED)
            if missing:
                parts.append(NOT_RECORDED.format(names=_named(missing, labels)))
        if missing:
            extra.setdefault("incomplete", {})[metric] = sorted(missing)
        explanations[metric] = " ".join(part for part in parts + notes if part)
    return finalize(scores, {}, explanations, extra=extra)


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


def replay_rules(area: str, option: str, version: Any, inputs: Optional[Mapping[str, Any]]) -> Optional[OptionScore]:
    """Score ``inputs`` by the rules as they stood at ``version``; ``None`` when that version is not kept.

    ``version`` is a stored ``rule_version`` (``rules-3``) or its number.
    The shipped rules answer for ``rules-default``.
    """

    from ghostwriter.rolodex.models import ScoringRuleRevision
    from ghostwriter.rolodex.scoring import registry

    definition = registry.get_definition(area, option)
    labels = definition.input_names if definition is not None else None
    label = str(version)
    if label == DEFAULT_RULES_VERSION:
        return score_from_rules(inputs, default_rules().get((area, option), []), label, labels)
    try:
        number = int(label.rsplit("-", 1)[-1])
    except ValueError:
        return None
    revision = ScoringRuleRevision.objects.filter(area=area, option=option, version=number).first()
    if revision is None:
        return None
    return score_from_rules(inputs, _snapshot_rules(revision.rules), version_label(number), labels)
