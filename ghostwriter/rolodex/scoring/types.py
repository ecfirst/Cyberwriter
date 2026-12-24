"""Shared types for option scorers, their uploads and their cards."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple


@dataclass
class OptionScore:
    """The result of scoring one scoping option.

    ``metric_scores`` maps each metric to 1..6, or to ``None`` when the metric
    was not assessed. A metric that was not assessed never counts as a 1: it
    is left out of ``aggregate``. ``not_scored`` lists metrics that hold
    information only.
    """

    metric_scores: Dict[str, Optional[int]] = field(default_factory=dict)
    not_assessed: List[str] = field(default_factory=list)
    not_scored: List[str] = field(default_factory=list)
    aggregate: Optional[float] = None
    explanations: Dict[str, str] = field(default_factory=dict)
    source: str = "computed"
    extra: Dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class CellRule:
    """What one column of an uploaded file may hold.

    A file with a cell that breaks its column's rule is refused whole, so a
    value the scorer would not understand is never read as "nothing found".

    ``kind`` is one of:

    ``"choice"``  one of ``choices``, compared lower-cased with the spaces taken out
    ``"count"``   a whole number, zero or more
    ``"number"``  a finite number, zero or more
    ``"date"``    an ISO date or date and time
    ``"text"``    anything (use with ``required``)

    A blank cell is accepted unless ``required`` is set. A blank is never a
    "No": the scorer treats it as unknown.
    """

    kind: str = "text"
    choices: Tuple[str, ...] = ()
    required: bool = False


@dataclass(frozen=True)
class UploadSpec:
    """One file an option's card accepts.

    ``required_headers`` and ``optional_headers`` are the column names as the
    tool writes them. They are matched trimmed and without regard to case. A
    file with a required column missing is rejected, and so is one that names
    a listed column twice or has a row with more or fewer cells than the
    header. Columns not listed are dropped, so nothing the report does not
    need is stored.

    ``cell_rules`` maps a listed column to the :class:`CellRule` its cells
    must meet. ``free_text_headers`` names the columns that hold prose
    (details, notes, error text): an over-long cell there is cut to the cell
    limit, where in any other column it is refused. Free text is never shown
    to a client as it stands. ``exact_headers`` names the columns that hold
    an identity two files are joined on (a wireless network's name): their
    cells are stored as written, so two names that differ only by a space
    stay two names.

    ``artifact_key`` is the ``Project.data_artifacts`` key the rows are kept
    under; with ``artifact_subkey`` the rows sit one level down. ``scope``
    names what one file covers when a project has several (``"site"``,
    ``"tenant"`` or ``"facility"``); the rows are then kept per scope value.

    ``client_export`` says whether the file's rows go to the client in the
    option's supplemental workbook (less its free text). A file that is the
    analyst's working evidence sets it ``False``.

    ``row_rule`` checks a row whose cells passed their own rules as a whole
    (two columns that must agree): it returns ``None`` for a sound row, or
    what is wrong in words that repeat no cell, and the file is refused.
    """

    key: str
    label: str
    artifact_key: str
    required_headers: Tuple[str, ...] = ()
    optional_headers: Tuple[str, ...] = ()
    artifact_subkey: Optional[str] = None
    file_hint: str = ""
    fmt: str = "delimited"  # "delimited", "quoted-tsv" or "text"
    scope: Optional[str] = None
    required: bool = False
    comprehensive_only: bool = False
    flag: Optional[str] = None
    skip_line_prefixes: Tuple[str, ...] = ()
    help_text: str = ""
    # Left out of the hash so a spec can still be a dictionary key.
    cell_rules: Mapping[str, CellRule] = field(default_factory=dict, hash=False)
    free_text_headers: Tuple[str, ...] = ()
    # Columns whose cell is an identity and is kept exactly as written,
    # spaces at either end included. Every other cell is trimmed.
    exact_headers: Tuple[str, ...] = ()
    client_export: bool = True
    row_rule: Optional[Callable[[Mapping[str, str]], Optional[str]]] = field(default=None, hash=False)


# (workbook_area, artifacts, context) -> values to merge into the workbook area
DeriveFunction = Callable[[Dict[str, Any], Mapping[str, Any], Mapping[str, Any]], Dict[str, Any]]
# (workbook_area, artifacts, context) -> OptionScore
ScoreFunction = Callable[[Mapping[str, Any], Mapping[str, Any], Mapping[str, Any]], OptionScore]
# (workbook_area, artifacts, context) -> the named values an option's rules may read,
# or None when there is nothing to assess
InputsFunction = Callable[
    [Mapping[str, Any], Mapping[str, Any], Mapping[str, Any]], Optional[Dict[str, Any]]
]
# (workbook_area, option_score, artifacts, context) -> issue texts to raise, in order
CapFunction = Callable[
    [Mapping[str, Any], Optional[OptionScore], Mapping[str, Any], Mapping[str, Any]], List[str]
]


@dataclass(frozen=True)
class OptionDefinition:
    """Everything Cyberwriter knows about the data behind one scoping option.

    ``workbook_key`` is the ``Project.workbook_data`` key holding the option's
    values. ``derive`` turns uploaded rows into those values on every rebuild.
    ``late_derive`` does the same once the rest of the rebuild has filled the
    workbook, for values that depend on what the scan uploads produce.
    ``score`` is set only for an option whose score is worked out in code.
    ``cap`` returns the issue texts to raise; their recommendation and score
    come from the general CAP mappings, with ``cap_defaults`` as the fallback
    (issue text -> ``{"recommendation", "score", "short_action"}``).
    ``card`` is the card's layout: see :mod:`ghostwriter.rolodex.option_cards`.

    An option whose score comes from the rule table has ``inputs`` in place
    of ``score``: a function that returns the named values its rules read
    (``None`` when there is nothing to assess), with ``input_names`` giving
    each name a rule may use and what it means. See
    :mod:`ghostwriter.rolodex.scoring.rules`.

    ``default_mode`` says what the computed score does until an
    administrator decides otherwise: ``"prefill"`` makes it the option's
    score, ``"advisory"`` shows it beside the score the analyst types.
    ``version`` names the code a code-scored option was scored by; a
    rule-scored option's version is its rule table's. ``risk_words`` is
    cleared for an option that writes its own risk words, so the rebuild
    does not write one per metric as well.

    ``export_name`` names the option's supplemental workbook where that
    differs from ``label``, which is what the card shows. A report's
    appendix names the file, so the two are kept apart.

    ``adapt_stored`` brings the option's stored area, written before the
    card's fields took their present shape, into that shape without
    changing what is stored: the page shows its result, and a save of the
    card is checked against it (``option_cards.normalize_card_payload``).

    ``read_values`` works out again, on every read of the stored values
    (the page, the workbook's answers), values a rebuild worked out from the
    files, where one stored by earlier rules must not be shown as current
    (review CW-CC-06-R1). It is given the area, the stored artifacts and the
    scoring context, and returns the keys it replaces. Nothing stored is
    changed.
    """

    area: str
    option: str
    workbook_key: str
    label: str
    uploads: Tuple[UploadSpec, ...] = ()
    card: Mapping[str, Any] = field(default_factory=dict)
    metric_keys: Tuple[str, ...] = ()
    metric_labels: Mapping[str, str] = field(default_factory=dict)
    derive: Optional[DeriveFunction] = None
    late_derive: Optional[DeriveFunction] = None
    score: Optional[ScoreFunction] = None
    cap: Optional[CapFunction] = None
    cap_section: Optional[str] = None
    cap_defaults: Mapping[str, Mapping[str, Any]] = field(default_factory=dict)
    response_key: Optional[str] = None
    inputs: Optional[InputsFunction] = None
    input_names: Mapping[str, str] = field(default_factory=dict)
    # What each name holds: "number", "yes_no" or "text" (scoring/rules.py).
    # A rule that compares two kinds is refused when it is saved.
    input_kinds: Mapping[str, str] = field(default_factory=dict)
    default_mode: str = "prefill"
    version: str = "code-1"
    risk_words: bool = True
    export_name: str = ""
    adapt_stored: Optional[Callable[[Any], Dict[str, Any]]] = field(default=None, hash=False, compare=False)
    read_values: Optional[DeriveFunction] = field(default=None, hash=False, compare=False)

    @property
    def option_id(self) -> str:
        return f"{self.area}.{self.option}"

    @property
    def export_label(self) -> str:
        """The name of the option's supplemental workbook, without the client or the extension."""

        return self.export_name or self.label

    @property
    def has_scorer(self) -> bool:
        """Whether a score is worked out for this option, in code or from the rule table."""

        return self.score is not None or self.inputs is not None

    @property
    def rule_scored(self) -> bool:
        return self.score is None and self.inputs is not None
