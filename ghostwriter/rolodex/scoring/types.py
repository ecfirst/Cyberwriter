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
class UploadSpec:
    """One file an option's card accepts.

    ``required_headers`` and ``optional_headers`` are the column names as the
    tool writes them. They are matched trimmed and without regard to case. A
    file with a required column missing is rejected. Columns not listed are
    dropped, so nothing the report does not need is stored.

    ``artifact_key`` is the ``Project.data_artifacts`` key the rows are kept
    under; with ``artifact_subkey`` the rows sit one level down. ``scope``
    names what one file covers when a project has several (``"site"`` or
    ``"tenant"``); the rows are then kept per scope value.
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


# (workbook_area, artifacts, context) -> values to merge into the workbook area
DeriveFunction = Callable[[Dict[str, Any], Mapping[str, Any], Mapping[str, Any]], Dict[str, Any]]
# (workbook_area, artifacts, context) -> OptionScore
ScoreFunction = Callable[[Mapping[str, Any], Mapping[str, Any], Mapping[str, Any]], OptionScore]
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

    @property
    def option_id(self) -> str:
        return f"{self.area}.{self.option}"
