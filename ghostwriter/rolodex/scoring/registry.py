"""The scoping options whose data Cyberwriter reads from uploaded evidence.

Each module named in ``_DEFINITION_MODULES`` exports ``DEFINITIONS``, a tuple
of :class:`~ghostwriter.rolodex.scoring.types.OptionDefinition`. The order
here is the order their values are derived and scored in.
"""

from __future__ import annotations

from collections import OrderedDict
from importlib import import_module
from typing import Dict, Iterable, List, Optional, Tuple

from ghostwriter.rolodex.scoring.types import OptionDefinition, ScoreFunction, UploadSpec

# Data-only options first, then the scored ones. Virtualization & Backup comes
# before anything that reads what its vSphere review found.
_DEFINITION_MODULES: Tuple[str, ...] = (
    "benchmarks",
    "typed_fields",
    "wireless_extra",
    "internal_scan",
    "endpoint_cloud",
    "database",
    "virt_backup",
    "shares",
    "entra_identity",
    "attack_paths",
    "ad_hygiene",
    # Last: it gives the options above their rule inputs.
    "rule_inputs",
)

OPTION_DEFINITIONS: "OrderedDict[Tuple[str, str], OptionDefinition]" = OrderedDict()
# The options scored in code: (area, option) -> scorer.
OPTION_SCORERS: Dict[Tuple[str, str], ScoreFunction] = {}


def register(definition: OptionDefinition) -> None:
    key = (definition.area, definition.option)
    OPTION_DEFINITIONS[key] = definition
    if definition.score is not None:
        OPTION_SCORERS[key] = definition.score
    else:
        OPTION_SCORERS.pop(key, None)


def unregister(area: str, option: str) -> None:
    OPTION_DEFINITIONS.pop((area, option), None)
    OPTION_SCORERS.pop((area, option), None)


def _load() -> None:
    for module_name in _DEFINITION_MODULES:
        module = import_module(f"ghostwriter.rolodex.scoring.{module_name}")
        for definition in getattr(module, "DEFINITIONS", ()):
            register(definition)


_load()


def all_definitions() -> List[OptionDefinition]:
    return list(OPTION_DEFINITIONS.values())


def get_definition(area: str, option: str) -> Optional[OptionDefinition]:
    return OPTION_DEFINITIONS.get((area, option))


def definition_by_id(option_id: str) -> Optional[OptionDefinition]:
    area, _, option = str(option_id or "").partition(".")
    return OPTION_DEFINITIONS.get((area, option))


def definitions_for_workbook_key(workbook_key: str) -> List[OptionDefinition]:
    return [definition for definition in OPTION_DEFINITIONS.values() if definition.workbook_key == workbook_key]


def upload_spec(definition: OptionDefinition, upload_key: str) -> Optional[UploadSpec]:
    for spec in definition.uploads:
        if spec.key == upload_key:
            return spec
    return None


def analyst_only_uploads() -> List[Tuple[str, UploadSpec]]:
    """Return ``(option_id, spec)`` for every upload that is the analyst's working evidence (``client_export`` off).

    Its rows and its record are kept on the project for the analyst and
    never reach a report or the client (review CW-CC-01).
    """

    return [
        (definition.option_id, spec)
        for definition in OPTION_DEFINITIONS.values()
        for spec in definition.uploads
        if not spec.client_export
    ]


def upload_artifact_keys(definitions: Optional[Iterable[OptionDefinition]] = None) -> List[str]:
    """Return the ``data_artifacts`` keys that hold uploaded rows."""

    keys: List[str] = []
    for definition in definitions if definitions is not None else OPTION_DEFINITIONS.values():
        for spec in definition.uploads:
            if spec.artifact_key not in keys:
                keys.append(spec.artifact_key)
    return keys
