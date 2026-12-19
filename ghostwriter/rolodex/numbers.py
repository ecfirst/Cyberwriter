"""Reading a stored or typed value as a number, without guessing.

A workbook value can come from a card, from an uploaded file or from an
imported workbook, so it can be anything JSON can hold. The readers here
never raise and never turn something that is not a number into one:

* :func:`whole_number` reads a count. It gives ``None`` for anything that
  is not a whole number from 0 up to :data:`MAX_COUNT`: a fraction is not
  cut down to a whole number, and infinity, "not a number" and a figure too
  large to mean anything are not counts.
* :func:`finite_number` reads a measure that may have a fraction (an
  average, a percentage).
* :func:`safe_int` is for older code that has always read a blank as 0 and
  cut a fraction off. It keeps doing that, and no longer fails on a value
  with no whole-number form.

``None`` from a reader means "not known". Whoever asked must leave the
value out: it is never a 0.
"""

from __future__ import annotations

import math
import re
from decimal import Decimal
from typing import Any, Iterable, List, Mapping, Optional, Tuple

# Larger than any count a project could hold. A figure past it is a mistake.
MAX_COUNT = 10**12
MAX_NUMBER = 1e15

# 12, 12.0, 1,234 and 1,234.00; a sign is allowed only as a plus.
_WHOLE_TEXT = re.compile(r"^\+?(\d{1,15}|\d{1,3}(,\d{3}){1,4})(\.0+)?$")
_NUMBER_TEXT = re.compile(r"^[+-]?(\d{1,15}|\d{1,3}(,\d{3}){1,4})?(\.\d{1,12})?$")


def _is_blank(value: Any) -> bool:
    return value is None or (isinstance(value, str) and not value.strip())


def whole_number_problem(value: Any) -> Optional[str]:
    """Return why ``value`` is not a count, or ``None`` when it is one or is blank."""

    if _is_blank(value):
        return None
    if isinstance(value, bool):
        return "a yes or no is not a number"
    if isinstance(value, int):
        if value < 0:
            return "a count cannot be negative"
        return "the number is too large" if value > MAX_COUNT else None
    if isinstance(value, Decimal):
        if not value.is_finite():
            return "the number is not finite"
        if value < 0:
            return "a count cannot be negative"
        if value != value.to_integral_value():
            return "a count must be a whole number"
        return "the number is too large" if value > MAX_COUNT else None
    if isinstance(value, float):
        if not math.isfinite(value):
            return "the number is not finite"
        if value < 0:
            return "a count cannot be negative"
        if value != math.floor(value):
            return "a count must be a whole number"
        return "the number is too large" if value > MAX_COUNT else None
    if isinstance(value, str):
        text = value.strip()
        if _WHOLE_TEXT.match(text):
            digits = text.lstrip("+").split(".")[0].replace(",", "")
            return "the number is too large" if int(digits) > MAX_COUNT else None
        if _NUMBER_TEXT.match(text) and any(character.isdigit() for character in text):
            if text.startswith("-") and float(text.replace(",", "")) != 0:
                return "a count cannot be negative"
            return "a count must be a whole number"
        return "this is not a number"
    return "this is not a number"


def whole_number(value: Any) -> Optional[int]:
    """Return ``value`` as a count, or ``None`` when it is blank or is not a count."""

    if _is_blank(value) or whole_number_problem(value) is not None:
        return None
    if isinstance(value, str):
        return int(value.strip().lstrip("+").split(".")[0].replace(",", ""))
    return int(value)


def whole_number_between(value: Any, minimum: Optional[float] = 0, maximum: Optional[float] = None) -> Optional[int]:
    """Return ``value`` as a whole number within ``minimum`` and ``maximum``, or ``None``.

    Read exactly, as :func:`whole_number` reads a count: text is never
    passed through a binary fraction first, where ``999999999999.00001``
    would round to a whole number and be taken for one. ``minimum`` may be
    below zero for a field that allows it; nothing past
    :data:`MAX_COUNT` either way is taken.
    """

    if _is_blank(value) or isinstance(value, bool):
        return None
    negative = False
    if isinstance(value, str):
        text = value.strip()
        if text.startswith("-"):
            negative, value = True, text[1:]
    elif isinstance(value, (int, float, Decimal)):
        try:
            if value < 0:
                negative, value = True, -value
        except (TypeError, ArithmeticError):
            return None
    number = whole_number(value)
    if number is None:
        return None
    number = -number if negative else number
    if minimum is not None and number < minimum:
        return None
    if maximum is not None and number > maximum:
        return None
    return number


def finite_number(value: Any, minimum: Optional[float] = None, maximum: Optional[float] = None) -> Optional[float]:
    """Return ``value`` as a number that may have a fraction, or ``None``.

    ``None`` for a blank, a yes or no, text that is not a plain number,
    infinity, "not a number", and anything outside ``minimum`` and
    ``maximum`` (or past :data:`MAX_NUMBER` either way).
    """

    if _is_blank(value) or isinstance(value, bool):
        return None
    number: Optional[float] = None
    if isinstance(value, int):
        number = float(value) if abs(value) <= MAX_NUMBER else None
    elif isinstance(value, Decimal):
        number = float(value) if value.is_finite() and abs(value) <= Decimal(MAX_NUMBER) else None
    elif isinstance(value, float):
        number = value if math.isfinite(value) else None
    elif isinstance(value, str):
        text = value.strip()
        if _NUMBER_TEXT.match(text) and any(character.isdigit() for character in text):
            number = float(text.replace(",", ""))
    if number is None or not math.isfinite(number) or abs(number) > MAX_NUMBER:
        return None
    if minimum is not None and number < minimum:
        return None
    if maximum is not None and number > maximum:
        return None
    return number


def safe_int(value: Any, default: int = 0) -> int:
    """Return ``value`` as a whole number the way older code always has, without ever failing.

    A blank, a yes or no and text that is not a number give ``default``; a
    fraction is cut off. Infinity, "not a number" and a figure too large to
    be a count give ``default`` too, where they used to raise.
    """

    if _is_blank(value) or isinstance(value, bool):
        return default
    try:
        if isinstance(value, int):
            number = value
        elif isinstance(value, (float, Decimal)):
            if not math.isfinite(value):
                return default
            number = int(value)
        else:
            parsed = float(str(value).strip())
            if not math.isfinite(parsed):
                return default
            number = int(parsed)
    except (TypeError, ValueError, OverflowError, ArithmeticError):
        return default
    return number if abs(number) <= MAX_COUNT else default


def share(part: Optional[int], whole: Optional[int]) -> Optional[float]:
    """Return ``part`` as a percentage of ``whole``, to one decimal.

    ``None`` when either is missing, when ``whole`` is not above zero, and
    when ``part`` is more than ``whole``: the two then do not describe the
    same thing, and a share worked out from them would be a guess.
    """

    if part is None or whole is None or whole <= 0 or part < 0 or part > whole:
        return None
    return round(part / float(whole) * 100, 1)


def invalid_numbers(
    data: Any, count_keys: Iterable[str], *, limit: int = 20, _path: str = ""
) -> List[Tuple[str, str]]:
    """Return ``(path, problem)`` for each number in ``data`` that cannot be used.

    Looked at everywhere: a number that is not finite or is too large to
    mean anything (JSON can hold ``1e999``). Looked at under the keys in
    ``count_keys``: anything that is not a count, text included. Text under
    any other key is left alone, since it may be a name.
    """

    keys = count_keys if isinstance(count_keys, (set, frozenset)) else set(count_keys)
    found: List[Tuple[str, str]] = []

    def walk(value: Any, path: str, is_count: bool) -> None:
        if len(found) >= limit:
            return
        if isinstance(value, Mapping):
            for key, item in value.items():
                walk(item, f"{path}.{key}" if path else str(key), str(key) in keys)
            return
        if isinstance(value, (list, tuple)):
            for index, item in enumerate(value):
                walk(item, f"{path}[{index}]", False)
            return
        if value is None or (isinstance(value, bool) and not is_count):
            return
        if is_count:
            problem = whole_number_problem(value)
            if problem:
                found.append((path, problem))
            return
        if isinstance(value, float) and not math.isfinite(value):
            found.append((path, "the number is not finite"))
        elif isinstance(value, (int, float)) and abs(value) > MAX_NUMBER:
            found.append((path, "the number is too large"))

    walk(data, _path, False)
    return found
