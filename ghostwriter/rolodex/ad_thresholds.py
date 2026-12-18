"""Shared constants for the configurable Active Directory thresholds.

Each threshold belongs to one account hygiene metric (CA model spec,
section 9.1). ``value`` is where the metric stops scoring 1: past it a CAP
entry is raised. ``bands`` carries the rest of the metric's scale and
``weight`` its share of a domain's score.

``bands`` is an ordered list of ``[limit, score]`` pairs; the last pair has
no limit (``None``) and catches everything else. How a limit is read
depends on ``threshold_type``:

``absolute``            the count itself, an upper limit
``percent_of_enabled``  the count as a share of enabled accounts, an upper limit
``min_ratio``           the share of all accounts that are disabled, an upper
                        limit. ``value`` is the lowest share that may be
                        enabled, so the first limit is ``1 - value``
``level``               the domain functional level, a lower limit: the first
                        pair whose limit the level reaches gives the score
"""

# The functional levels in order. A release between two Windows Server
# versions sits half way, so it compares correctly as a number.
FUNCTIONAL_LEVELS = (
    (2000.0, "2000"),
    (2003.0, "2003"),
    (2008.0, "2008"),
    (2008.5, "2008 R2"),
    (2012.0, "2012"),
    (2012.5, "2012 R2"),
    (2016.0, "2016"),
    (2025.0, "2025"),
)

# Default threshold definitions. Values are floats, read according to
# ``threshold_type``.
AD_THRESHOLD_DEFAULTS = {
    "ent_admin_absolute": {
        "label": "Enterprise Admins absolute threshold",
        "issue": "Number of Enterprise Admins",
        "threshold_type": "absolute",
        "value": 1,
        "weight": 0.21,
        "bands": [[1, 1], [2, 3], [3, 4], [5, 5], [None, 6]],
    },
    "domain_admin_absolute": {
        "label": "Domain Admins absolute threshold",
        "issue": "Number of Domain Admins",
        "threshold_type": "absolute",
        "value": 2,
        "weight": 0.21,
        "bands": [[2, 1], [4, 2], [6, 3], [9, 4], [19, 5], [None, 6]],
    },
    "generic_logins_pct": {
        "label": "Generic logins percentage of enabled accounts",
        "issue": "Number of Systems with Logged in Generic Accounts",
        "threshold_type": "percent_of_enabled",
        "value": 0.05,
        "weight": 0.13,
        "bands": [[0.05, 1], [0.10, 3], [0.20, 4], [None, 5]],
    },
    "generic_accounts_pct": {
        "label": "Generic accounts percentage of enabled accounts",
        "issue": "Number of 'Generic Accounts'",
        "threshold_type": "percent_of_enabled",
        "value": 0.05,
        "weight": 0.11,
        "bands": [[0.05, 1], [0.10, 2], [0.15, 3], [0.25, 4], [None, 5]],
    },
    "exp_passwords_pct": {
        "label": "Expired passwords percentage of enabled accounts",
        "issue": "Accounts with Expired Passwords",
        "threshold_type": "percent_of_enabled",
        "value": 0.05,
        "weight": 0.10,
        "bands": [[0.05, 1], [0.10, 2], [0.25, 3], [None, 4]],
    },
    "passwords_never_exp_pct": {
        "label": "Passwords that never expire percentage of enabled accounts",
        "issue": "Accounts with Passwords that Never Expire",
        "threshold_type": "percent_of_enabled",
        "value": 0.05,
        "weight": 0.08,
        "bands": [[0.05, 1], [0.15, 2], [0.30, 3], [None, 4]],
    },
    "old_passwords_pct": {
        "label": "Old passwords percentage of enabled accounts",
        "issue": "Accounts with Old Passwords",
        "threshold_type": "percent_of_enabled",
        "value": 0.05,
        "weight": 0.05,
        "bands": [[0.05, 1], [0.15, 2], [0.30, 3], [None, 4]],
    },
    "inactive_accounts_pct": {
        "label": "Inactive accounts percentage of enabled accounts",
        "issue": "Potentially Inactive Accounts",
        "threshold_type": "percent_of_enabled",
        "value": 0.05,
        "weight": 0.05,
        "bands": [[0.05, 1], [0.10, 2], [0.25, 3], [None, 4]],
    },
    "functional_level_min": {
        "label": "Lowest acceptable domain functional level",
        "issue": "Domain Functional Level",
        "threshold_type": "level",
        "value": 2016,
        "weight": 0.04,
        "bands": [[2016, 1], [2012.5, 2], [2012, 3], [2008, 4], [None, 5]],
    },
    "min_enabled_ratio": {
        "label": "Minimum enabled account ratio",
        "issue": "Number of Disabled Accounts",
        "threshold_type": "min_ratio",
        "value": 0.75,
        "weight": 0.02,
        "bands": [[0.25, 1], [0.50, 2], [None, 3]],
    },
}

AD_THRESHOLD_KEY_CHOICES = [(key, meta["label"]) for key, meta in AD_THRESHOLD_DEFAULTS.items()]

AD_THRESHOLD_TYPE_CHOICES = (
    ("percent_of_enabled", "Percent of enabled accounts"),
    ("min_ratio", "Minimum ratio"),
    ("absolute", "Absolute count"),
    ("level", "Domain functional level"),
)

# How many days without a logon make an account "potentially inactive".
# ``IAM_Audit.ps1`` counts at 45 days (CIS Controls 5.3); logs written before
# that change counted at 30.
INACTIVE_DAYS_DEFAULT = 45
INACTIVE_DAYS_ALLOWED = (30, 45)
# Replaced in the "Potentially Inactive Accounts" recommendation by the
# number of days the domain's counts were collected under.
INACTIVE_DAYS_PLACEHOLDER = "{inactive_days}"


def first_limit(threshold_type, value):
    """Return the limit the first band must carry for ``value`` to mean what it says."""

    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return round(1 - number, 6) if threshold_type == "min_ratio" else number


def check_bands(threshold_type, value, bands):
    """Return what is wrong with ``bands``, as sentences; empty when they can be used."""

    problems = []
    if not isinstance(bands, (list, tuple)) or not bands:
        return ["Bands must be a list of [limit, score] pairs."]
    limits = []
    for index, pair in enumerate(bands):
        if not isinstance(pair, (list, tuple)) or len(pair) != 2:
            return ["Each band must be a [limit, score] pair."]
        limit, score = pair
        last = index == len(bands) - 1
        if isinstance(score, bool) or not isinstance(score, int) or not 1 <= score <= 6:
            problems.append("Each band's score must be a whole number from 1 to 6.")
        if last:
            if limit is not None:
                problems.append("The last band must have no limit (null): it catches everything else.")
        elif isinstance(limit, bool) or not isinstance(limit, (int, float)):
            problems.append("Every band but the last needs a number as its limit.")
        else:
            limits.append(float(limit))
    if problems:
        return sorted(set(problems))
    descending = threshold_type == "level"
    ordered = sorted(limits, reverse=descending)
    if limits != ordered or len(set(limits)) != len(limits):
        problems.append(
            "Band limits must fall from one band to the next." if descending
            else "Band limits must rise from one band to the next."
        )
    expected = first_limit(threshold_type, value)
    if limits and expected is not None and abs(limits[0] - expected) > 1e-9:
        problems.append(
            f"The first band's limit must be {expected:g}, the threshold value"
            + (" taken from 1" if threshold_type == "min_ratio" else "")
            + ": it is where the CAP entry starts."
        )
    return problems


def bands_for_value(threshold_type, value, default_bands):
    """Return ``default_bands`` with the first limit moved to match a stored ``value``.

    Used when weights and bands are first given to a threshold whose value
    an administrator had already changed: the value stays theirs, and any
    later band the new first limit has overtaken is dropped.
    """

    expected = first_limit(threshold_type, value)
    bands = [list(pair) for pair in default_bands]
    if expected is None or not bands or bands[0][0] is None:
        return bands
    bands[0][0] = expected
    descending = threshold_type == "level"
    kept = [bands[0]]
    for limit, score in bands[1:]:
        if limit is not None and ((limit >= expected) if descending else (limit <= expected)):
            continue
        kept.append([limit, score])
    return kept
