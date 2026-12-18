"""Account hygiene matrices (CA model spec, section 9.1) and the 45-day inactive rule.

Each Active Directory threshold gains a weight and its bands. Two
thresholds change, two are added, and the wording that goes with them is
seeded:

* Domain Admins is an absolute count of 2, replacing 0.5% of enabled accounts.
* Disabled accounts need to pass 25% of all accounts (the lowest enabled
  ratio moves from 0.9 to 0.75). A ratio an administrator had already
  changed is left as they set it.
* Old passwords (5% of enabled accounts) and the domain functional level
  (2016) are new.

A threshold value an administrator set is kept, and its first band is moved
to match it. Projects are not rebuilt here: each picks the thresholds up
the next time its data is rebuilt.
"""

from django.db import migrations, models

# key: (label, issue text, threshold type, value, weight, bands)
THRESHOLDS = {
    "ent_admin_absolute": (
        "Enterprise Admins absolute threshold",
        "Number of Enterprise Admins",
        "absolute",
        1,
        0.21,
        [[1, 1], [2, 3], [3, 4], [5, 5], [None, 6]],
    ),
    "domain_admin_absolute": (
        "Domain Admins absolute threshold",
        "Number of Domain Admins",
        "absolute",
        2,
        0.21,
        [[2, 1], [4, 2], [6, 3], [9, 4], [19, 5], [None, 6]],
    ),
    "generic_logins_pct": (
        "Generic logins percentage of enabled accounts",
        "Number of Systems with Logged in Generic Accounts",
        "percent_of_enabled",
        0.05,
        0.13,
        [[0.05, 1], [0.10, 3], [0.20, 4], [None, 5]],
    ),
    "generic_accounts_pct": (
        "Generic accounts percentage of enabled accounts",
        "Number of 'Generic Accounts'",
        "percent_of_enabled",
        0.05,
        0.11,
        [[0.05, 1], [0.10, 2], [0.15, 3], [0.25, 4], [None, 5]],
    ),
    "exp_passwords_pct": (
        "Expired passwords percentage of enabled accounts",
        "Accounts with Expired Passwords",
        "percent_of_enabled",
        0.05,
        0.10,
        [[0.05, 1], [0.10, 2], [0.25, 3], [None, 4]],
    ),
    "passwords_never_exp_pct": (
        "Passwords that never expire percentage of enabled accounts",
        "Accounts with Passwords that Never Expire",
        "percent_of_enabled",
        0.05,
        0.08,
        [[0.05, 1], [0.15, 2], [0.30, 3], [None, 4]],
    ),
    "old_passwords_pct": (
        "Old passwords percentage of enabled accounts",
        "Accounts with Old Passwords",
        "percent_of_enabled",
        0.05,
        0.05,
        [[0.05, 1], [0.15, 2], [0.30, 3], [None, 4]],
    ),
    "inactive_accounts_pct": (
        "Inactive accounts percentage of enabled accounts",
        "Potentially Inactive Accounts",
        "percent_of_enabled",
        0.05,
        0.05,
        [[0.05, 1], [0.10, 2], [0.25, 3], [None, 4]],
    ),
    "functional_level_min": (
        "Lowest acceptable domain functional level",
        "Domain Functional Level",
        "level",
        2016,
        0.04,
        [[2016, 1], [2012.5, 2], [2012, 3], [2008, 4], [None, 5]],
    ),
    "min_enabled_ratio": (
        "Minimum enabled account ratio",
        "Number of Disabled Accounts",
        "min_ratio",
        0.75,
        0.02,
        [[0.25, 1], [0.50, 2], [None, 3]],
    ),
}

OLD_MIN_ENABLED_RATIO = 0.9
RETIRED_KEYS = ("domain_admin_pct",)

KEY_CHOICES = [(key, values[0]) for key, values in THRESHOLDS.items()]
TYPE_CHOICES = [
    ("percent_of_enabled", "Percent of enabled accounts"),
    ("min_ratio", "Minimum ratio"),
    ("absolute", "Absolute count"),
    ("level", "Domain functional level"),
]

# issue text: (recommendation, score, short action for the Express report)
NEW_CAP_ROWS = {
    "Domain Functional Level": (
        "Raise the domain functional level to Windows Server 2016 or later, once every domain controller runs "
        "a version of Windows Server that supports it.",
        4,
        "Raise the domain functional level to Windows Server 2016 or later once every domain controller "
        "supports it.",
    ),
    "Accounts with Old Passwords": (
        "Review the accounts whose password has not been changed for a long time. Change the password of each "
        "account still in use, service accounts included, and disable or delete the accounts no longer "
        "needed.\r(Account Management policy & procedures)",
        5,
        "Change the passwords of accounts with old passwords that are still in use, and disable or delete "
        "the accounts no longer needed.",
    ),
}

INACTIVE_ISSUE = "Potentially Inactive Accounts"
OLD_INACTIVE_TEXT = (
    "Review the potentially inactive accounts and disable or delete those no longer needed. Additionally, it "
    "should be recorded why valid account users have not logged into the domain in a timely fashion."
    "\r(Account Management policy & procedures)"
)
# Confirmed by Ben, 2026-12-11. The number is filled from the domain's
# ``inactive_days`` when the action plan is built.
NEW_INACTIVE_TEXT = (
    "Review the potentially inactive accounts (no logon in more than {inactive_days} days) and disable or delete "
    "those no longer needed, in line with CIS Controls 5.3. Additionally, it should be recorded why valid account "
    "users have not logged into the domain in a timely fashion.\r(Account Management policy & procedures)"
)


def _first_limit(threshold_type, value):
    return round(1 - float(value), 6) if threshold_type == "min_ratio" else float(value)


def _bands_for_value(threshold_type, value, default_bands):
    """The default bands with the first limit moved to a value an administrator set."""

    expected = _first_limit(threshold_type, value)
    bands = [list(pair) for pair in default_bands]
    bands[0][0] = expected
    kept = [bands[0]]
    for limit, score in bands[1:]:
        overtaken = limit is not None and (
            (limit >= expected) if threshold_type == "level" else (limit <= expected)
        )
        if not overtaken:
            kept.append([limit, score])
    return kept


def _same_text(left, right):
    return " ".join(str(left or "").split()) == " ".join(str(right or "").split())


def seed_hygiene_thresholds(apps, schema_editor):
    threshold_model = apps.get_model("rolodex", "ADThresholdMapping")
    cap_model = apps.get_model("rolodex", "GeneralCapMapping")

    threshold_model.objects.filter(key__in=RETIRED_KEYS).delete()
    for key, (label, issue, threshold_type, value, weight, bands) in THRESHOLDS.items():
        row = threshold_model.objects.filter(key=key).first()
        if row is None:
            threshold_model.objects.create(
                key=key,
                label=label,
                issue_text=issue,
                threshold_type=threshold_type,
                value=value,
                weight=weight,
                bands=bands,
            )
            continue
        if key == "min_enabled_ratio" and abs(float(row.value) - OLD_MIN_ENABLED_RATIO) < 1e-9:
            row.value = value
        row.threshold_type = threshold_type
        row.weight = weight
        row.bands = _bands_for_value(threshold_type, row.value, bands)
        row.save(update_fields=["value", "threshold_type", "weight", "bands"])

    for issue, (recommendation, score, short_action) in NEW_CAP_ROWS.items():
        mapping, created = cap_model.objects.get_or_create(
            issue_text=issue,
            defaults={"recommendation_text": recommendation, "score": score, "short_action": short_action},
        )
        if not created and not mapping.short_action:
            mapping.short_action = short_action
            mapping.save(update_fields=["short_action"])

    # The 45-day wording replaces the wording as it was seeded. Wording an
    # administrator has edited is left alone.
    inactive = cap_model.objects.filter(issue_text=INACTIVE_ISSUE).first()
    if inactive is not None and _same_text(inactive.recommendation_text, OLD_INACTIVE_TEXT):
        inactive.recommendation_text = NEW_INACTIVE_TEXT
        inactive.save(update_fields=["recommendation_text"])


class Migration(migrations.Migration):
    dependencies = [
        ("rolodex", "0108_scoring_rules"),
    ]

    operations = [
        migrations.AddField(
            model_name="adthresholdmapping",
            name="weight",
            field=models.FloatField(
                default=0.0,
                help_text=(
                    "The metric's share of a domain's account hygiene score. The ten weights add up to 1."
                ),
                verbose_name="Weight",
            ),
        ),
        migrations.AddField(
            model_name="adthresholdmapping",
            name="bands",
            field=models.JSONField(
                blank=True,
                default=list,
                help_text=(
                    "The metric's scale: a list of [limit, score] pairs in order, the last with no limit "
                    "(null). The first limit must match the threshold value. "
                    "Example: [[1, 1], [2, 3], [3, 4], [5, 5], [null, 6]]."
                ),
                verbose_name="Bands",
            ),
        ),
        migrations.AlterField(
            model_name="adthresholdmapping",
            name="key",
            field=models.CharField(
                choices=KEY_CHOICES,
                help_text="Identifier used by CAP generation logic.",
                max_length=64,
                unique=True,
                verbose_name="Threshold key",
            ),
        ),
        migrations.AlterField(
            model_name="adthresholdmapping",
            name="threshold_type",
            field=models.CharField(
                choices=TYPE_CHOICES,
                help_text="How the value should be applied (percentage, ratio, or absolute count).",
                max_length=32,
                verbose_name="Threshold type",
            ),
        ),
        migrations.AlterField(
            model_name="adthresholdmapping",
            name="value",
            field=models.FloatField(
                default=0.0,
                help_text=(
                    "Where the metric stops scoring 1; past it a CAP entry is raised. "
                    "Read according to the threshold type."
                ),
                verbose_name="Threshold value",
            ),
        ),
        migrations.RunPython(seed_hygiene_thresholds, migrations.RunPython.noop),
    ]
