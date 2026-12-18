"""Seed the starting scoring rules (CA model spec, section 9).

One rule list per option that is scored from the rule table, as version 1,
with a copy kept in the revisions so a score stored with that version can
be explained later. An option that already has rules, or whose rules have
been changed before (a recorded revision, even one that removed them all),
is left alone.

Nothing is rescored here and no option's mode is set: every one of these
options starts in advisory mode, where its computed score is shown beside
the score the analyst types.
"""

from django.db import migrations

from ghostwriter.rolodex.migrations._ca_part_c_rules import SCORING_RULES

METRIC = "score"


def seed_scoring_rules(apps, schema_editor):
    rule_model = apps.get_model("rolodex", "ScoringRule")
    revision_model = apps.get_model("rolodex", "ScoringRuleRevision")

    for area, option, rules in SCORING_RULES:
        if rule_model.objects.filter(area=area, option=option).exists():
            continue
        if revision_model.objects.filter(area=area, option=option).exists():
            continue
        snapshot = []
        for position, (condition, score, explanation) in enumerate(rules, start=1):
            rule_model.objects.create(
                area=area,
                option=option,
                metric=METRIC,
                position=position,
                condition=condition,
                score=score,
                explanation=explanation,
                active=True,
                version=1,
            )
            snapshot.append(
                {
                    "metric": METRIC,
                    "position": position,
                    "condition": condition,
                    "score": score,
                    "explanation": explanation,
                    "active": True,
                }
            )
        revision_model.objects.create(area=area, option=option, version=1, rules=snapshot)


class Migration(migrations.Migration):
    dependencies = [
        ("rolodex", "0109_ad_hygiene_thresholds"),
    ]

    operations = [
        migrations.RunPython(seed_scoring_rules, migrations.RunPython.noop),
    ]
