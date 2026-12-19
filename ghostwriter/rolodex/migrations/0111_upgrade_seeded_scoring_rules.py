"""Bring the seeded scoring rules to their second version (review finding CW-C02).

The first seed (``0110``) carried explanations that said more than their
rule shows: "12 unique Medium findings and no High" on a rule that only
reads the Medium count. A rule can hold while the rule above it could not
be decided, so the High count may not be known at all. The second version
words each explanation from its own rule's condition; the scorer adds what
was not recorded.

Only an option whose rules are still exactly the first seed is changed: it
has one recorded version and its rules equal the frozen copy of that seed.
Its rules become version 2 and a copy is kept, as for any other change.
An option an administrator has edited, added to, emptied or imported over
is left exactly as it is. Nothing is rescored here and no mode is set.
"""

from django.db import migrations
from django.db.models import Max

from ghostwriter.rolodex.migrations._ca_part_c_rules import SCORING_RULES as FIRST_SEED
from ghostwriter.rolodex.migrations._ca_part_c_rules_v2 import SCORING_RULES as SECOND_SEED

METRIC = "score"


def _as_rows(rules):
    return [
        (METRIC, position, condition, int(score), explanation, True)
        for position, (condition, score, explanation) in enumerate(rules, start=1)
    ]


def upgrade_seeded_rules(apps, schema_editor):
    rule_model = apps.get_model("rolodex", "ScoringRule")
    revision_model = apps.get_model("rolodex", "ScoringRuleRevision")
    first = {(area, option): rules for area, option, rules in FIRST_SEED}

    for area, option, rules in SECOND_SEED:
        seeded = first.get((area, option))
        if seeded is None or tuple(seeded) == tuple(rules):
            continue
        revisions = revision_model.objects.filter(area=area, option=option)
        if revisions.count() != 1 or revisions.aggregate(top=Max("version"))["top"] != 1:
            continue
        stored = [
            (row.metric, row.position, row.condition, int(row.score), row.explanation, bool(row.active))
            for row in rule_model.objects.filter(area=area, option=option).order_by("metric", "position", "pk")
        ]
        if stored != _as_rows(seeded):
            continue
        rule_model.objects.filter(area=area, option=option).delete()
        snapshot = []
        for metric, position, condition, score, explanation, active in _as_rows(rules):
            rule_model.objects.create(
                area=area,
                option=option,
                metric=metric,
                position=position,
                condition=condition,
                score=score,
                explanation=explanation,
                active=active,
                version=2,
            )
            snapshot.append(
                {
                    "metric": metric,
                    "position": position,
                    "condition": condition,
                    "score": score,
                    "explanation": explanation,
                    "active": active,
                }
            )
        revision_model.objects.create(area=area, option=option, version=2, rules=snapshot)


class Migration(migrations.Migration):
    dependencies = [
        ("rolodex", "0110_seed_scoring_rules"),
    ]

    operations = [
        migrations.RunPython(upgrade_seeded_rules, migrations.RunPython.noop),
    ]
