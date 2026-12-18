from django.conf import settings
from django.db import migrations, models
import django.db.models.deletion


class Migration(migrations.Migration):
    dependencies = [
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
        ("rolodex", "0107_ca_part_b_cap_mappings"),
    ]

    operations = [
        migrations.CreateModel(
            name="ScoringRule",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                (
                    "area",
                    models.CharField(
                        help_text="The area of the option, such as external.", max_length=32, verbose_name="Area"
                    ),
                ),
                (
                    "option",
                    models.CharField(
                        help_text="The option the rule scores, such as osint.", max_length=64, verbose_name="Option"
                    ),
                ),
                (
                    "metric",
                    models.CharField(
                        default="score",
                        help_text="The metric the rule scores. An option with one list of rules uses score.",
                        max_length=64,
                        verbose_name="Metric",
                    ),
                ),
                (
                    "position",
                    models.PositiveIntegerField(
                        default=1,
                        help_text="Rules are read in this order; the first that holds gives the score.",
                        verbose_name="Position",
                    ),
                ),
                (
                    "condition",
                    models.TextField(
                        help_text=(
                            "When the rule applies, such as unique_high > 0. "
                            "Use true for a rule that always applies."
                        ),
                        verbose_name="Condition",
                    ),
                ),
                (
                    "score",
                    models.PositiveSmallIntegerField(
                        help_text="The score the rule gives, from 1 to 6.", verbose_name="Score"
                    ),
                ),
                (
                    "explanation",
                    models.TextField(
                        blank=True,
                        default="",
                        help_text=(
                            "Shown beside the score. A name in braces, such as {unique_high}, "
                            "is replaced by its value."
                        ),
                        verbose_name="Explanation",
                    ),
                ),
                (
                    "active",
                    models.BooleanField(
                        default=True, help_text="A rule that is not active is passed over.", verbose_name="Active"
                    ),
                ),
                (
                    "version",
                    models.PositiveIntegerField(
                        default=1,
                        editable=False,
                        help_text=(
                            "The version of the option's rules this rule was last saved in. Set by the server."
                        ),
                        verbose_name="Version",
                    ),
                ),
            ],
            options={
                "verbose_name": "Scoring rule",
                "verbose_name_plural": "Scoring rules",
                "ordering": ["area", "option", "metric", "position"],
            },
        ),
        migrations.CreateModel(
            name="ScoringRuleRevision",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("area", models.CharField(max_length=32, verbose_name="Area")),
                ("option", models.CharField(max_length=64, verbose_name="Option")),
                ("version", models.PositiveIntegerField(verbose_name="Version")),
                (
                    "rules",
                    models.JSONField(
                        default=list, help_text="The option's rules at this version.", verbose_name="Rules"
                    ),
                ),
                ("changed_at", models.DateTimeField(auto_now_add=True, verbose_name="Changed")),
                (
                    "changed_by",
                    models.ForeignKey(
                        blank=True,
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        related_name="+",
                        to=settings.AUTH_USER_MODEL,
                    ),
                ),
            ],
            options={
                "verbose_name": "Scoring rule revision",
                "verbose_name_plural": "Scoring rule revisions",
                "ordering": ["area", "option", "-version"],
            },
        ),
        migrations.CreateModel(
            name="OptionScoringMode",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("area", models.CharField(max_length=32, verbose_name="Area")),
                ("option", models.CharField(max_length=64, verbose_name="Option")),
                (
                    "mode",
                    models.CharField(
                        choices=[
                            ("advisory", "Advisory: shown beside the score the analyst types"),
                            ("prefill", "Pre-fill: the computed score is the option's score"),
                        ],
                        default="advisory",
                        max_length=16,
                        verbose_name="Mode",
                    ),
                ),
            ],
            options={
                "verbose_name": "Option scoring mode",
                "verbose_name_plural": "Option scoring modes",
                "ordering": ["area", "option"],
            },
        ),
        migrations.AddConstraint(
            model_name="scoringrule",
            constraint=models.UniqueConstraint(
                fields=("area", "option", "metric", "position"), name="unique_scoring_rule_position"
            ),
        ),
        migrations.AddConstraint(
            model_name="scoringrule",
            constraint=models.CheckConstraint(
                check=models.Q(("score__gte", 1), ("score__lte", 6)), name="scoring_rule_score_1_to_6"
            ),
        ),
        migrations.AddConstraint(
            model_name="scoringrulerevision",
            constraint=models.UniqueConstraint(
                fields=("area", "option", "version"), name="unique_scoring_rule_revision"
            ),
        ),
        migrations.AddConstraint(
            model_name="optionscoringmode",
            constraint=models.UniqueConstraint(fields=("area", "option"), name="unique_option_scoring_mode"),
        ),
    ]
