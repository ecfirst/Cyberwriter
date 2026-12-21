"""Seed the general CAP mappings for the deferred Active Directory checks.

Once a database holds any general CAP mapping, the action plan reads only
the database (``data_parsers.load_general_cap_map``), so an issue raised by
code must have its row. A row that already exists is left as it is, apart
from an empty short action, which is filled. Projects are not rebuilt here:
each picks the rows up the next time its data is rebuilt. Going back leaves
the rows: an assessor may have edited them since.
"""

from django.db import migrations

from ghostwriter.rolodex.migrations._ad_deferred_cap_rows import ROWS


def seed_general_caps(apps, schema_editor):
    cap_model = apps.get_model("rolodex", "GeneralCapMapping")
    for row in ROWS:
        mapping, created = cap_model.objects.get_or_create(
            issue_text=row["issue_text"],
            defaults={
                "recommendation_text": row["recommendation_text"],
                "score": row["score"],
                "short_action": row["short_action"],
            },
        )
        if not created and not mapping.short_action:
            mapping.short_action = row["short_action"]
            mapping.save(update_fields=["short_action"])


class Migration(migrations.Migration):

    dependencies = [
        ("rolodex", "0118_benchmark_comparison_contract"),
    ]

    operations = [
        migrations.RunPython(seed_general_caps, migrations.RunPython.noop),
    ]
