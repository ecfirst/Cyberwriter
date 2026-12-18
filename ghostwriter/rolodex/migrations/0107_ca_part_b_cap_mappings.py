"""Seed the general CAP mappings for the new metrics of the Profile, Depth and Size model.

A row that already exists is left as it is, apart from an empty short action,
which is filled. Projects are not rebuilt here: each picks the rows up the
next time its data is rebuilt.
"""

from django.db import migrations

from ghostwriter.rolodex.migrations._ca_part_b_cap_rows import ROWS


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
        ("rolodex", "0106_sharefindingsexportlog"),
    ]

    operations = [
        migrations.RunPython(seed_general_caps, migrations.RunPython.noop),
    ]
