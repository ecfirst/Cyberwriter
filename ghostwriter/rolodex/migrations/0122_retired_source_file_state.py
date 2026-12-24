"""Keep what is to become of a retired upload's file, so no cleanup takes one held for checking (review CW-CC-02-R3).

A record without a digest (its file could not be read as it was retired, or it was written
before digests were kept) is held: nothing found at its name can be shown to be that file.
"""

from django.db import migrations, models


def hold_undigested(apps, schema_editor):
    RetiredSourceFile = apps.get_model("rolodex", "RetiredSourceFile")
    RetiredSourceFile.objects.filter(sha256="").update(state="held", last_error="identity unknown")


class Migration(migrations.Migration):
    dependencies = [
        ("rolodex", "0121_retired_source_file_digest"),
    ]

    operations = [
        migrations.AddField(
            model_name="retiredsourcefile",
            name="state",
            field=models.CharField(
                choices=[
                    ("pending", "Deleted once shown to be the file retired"),
                    ("held", "Kept for checking: not shown to be the file retired"),
                    ("kept", "Checked and kept: no cleanup deletes it"),
                ],
                default="pending",
                max_length=16,
                verbose_name="State",
            ),
        ),
        migrations.RunPython(hold_undigested, migrations.RunPython.noop),
    ]
