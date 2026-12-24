"""Keep the digest of a retired upload's bytes, its identity when its record is settled (review CW-CC-02-R2)."""

from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("rolodex", "0120_retired_source_files"),
    ]

    operations = [
        migrations.AddField(
            model_name="retiredsourcefile",
            name="sha256",
            field=models.CharField(blank=True, default="", max_length=64, verbose_name="Content Digest (SHA-256)"),
        ),
    ]
