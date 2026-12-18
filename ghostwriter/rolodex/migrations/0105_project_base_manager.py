"""Make the project manager that guards the type and scope the model's base manager.

Model state only: no table or column changes. Django writes through a model's
base manager when a project is added to another object's set, so the guard on
``project_type`` and ``ca_scope`` has to be there as well as on ``objects``.
"""

from django.db import migrations


class Migration(migrations.Migration):

    dependencies = [
        ("rolodex", "0104_ca_scope"),
    ]

    operations = [
        migrations.AlterModelOptions(
            name="project",
            options={
                "base_manager_name": "objects",
                "ordering": ["-start_date", "end_date", "client", "project_type"],
                "verbose_name": "Project",
                "verbose_name_plural": "Projects",
            },
        ),
    ]
