"""System checks for the Rolodex application."""

# Django Imports
from django.core.checks import Error, Tags, register


@register(Tags.models)
def every_scoping_option_has_a_weight(app_configs, **kwargs):
    """Fail when an assessment option has no default scoring weight.

    An area's score is the weighted mean of its options. An option with no
    weight would be scored and shown, and count for nothing. The defaults
    in ``ScopingWeightCategory.DEFAULT_SCOPING_WEIGHTS`` are what a database
    with a row missing falls back to, so every option needs one there: the
    ones a project can have in scope, and the ones scored in code.
    """

    from ghostwriter.reporting.models import ScopingWeightCategory
    from ghostwriter.rolodex.models import PROJECT_SCOPING_CONFIGURATION
    from ghostwriter.rolodex.scoring import registry

    options = set()
    for category_key, category in PROJECT_SCOPING_CONFIGURATION.items():
        for option_key in (category.get("options") or {}):
            options.add((str(category_key), str(option_key)))
    for definition in registry.all_definitions():
        options.add((definition.area, definition.option))

    errors = []
    for category_key, option_key in sorted(options):
        if ScopingWeightCategory.default_weight(category_key, option_key) is None:
            errors.append(
                Error(
                    f"The assessment option {category_key}.{option_key} has no default scoring weight.",
                    hint=(
                        "Add it to ScopingWeightCategory.DEFAULT_SCOPING_WEIGHTS (and a data migration "
                        "for the stored weights), or its score will not count toward its area."
                    ),
                    obj=f"{category_key}.{option_key}",
                    id="rolodex.E001",
                )
            )
    return errors
