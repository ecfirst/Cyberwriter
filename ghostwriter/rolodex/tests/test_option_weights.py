"""CW-01: every assessment option in scope counts toward its area's weighted score.

An area's score is the weighted mean of its options. These tests hold the
rule that no option in scope is left out of that mean for want of a weight:
not when a row is missing from the weights table, not when a new option is
added in code, and never without the page saying so.
"""

import importlib
from collections import OrderedDict
from decimal import Decimal
from unittest import mock

from django.apps import apps as django_apps
from django.core import checks
from django.test import Client, SimpleTestCase, TestCase
from django.urls import reverse

from ghostwriter.factories import MgrFactory, ProjectFactory
from ghostwriter.reporting.models import ScopingWeightCategory, ScopingWeightOption
from ghostwriter.rolodex import checks as rolodex_checks
from ghostwriter.rolodex.models import (
    PROJECT_SCOPING_CONFIGURATION,
    Project,
    build_scoping_weight_distribution,
    normalize_project_scoping,
    scoping_weight_gaps,
)
from ghostwriter.rolodex.scoring import registry
from ghostwriter.rolodex.workbook_entry import build_workbook_entry_payload, weighted_power_mean

DEFAULTS = ScopingWeightCategory.DEFAULT_SCOPING_WEIGHTS
PASSWORD = "SuperNaturalReporting!"
fill_missing = importlib.import_module(
    "ghostwriter.reporting.migrations.0070_fill_missing_scoping_weights"
)


def every_option():
    return [
        (area, option)
        for area, category in PROJECT_SCOPING_CONFIGURATION.items()
        for option in (category.get("options") or {})
    ]


def scoping(**areas):
    """A scoping payload with the named options of each named area selected."""

    payload = {}
    for area, options in areas.items():
        payload[area] = {"selected": True}
        payload[area].update({option: True for option in options})
    return payload


def store_weights(**areas):
    """Store weight rows for the named areas only, as a table with rows missing would hold them."""

    ScopingWeightOption.objects.all().delete()
    ScopingWeightCategory.objects.all().delete()
    for position, (area, options) in enumerate(areas.items(), start=1):
        category = ScopingWeightCategory.objects.create(key=area, label=area.title(), position=position)
        for index, (option, weight) in enumerate(options.items(), start=1):
            ScopingWeightOption.objects.create(
                category=category, key=option, label=option, weight=Decimal(str(weight)), position=index
            )


class DefaultWeightTests(SimpleTestCase):
    def test_every_option_a_project_can_have_in_scope_has_a_default_weight(self):
        for area, option in every_option():
            with self.subTest(option=f"{area}.{option}"):
                weight = ScopingWeightCategory.default_weight(area, option)
                self.assertIsNotNone(weight)
                self.assertGreater(weight, 0)

    def test_every_option_scored_in_code_has_a_default_weight(self):
        for definition in registry.all_definitions():
            with self.subTest(option=definition.option_id):
                self.assertIsNotNone(ScopingWeightCategory.default_weight(definition.area, definition.option))

    def test_the_weights_migration_holds_every_option_at_its_default(self):
        frozen = {
            area: {option: weight for option, _label, weight in options}
            for area, _label, options in fill_missing.SCOPING_WEIGHTS
        }
        self.assertEqual(frozen, {area: dict(options) for area, options in DEFAULTS.items()})
        for area, option in every_option():
            self.assertIn(option, frozen[area])

    def test_the_system_check_passes_as_the_code_stands(self):
        self.assertEqual(rolodex_checks.every_scoping_option_has_a_weight(None), [])

    def test_the_system_check_is_registered(self):
        registered = checks.registry.registry.get_checks()
        self.assertIn(rolodex_checks.every_scoping_option_has_a_weight, registered)

    def test_the_system_check_fails_for_an_option_added_without_a_weight(self):
        configuration = {
            key: {"label": value.get("label"), "options": dict(value.get("options") or {})}
            for key, value in PROJECT_SCOPING_CONFIGURATION.items()
        }
        configuration["internal"]["options"]["brand_new"] = "Brand new"
        with mock.patch("ghostwriter.rolodex.models.PROJECT_SCOPING_CONFIGURATION", configuration):
            errors = rolodex_checks.every_scoping_option_has_a_weight(None)
        self.assertEqual([error.id for error in errors], ["rolodex.E001"])
        self.assertIn("internal.brand_new", errors[0].msg)


class WeightTableTests(TestCase):
    """The stored weights are read over the defaults, so the table is never used with a gap in it."""

    def test_an_empty_table_gives_the_defaults(self):
        store_weights()
        self.assertEqual(
            {area: dict(options) for area, options in ScopingWeightCategory.get_weight_map().items()},
            {area: dict(options) for area, options in DEFAULTS.items()},
        )

    def test_a_category_with_no_row_takes_its_defaults(self):
        store_weights(iam={"ad": "0.5", "ad_attack_paths": "0.1", "entra_identity": "0.2", "password": "0.2"})
        mapping = ScopingWeightCategory.get_weight_map()
        self.assertEqual(mapping["iam"]["ad"], Decimal("0.5"))
        for area in ("external", "internal", "wireless", "firewall", "cloud"):
            self.assertEqual(dict(mapping[area]), dict(DEFAULTS[area]), area)

    def test_an_option_with_no_row_takes_its_default_beside_the_stored_ones(self):
        # A table as the weight migrations before 0069 left it: the options added since have no row.
        store_weights(internal={"nexpose": "0.5", "endpoint": "0.27", "snmp": "0.12", "sql": "0.11"})
        internal = ScopingWeightCategory.get_weight_map()["internal"]
        self.assertEqual(internal["nexpose"], Decimal("0.5"))
        for option in ("shares", "virt_backup", "system_configuration", "iot_iomt", "db_benchmark"):
            self.assertEqual(internal[option], DEFAULTS["internal"][option], option)

    def test_a_weight_an_administrator_set_is_kept_zero_included(self):
        store_weights(firewall={"configuration": "0.7", "os": "0.3", "rules": "0"})
        firewall = ScopingWeightCategory.get_weight_map()["firewall"]
        self.assertEqual(firewall["configuration"], Decimal("0.7"))
        self.assertEqual(firewall["rules"], Decimal("0"))


class DistributionTests(TestCase):
    def test_every_selected_option_is_in_the_distribution_whatever_the_table_holds(self):
        tables = {
            "empty": {},
            "from before the new options": {
                "internal": {"nexpose": "0.5", "endpoint": "0.27", "snmp": "0.12", "sql": "0.11"},
                "iam": {"ad": "0.6", "password": "0.4"},
                "firewall": {"configuration": "0.6", "os": "0.4"},
                "cloud": {"iam_management": "0.5", "cloud_management": "0.5"},
            },
        }
        everything = scoping(
            **{area: list(category["options"]) for area, category in PROJECT_SCOPING_CONFIGURATION.items()}
        )
        for name, table in tables.items():
            with self.subTest(table=name):
                store_weights(**table)
                distribution = build_scoping_weight_distribution(everything)
                self.assertEqual(scoping_weight_gaps(everything), {})
                for area, option in every_option():
                    self.assertGreater(distribution[area][option], 0, f"{area}.{option}")
                for area, weights in distribution.items():
                    self.assertAlmostEqual(float(sum(weights.values())), 1.0, places=9, msg=area)

    def test_an_option_with_no_weight_anywhere_is_counted_and_reported(self):
        store_weights()
        configuration = {
            key: {"label": value.get("label"), "options": dict(value.get("options") or {})}
            for key, value in PROJECT_SCOPING_CONFIGURATION.items()
        }
        configuration["firewall"]["options"]["brand_new"] = "Brand new"
        payload = scoping(firewall=["os", "configuration", "brand_new"])
        with mock.patch("ghostwriter.rolodex.models.PROJECT_SCOPING_CONFIGURATION", configuration), mock.patch(
            "ghostwriter.rolodex.models.default_project_scoping",
            return_value={
                key: dict({"selected": False}, **{option: False for option in value["options"]})
                for key, value in configuration.items()
            },
        ):
            distribution = build_scoping_weight_distribution(payload)
            gaps = scoping_weight_gaps(payload)
        firewall = distribution["firewall"]
        # 0.30 and 0.40 are held; the newcomer takes their average, then all three are scaled to 1.
        self.assertAlmostEqual(float(firewall["brand_new"]), 0.35 / 1.05, places=9)
        self.assertAlmostEqual(float(firewall["os"]), 0.30 / 1.05, places=9)
        self.assertEqual(gaps, {"firewall": {"brand_new": "stand_in"}})
        # Its score moves the total.
        low = weighted_power_mean({"os": Decimal(1), "configuration": Decimal(1), "brand_new": Decimal(1)}, firewall)
        high = weighted_power_mean({"os": Decimal(1), "configuration": Decimal(1), "brand_new": Decimal(6)}, firewall)
        self.assertGreater(high, low)

    def test_a_weight_set_to_zero_is_kept_and_reported(self):
        store_weights(firewall={"configuration": "0.7", "os": "0.3", "rules": "0"})
        payload = scoping(firewall=["os", "configuration", "rules"])
        distribution = build_scoping_weight_distribution(payload)
        self.assertEqual(distribution["firewall"]["rules"], Decimal("0"))
        self.assertEqual(scoping_weight_gaps(payload), {"firewall": {"rules": "zero"}})
        # Out of scope, it is nobody's gap.
        self.assertEqual(scoping_weight_gaps(scoping(firewall=["os", "configuration"])), {})

    def test_options_all_set_to_zero_share_the_total_and_none_is_reported(self):
        store_weights(wireless={"walkthru": "0", "segmentation": "0"})
        payload = scoping(wireless=["walkthru", "segmentation"])
        distribution = build_scoping_weight_distribution(payload)
        self.assertEqual(dict(distribution["wireless"]), {"walkthru": Decimal("0.5"), "segmentation": Decimal("0.5")})
        self.assertEqual(scoping_weight_gaps(payload), {})


class EveryOptionCountsTests(TestCase):
    """For each option: with it and one other in scope, its score moves the area's stored total."""

    def partner(self, area, option):
        return next(key for key in PROJECT_SCOPING_CONFIGURATION[area]["options"] if key != option)

    def total(self, project, area, scores):
        payload = build_workbook_entry_payload(project=project, scores={area: scores})
        return payload["external_internal_grades"][area]["total"], payload

    def check(self, table):
        store_weights(**table)
        for area, option in every_option():
            partner = self.partner(area, option)
            with self.subTest(option=f"{area}.{option}", partner=partner):
                project = ProjectFactory()
                self.assertFalse(project.is_ca_model)
                project.scoping = scoping(**{area: [option, partner]})
                project.workbook_data = {}
                project.save()
                project = Project.objects.get(pk=project.pk)
                weights = project.scoping_weights[area]
                # Cloud with no platform chosen also selects its System Configuration (the
                # tier model's rule), so the share is taken over whatever ended up selected.
                selected = [key for key, on in normalize_project_scoping(project.scoping)[area].items()
                            if on and key != "selected"]
                self.assertIn(option, selected)
                self.assertEqual(sorted(weights), sorted(selected))
                expected = DEFAULTS[area][option] / sum(DEFAULTS[area][key] for key in selected)
                self.assertAlmostEqual(float(weights[option]), float(expected), places=9)
                self.assertEqual(project.scoping_weight_gaps(), {})

                low, _ = self.total(project, area, {option: 1.0, partner: 1.0})
                high, payload = self.total(project, area, {option: 6.0, partner: 1.0})
                self.assertEqual(low, 1.0)
                self.assertGreater(high, low, "the option's score did not move the area total")
                self.assertEqual(payload["external_internal_grades"][area][option]["score"], 6.0)
                self.assertIsNotNone(payload["report_card"][area])

    def test_with_no_stored_weights(self):
        self.check({})

    def test_with_a_table_that_predates_the_new_options(self):
        self.check(
            {
                "internal": {"nexpose": "0.32", "endpoint": "0.16", "snmp": "0.07", "sql": "0.06"},
                "iam": {"ad": "0.30", "password": "0.20"},
                "firewall": {"configuration": "0.40", "os": "0.30"},
                "cloud": {"iam_management": "0.4", "cloud_management": "0.4"},
            }
        )


class FillMissingWeightsMigrationTests(TestCase):
    def run_migration(self):
        fill_missing.fill_missing_scoping_weights(django_apps, None)

    def stored(self):
        return {
            category.key: {option.key: option.weight for option in category.options.all()}
            for category in ScopingWeightCategory.objects.all()
        }

    def test_an_empty_table_is_filled_with_every_option(self):
        store_weights()
        self.run_migration()
        self.assertEqual(self.stored(), {area: dict(options) for area, options in DEFAULTS.items()})

    def test_a_missing_category_and_missing_options_are_created_and_nothing_else_changes(self):
        store_weights(
            internal={"nexpose": "0.9", "endpoint": "0.1"},
            firewall={"configuration": "0.40", "os": "0.30", "rules": "0"},
        )
        self.run_migration()
        stored = self.stored()
        self.assertEqual(stored["internal"]["nexpose"], Decimal("0.9"), "a stored weight was changed")
        self.assertEqual(stored["firewall"]["rules"], Decimal("0"), "a weight set to 0 was changed")
        self.assertEqual(stored["internal"]["shares"], DEFAULTS["internal"]["shares"])
        self.assertEqual(stored["external"], dict(DEFAULTS["external"]))
        self.assertEqual(stored["cloud"], dict(DEFAULTS["cloud"]))
        for area, option in every_option():
            self.assertIn(option, stored[area], f"{area}.{option}")

    def test_it_changes_nothing_on_a_complete_table_and_can_run_twice(self):
        store_weights()
        self.run_migration()
        ScopingWeightOption.objects.filter(key="web").update(weight=Decimal("0.25"))
        before = self.stored()
        count = ScopingWeightOption.objects.count()
        self.run_migration()
        self.assertEqual(self.stored(), before)
        self.assertEqual(ScopingWeightOption.objects.count(), count)


class ProjectPageWeightTests(TestCase):
    def setUp(self):
        self.user = MgrFactory(password=PASSWORD)
        self.client_auth = Client()
        self.assertTrue(self.client_auth.login(username=self.user.username, password=PASSWORD))

    def page(self, project):
        response = self.client_auth.get(reverse("rolodex:project_detail", kwargs={"pk": project.pk}))
        self.assertEqual(response.status_code, 200)
        return response

    def test_the_page_is_given_the_weights_the_server_uses_and_the_gaps(self):
        store_weights(firewall={"configuration": "0.7", "os": "0.3", "rules": "0"})
        project = ProjectFactory()
        project.scoping = scoping(firewall=["os", "configuration", "rules"], internal=["nexpose", "shares"])
        project.save()
        project = Project.objects.get(pk=project.pk)
        response = self.page(project)
        expected = OrderedDict(
            (area, {option: float(weight) for option, weight in weights.items()})
            for area, weights in project.scoping_weights.items()
        )
        self.assertEqual(response.context["project_scoping_weights_json"], expected)
        self.assertEqual(response.context["project_scoping_weight_gaps_json"], {"firewall": {"rules": "zero"}})
        self.assertContains(response, 'id="project-scoping-weight-gaps"')
        self.assertGreater(expected["internal"]["shares"], 0)
