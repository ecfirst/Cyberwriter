"""Report-side tests for the Profile, Depth and Size model."""

# Standard Libraries
import io
import zipfile

# Django Imports
from django.test import Client, SimpleTestCase, TestCase
from django.urls import reverse

# Ghostwriter Libraries
from ghostwriter.factories import GenerateMockProject, UserFactory
from ghostwriter.modules.custom_serializers import FullProjectSerializer
from ghostwriter.modules.exceptions import InvalidFilterValue
from ghostwriter.modules.linting_utils import LINTER_CONTEXT
from ghostwriter.modules.reportwriter import prepare_jinja2_env
from ghostwriter.reporting.views2.report import EXPRESS_NO_CAP_MESSAGE
from ghostwriter.rolodex import ca_scope
from ghostwriter.rolodex.ca_report_context import CA_CONTEXT_KEYS
from ghostwriter.rolodex.tests.ca_helpers import apply_scope

PASSWORD = "SuperNaturalReporting!"


def scope_for(preset="Hybrid", depth="express"):
    answers = dict(ca_scope.CA_PRESETS[preset])
    answers.update({"depth": depth, "users": 600})
    return ca_scope.build_scope(answers)


class FilterTests(SimpleTestCase):
    def render(self, template, **context):
        return prepare_jinja2_env().from_string(template).render(**context)

    def test_plural(self):
        template = '{{ count|plural("domain", "domains") }}'
        self.assertEqual(self.render(template, count=1), "domain")
        self.assertEqual(self.render(template, count=0), "domains")
        self.assertEqual(self.render(template, count=2), "domains")
        self.assertEqual(self.render(template, count="1"), "domain")
        self.assertEqual(self.render(template, count=["a"]), "domain")
        self.assertEqual(self.render(template, count=["a", "b"]), "domains")
        self.assertEqual(self.render(template, count=None), "domains")
        self.assertEqual(self.render('{{ 3|plural("host") }}'), "hosts")

    def test_plural_rejects_what_is_not_a_count(self):
        with self.assertRaises(InvalidFilterValue):
            self.render('{{ count|plural("domain", "domains") }}', count="many")

    def test_written_list(self):
        template = "{{ items|written_list }}"
        env = prepare_jinja2_env(debug=False)
        env.autoescape = False
        render = lambda **context: env.from_string(template).render(**context)  # noqa: E731
        self.assertEqual(render(items=[]), "")
        self.assertEqual(render(items=None), "")
        self.assertEqual(render(items=["a"]), "'a'")
        self.assertEqual(render(items=["a", "b"]), "'a' and 'b'")
        self.assertEqual(render(items=["a", "b", "c"]), "'a', 'b' and 'c'")
        self.assertEqual(render(items=["a", "", None, "b"]), "'a' and 'b'")
        self.assertEqual(render(items="a"), "'a'")
        self.assertEqual(env.from_string('{{ items|written_list("") }}').render(items=["a", "b"]), "a and b")
        self.assertEqual(
            env.from_string('{{ items|written_list("", "or") }}').render(items=["a", "b", "c"]), "a, b or c"
        )


class LintSampleTests(SimpleTestCase):
    def test_sample_has_every_key(self):
        project = LINTER_CONTEXT["project"]
        for key in CA_CONTEXT_KEYS:
            self.assertIn(key, project, key)
        self.assertEqual(sorted(project["express_findings"]), ["by_area", "identifiers_omitted", "top", "unclassified"])
        for option in ("shares", "virt_backup", "system_configuration", "db_benchmark"):
            self.assertIn(option, project["scoping"]["internal"])
        self.assertIn("entra_identity", project["scoping"]["iam"])
        self.assertIn("rules", project["scoping"]["firewall"])
        for platform in ("m365", "azure", "aws", "oci", "gcp"):
            self.assertIn(platform, project["scoping"]["cloud"])

    def test_sample_names_no_tier(self):
        import json

        text = json.dumps(LINTER_CONTEXT, default=str)
        for tier in ("Platinum", "Titanium", "Silver", "CloudFirst"):
            self.assertNotIn(tier, text)


class SerializerTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.org, cls.project, cls.report = GenerateMockProject()

    def data(self, scope):
        apply_scope(self.project, scope)
        self.project.save()
        return FullProjectSerializer(self.project).data["project"]

    def test_keys_on_every_kind_of_project(self):
        legacy = self.data(None)
        for key in CA_CONTEXT_KEYS:
            self.assertIn(key, legacy, key)
        self.assertFalse(legacy["ca_is_express"])
        self.assertEqual(legacy["ca_depth"], "")
        self.assertEqual(legacy["not_performed"], [])

        express = self.data(scope_for("Hybrid", "express"))
        self.assertTrue(express["ca_is_express"])
        self.assertEqual(express["ca_engagement_name"], "Express Cybersecurity Assessment")
        self.assertTrue(express["not_performed"])
        self.assertTrue(express["scoping"]["cloud"]["m365"])
        self.assertIn("by_area", express["express_findings"])

        full = self.data(scope_for("Hybrid", "comprehensive"))
        self.assertFalse(full["ca_is_express"])
        self.assertEqual(full["ca_depth"], "comprehensive")
        self.assertEqual(full["not_performed"], [])
        self.assertEqual(full["express_findings"], {"top": [], "by_area": {}, "unclassified": 0, "identifiers_omitted": 0})


class ExpressCapTests(TestCase):
    """An Express assessment has no Corrective Action Plan spreadsheet."""

    @classmethod
    def setUpTestData(cls):
        cls.org, cls.project, cls.report = GenerateMockProject()
        cls.user = UserFactory(password=PASSWORD, role="manager")
        cls.xlsx_uri = reverse("reporting:generate_xlsx", kwargs={"pk": cls.report.pk})
        cls.all_uri = reverse("reporting:generate_all", kwargs={"pk": cls.report.pk})
        cls.detail_uri = reverse("reporting:report_detail", kwargs={"pk": cls.report.pk})

    def setUp(self):
        self.client_mgr = Client()
        self.assertTrue(self.client_mgr.login(username=self.user.username, password=PASSWORD))

    def set_scope(self, scope):
        project = self.report.project
        apply_scope(project, scope)
        project.save()

    def test_xlsx_refused_on_express(self):
        self.set_scope(scope_for(depth="express"))
        response = self.client_mgr.get(self.xlsx_uri, follow=True)
        self.assertEqual(response.redirect_chain[0][0], self.detail_uri + "#generate")
        self.assertIn(EXPRESS_NO_CAP_MESSAGE, [str(message) for message in response.context["messages"]])

    def test_xlsx_still_generated_on_comprehensive_and_legacy(self):
        for scope in (scope_for(depth="comprehensive"), None):
            with self.subTest(scope=bool(scope)):
                self.set_scope(scope)
                response = self.client_mgr.get(self.xlsx_uri)
                self.assertEqual(response.status_code, 200)
                self.assertEqual(
                    response.get("Content-Type"),
                    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                )

    def test_cap_button_hidden_on_express_only(self):
        self.set_scope(scope_for(depth="express"))
        self.assertNotContains(self.client_mgr.get(self.detail_uri), self.xlsx_uri)
        self.set_scope(None)
        self.assertContains(self.client_mgr.get(self.detail_uri), self.xlsx_uri)

    def zip_names(self):
        response = self.client_mgr.get(self.all_uri)
        self.assertEqual(response.status_code, 200, getattr(response, "content", b"")[:300])
        self.assertEqual(response.get("Content-Type"), "application/x-zip-compressed")
        return zipfile.ZipFile(io.BytesIO(response.content)).namelist()

    def test_zip_leaves_the_cap_out_on_express(self):
        self.set_scope(None)
        self.assertTrue([name for name in self.zip_names() if name.endswith(".xlsx")])
        self.set_scope(scope_for(depth="express"))
        names = self.zip_names()
        self.assertEqual([name for name in names if name.endswith(".xlsx")], [])
        self.assertTrue([name for name in names if name.endswith(".docx")])
