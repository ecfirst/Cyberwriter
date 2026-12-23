"""The endpoint metrics workbook writes every cell as what it holds.

The workbook is built from an uploaded endpoint CSV: computer names, usernames,
SSIDs, security product names and versions. None of that text may become a
formula or a hyperlink, text too long for one cell is cut with a mark that says
so, and the tab named from the upload's domain is always a valid sheet name that
no other tab has. The same rules as the password workbook (review CW-PW-01).
Every value here is made up.
"""

# Standard Libraries
import base64
import io
import zipfile
from unittest import mock

# Django Imports
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client, SimpleTestCase, TestCase
from django.urls import reverse

# 3rd Party Libraries
from openpyxl import load_workbook

# Ghostwriter Libraries
from ghostwriter.factories import ProjectFactory, UserFactory
from ghostwriter.rolodex import password_workbook
from ghostwriter.rolodex.views import ProjectWorkbookDataUpdate

TRICKY = ("=1+1", "{=1+1}", "@SUM(1,2)", "https://example.test", "+1-1", "-2+3")
HEADERS = (
    "Online_Status",
    "Computer",
    "Username",
    "SecurityProduct",
    "Version",
    "Status",
    "LastUpdated",
    "Running",
    "VTP_Enabled",
    "SSID",
    "Method",
)

# Computer "=1+1" has no up-to-date product (so it is out of date) and joined a
# network named like a link; computer "https://example.test" is up to date and
# joined a network named like a formula; computer "@SUM(1,2)" was not reached.
ENDPOINT_CSV = "\n".join(
    [
        ",".join(HEADERS),
        'Online,=1+1,"@SUM(1,2)",{=1+1},+1-1,Disabled,2026-11-30,No,No,https://example.test,WMI',
        'Online,https://example.test,-2+3,Defender,4.18,"Enabled, UpToDate",2026-11-30,Yes,Yes,=1+1,WMI',
        '"Unreachable","@SUM(1,2)",,,,,,,,,',
    ]
)


def render(domain="corp.test", rows=(), wifi_rows=(), ood_rows=()):
    return ProjectWorkbookDataUpdate._render_endpoint_metrics_workbook(
        domain, list(rows), list(wifi_rows), list(ood_rows)
    )


def from_csv(domain="corp.test", text=ENDPOINT_CSV):
    computers, systems_ood, wifi_count, error = ProjectWorkbookDataUpdate._parse_endpoint_csv(
        SimpleUploadedFile("endpoint.csv", text.encode("utf-8"))
    )
    assert error is None, error
    payload = ProjectWorkbookDataUpdate._build_endpoint_metrics_payload(
        domain, computers, systems_ood=systems_ood, wifi_count=wifi_count
    )
    return base64.b64decode(payload["xlsx_base64"])


def book_of(content):
    """The workbook as stored: openpyxl with formulas kept as formulas."""

    return load_workbook(io.BytesIO(content), data_only=False)


def cells(content, name):
    return [list(row) for row in book_of(content)[name].iter_rows()]


def values(content, name):
    return [[cell.value for cell in row] for row in cells(content, name)]


def xl_parts(content):
    archive = zipfile.ZipFile(io.BytesIO(content))
    return {name: archive.read(name).decode("utf-8") for name in archive.namelist() if name.startswith("xl/")}


class EndpointWorkbookLiteralCellTests(SimpleTestCase):
    """No cell of the endpoint workbook is a formula or a link."""

    def assert_nothing_is_interpreted(self, content):
        book = book_of(content)
        for sheet in book.worksheets:
            for row in sheet.iter_rows():
                for cell in row:
                    self.assertIsNone(cell.hyperlink, f"{sheet.title}!{cell.coordinate}")
                    if isinstance(cell.value, str):
                        self.assertEqual(cell.data_type, "s", f"{sheet.title}!{cell.coordinate}")
        for part, xml in xl_parts(content).items():
            self.assertNotIn("<f>", xml, part)
            self.assertNotIn("<f ", xml, part)
            self.assertNotIn("hyperlink", xml.lower(), part)

    def test_text_from_the_uploaded_csv_is_written_as_text(self):
        content = from_csv()
        self.assert_nothing_is_interpreted(content)
        self.assertEqual(book_of(content).sheetnames, ["corp.test", "WiFi", "OOD"])

        domain_rows = values(content, "corp.test")
        self.assertEqual(domain_rows[0], list(HEADERS))
        written = {value for row in domain_rows[1:] for value in row}
        for text in TRICKY:
            self.assertIn(text, written)
        self.assertIn(["Unreachable", "@SUM(1,2)"] + ["N/A"] * 9, domain_rows)

        self.assertEqual(
            sorted(values(content, "WiFi")[1:]),
            sorted([["=1+1", "https://example.test"], ["https://example.test", "=1+1"]]),
        )
        self.assertEqual(values(content, "OOD"), [["Computer"], ["=1+1"]])

    def test_every_tricky_value_is_a_string_cell_in_every_column(self):
        rows = [[text] * len(HEADERS) for text in TRICKY]
        content = render(rows=rows, wifi_rows=[[text, text] for text in TRICKY], ood_rows=[[text] for text in TRICKY])
        self.assert_nothing_is_interpreted(content)
        for name, width in (("corp.test", len(HEADERS)), ("WiFi", 2), ("OOD", 1)):
            with self.subTest(sheet=name):
                body = cells(content, name)[1:]
                self.assertEqual([[cell.value for cell in row] for row in body], [[text] * width for text in TRICKY])
                self.assertTrue(all(cell.data_type == "s" for row in body for cell in row))

    def test_headers_are_string_cells(self):
        content = render()
        for name in ("corp.test", "WiFi", "OOD"):
            header = cells(content, name)[0]
            self.assertTrue(all(cell.data_type == "s" for cell in header), name)
        self.assertEqual(values(content, "WiFi"), [["Computer", "SSID"]])

    def test_numeric_counts_stay_numbers_and_digit_text_stays_text(self):
        row = ["Online", "PC-01", "user1", "Defender", "4.18", "Enabled", "2026-11-30", 3, 2.5, "12", "WMI"]
        content = render(rows=[row], ood_rows=[[7]])
        body = cells(content, "corp.test")[1]
        self.assertEqual((body[7].value, body[7].data_type), (3, "n"))
        self.assertEqual((body[8].value, body[8].data_type), (2.5, "n"))
        self.assertEqual((body[9].value, body[9].data_type), ("12", "s"))
        self.assertEqual((body[4].value, body[4].data_type), ("4.18", "s"))
        ood = cells(content, "OOD")[1][0]
        self.assertEqual((ood.value, ood.data_type), (7, "n"))

    def test_text_too_long_for_a_cell_is_cut_with_a_mark(self):
        long_name = "u" * 40000
        emoji = "\U0001f600" * 20000
        content = render(rows=[["Online", "PC-01", long_name, emoji]], wifi_rows=[["PC-01", "=" + "s" * 40000]])
        username, product = cells(content, "corp.test")[1][2:4]
        for cell in (username, product):
            self.assertEqual(cell.data_type, "s")
            self.assertLessEqual(password_workbook.text_length(cell.value), password_workbook.MAX_CELL_CHARS)
            self.assertRegex(cell.value, r" \[cut: \d+ more characters\]$")
        kept = username.value.split(" [cut:")[0]
        self.assertEqual(kept, "u" * len(kept))
        self.assertIn(f"[cut: {40000 - len(kept)} more characters]", username.value)
        # A character outside the BMP counts twice and is never split.
        self.assertEqual(product.value.split(" [cut:")[0].strip("\U0001f600"), "")
        ssid = cells(content, "WiFi")[1][1]
        self.assertEqual(ssid.data_type, "s")
        self.assertTrue(ssid.value.startswith("=sss"))
        self.assertRegex(ssid.value, r" \[cut: \d+ more characters\]$")
        self.assert_nothing_is_interpreted(content)

    def test_text_that_fits_is_unchanged(self):
        name = "n" * password_workbook.MAX_CELL_CHARS
        content = render(rows=[["Online", name]])
        self.assertEqual(values(content, "corp.test")[1][1], name)


class EndpointWorkbookTabNameTests(SimpleTestCase):
    """The tab named from the upload's domain is a valid sheet name no other tab has."""

    def tabs(self, domain):
        return book_of(render(domain=domain)).sheetnames

    def test_a_domain_named_like_a_fixed_tab_gets_a_suffix_and_the_fixed_tabs_keep_their_names(self):
        self.assertEqual(self.tabs("wifi"), ["wifi~2", "WiFi", "OOD"])
        self.assertEqual(self.tabs("OOD"), ["OOD~2", "WiFi", "OOD"])

    def test_characters_excel_refuses_are_replaced(self):
        self.assertEqual(self.tabs("corp:test/[x]*?\\"), ["corp_test__x____", "WiFi", "OOD"])
        self.assertEqual(self.tabs("corp\x01test\x1f"), ["corp_test_", "WiFi", "OOD"])
        self.assertEqual(self.tabs("'quoted.test'"), ["quoted.test", "WiFi", "OOD"])

    def test_a_long_domain_is_cut_to_the_sheet_name_limit(self):
        self.assertEqual(self.tabs("a" * 40 + ".test")[0], "a" * 31)
        # Excel counts UTF-16 code units: 15 of these fit in 31, 16 would not.
        self.assertEqual(self.tabs("\U0001f600" * 20)[0], "\U0001f600" * 15)

    def test_a_name_excel_reserves_or_an_empty_domain(self):
        self.assertEqual(self.tabs("History")[0], "History~2")
        self.assertEqual(self.tabs("")[0], "Endpoint")
        self.assertEqual(self.tabs("'''")[0], "Sheet")

    def test_every_tab_name_is_valid_and_unique(self):
        for domain in ("wifi", "WIFI", "ood", "a" * 40, "\U0001f600" * 40, "x:" * 20, "History", "'a'"):
            with self.subTest(domain=domain):
                names = self.tabs(domain)
                self.assertEqual(len(names), 3)
                self.assertEqual(len({name.lower() for name in names}), 3)
                for name in names:
                    self.assertLessEqual(password_workbook.text_length(name), password_workbook.MAX_SHEET_NAME_CHARS)
                    self.assertNotRegex(name, r"[\[\]:*?/\\\x00-\x1f]")
                    self.assertFalse(name.startswith("'") or name.endswith("'"))


class EndpointUploadWorkbookTests(TestCase):
    """An endpoint CSV uploaded through the view stores a workbook of literal cells."""

    LOGIN = "Synthetic-Test-Login-1"

    def test_the_stored_workbook_is_literal_and_a_domain_excel_would_refuse_still_uploads(self):
        manager = UserFactory(password=self.LOGIN, role="manager")
        project = ProjectFactory()
        client = Client()
        self.assertTrue(client.login(username=manager.username, password=self.LOGIN))

        response = client.post(
            reverse("rolodex:project_workbook_data_update", kwargs={"pk": project.pk}),
            {
                "domain": "corp:test",
                "endpoint_csv": SimpleUploadedFile("endpoint.csv", ENDPOINT_CSV.encode("utf-8")),
            },
        )

        self.assertEqual(response.status_code, 200, response.content[:500])
        project.refresh_from_db()
        payload = project.data_artifacts["endpoint"]["metrics"]["corp:test"]
        content = base64.b64decode(payload["xlsx_base64"])
        self.assertEqual(book_of(content).sheetnames, ["corp_test", "WiFi", "OOD"])
        written = {value for row in values(content, "corp_test")[1:] for value in row}
        for text in TRICKY:
            self.assertIn(text, written)
        for part, xml in xl_parts(content).items():
            self.assertNotIn("<f>", xml, part)
            self.assertNotIn("<f ", xml, part)
            self.assertNotIn("hyperlink", xml.lower(), part)


def legacy_workbook():
    """A workbook as the earlier writer made one: ``write()`` turned text into a formula and a link."""

    # 3rd Party Libraries
    from xlsxwriter import Workbook

    buffer = io.BytesIO()
    workbook = Workbook(buffer, {"in_memory": True})
    sheet = workbook.add_worksheet("corp.test")
    sheet.write(0, 0, "Computer")
    sheet.write(1, 0, "=1+1")
    sheet.write(1, 1, "https://example.test")
    workbook.close()
    return buffer.getvalue()


class EndpointDeliveryCase(TestCase):
    """A cached endpoint workbook from the earlier writer is never delivered as it is (review CW-EP-01)."""

    LOGIN = "Synthetic-Test-Login-1"

    def setUp(self):
        self.manager = UserFactory(password=self.LOGIN, role="manager")
        self.project = ProjectFactory()
        self.http = Client()
        self.assertTrue(self.http.login(username=self.manager.username, password=self.LOGIN))
        computers, systems_ood, wifi_count, error = ProjectWorkbookDataUpdate._parse_endpoint_csv(
            SimpleUploadedFile("endpoint.csv", ENDPOINT_CSV.encode("utf-8"))
        )
        self.assertIsNone(error)
        self.computers = computers
        self.legacy = legacy_workbook()

    def store(self, payload, computers=True):
        record = {"domain": "corp.test", "file_name": "endpoint.csv", "metrics_key": "corp.test"}
        if computers:
            record["computers"] = self.computers
        self.project.data_artifacts = {"endpoint": {"domains": [record], "metrics": {"corp.test": payload}}}
        self.project.save(update_fields=["data_artifacts"])

    def legacy_payload(self, content=None):
        return {
            "domain": "corp.test",
            "summary": {"total_computers": 3},
            "xlsx_filename": "endpoint_data_corp.xlsx",
            "xlsx_base64": base64.b64encode(content if content is not None else self.legacy).decode("ascii"),
        }

    def download(self):
        url = reverse("rolodex:project_endpoint_data_download", kwargs={"pk": self.project.pk})
        return self.http.get(url, {"domain": "corp.test"})

    def client_files(self):
        # Ghostwriter Libraries
        from ghostwriter.reporting.supplemental_export import SupplementalDocumentBuilder
        from ghostwriter.rolodex.models import Project

        files = dict(SupplementalDocumentBuilder(Project.objects.get(pk=self.project.pk)).build())
        return {name: content for name, content in files.items() if "Detailed Endpoint Findings" in name}

    def assert_literal(self, content):
        self.assertNotEqual(content, self.legacy)
        for part, xml in xl_parts(content).items():
            self.assertNotIn("<f>", xml, part)
            self.assertNotIn("<f ", xml, part)
            self.assertNotIn("hyperlink", xml.lower(), part)
        written = {value for row in values(content, "corp.test")[1:] for value in row}
        self.assertIn("=1+1", written)

    def missing(self):
        # Ghostwriter Libraries
        from ghostwriter.reporting.views2.report import ReportDetailView
        from ghostwriter.rolodex.models import Project

        project = Project.objects.get(pk=self.project.pk)
        scoping = dict(project.scoping or {})
        scoping["internal"] = dict(scoping.get("internal") or {}, selected=True, endpoint=True)
        Project.objects.filter(pk=project.pk).update(scoping=scoping)
        return ReportDetailView._build_missing_supplemental_files(Project.objects.get(pk=project.pk))

    def store_records(self, records, metrics=None):
        endpoint = {"domains": records}
        if metrics is not None:
            endpoint["metrics"] = metrics
        self.project.data_artifacts = {"endpoint": endpoint}
        self.project.save(update_fields=["data_artifacts"])

    def record(self, domain="corp.test", computers=True):
        record = {"domain": domain, "file_name": "endpoint.csv"}
        if computers is True:
            record["computers"] = self.computers
        elif computers is not None:
            record["computers"] = computers
        return record

    def assert_no_formula_or_link(self, content):
        for part, xml in xl_parts(content).items():
            self.assertNotIn("<f>", xml, part)
            self.assertNotIn("hyperlink", xml.lower(), part)


class EndpointCacheDeliveryTests(EndpointDeliveryCase):
    """A cached endpoint workbook from the earlier writer is never delivered as it is (review CW-EP-01)."""

    def test_the_legacy_workbook_itself_holds_a_formula_and_a_link(self):
        parts = xl_parts(self.legacy)
        self.assertTrue(any("<f>" in xml for xml in parts.values()))
        self.assertTrue(any("hyperlink" in xml.lower() for xml in parts.values()))

    def test_an_older_cache_is_built_again_for_the_analyst_and_the_client(self):
        self.store(self.legacy_payload())
        before = dict(self.project.data_artifacts)
        response = self.download()
        self.assertEqual(response.status_code, 200)
        self.assertIn('filename="endpoint_data_corp.xlsx"', response["Content-Disposition"])
        self.assert_literal(response.content)
        (content,) = self.client_files().values()
        self.assert_literal(content)
        # Nothing is written back.
        self.project.refresh_from_db()
        self.assertEqual(self.project.data_artifacts, before)

    def test_an_unreadable_cache_is_built_again_too(self):
        payload = self.legacy_payload()
        payload["xlsx_base64"] = "not base64 at all"
        self.store(payload)
        self.assert_literal(self.download().content)

    def test_a_cache_from_the_current_renderer_is_served_as_it_is(self):
        payload = ProjectWorkbookDataUpdate._build_endpoint_metrics_payload("corp.test", self.computers)
        self.assertEqual(payload["xlsx_renderer"], 2)
        self.store(payload)
        response = self.download()
        self.assertEqual(response.content, base64.b64decode(payload["xlsx_base64"]))
        self.assertEqual(list(self.client_files().values()), [response.content])

    def test_without_the_computers_the_older_workbook_is_served_to_nobody(self):
        self.store(self.legacy_payload(), computers=False)
        before = dict(self.project.data_artifacts)
        response = self.download()
        self.assertEqual(response.status_code, 302)
        messages = [str(message) for message in response.wsgi_request._messages]
        self.assertTrue(any("Upload the endpoint CSV for this domain again" in message for message in messages))
        self.assertEqual(self.client_files(), {})
        self.assertIn(
            "Endpoint CSV for corp.test (upload it again: its stored workbook predates the current format and is "
            "not delivered)",
            self.missing(),
        )
        # The older workbook is kept as it was.
        self.project.refresh_from_db()
        self.assertEqual(self.project.data_artifacts, before)

    def test_a_cache_that_decodes_but_is_no_workbook_is_built_again_or_refused(self):
        payload = self.legacy_payload(b"not a zip at all")
        payload["xlsx_renderer"] = 2
        self.store(payload)
        self.assert_literal(self.download().content)
        self.store(dict(payload), computers=False)
        self.assertEqual(self.download().status_code, 302)
        self.assertEqual(self.client_files(), {})

    def test_nothing_to_build_from_is_named_on_the_checklist(self):
        self.store({"domain": "corp.test", "summary": {}, "xlsx_filename": "x.xlsx"}, computers=False)
        self.assertIn(
            "Endpoint CSV for corp.test (upload it again: no workbook can be made from what is stored)", self.missing()
        )

    def test_the_checklist_builds_no_workbook(self):
        # Standard Libraries
        from unittest import mock

        self.store(self.legacy_payload())
        with mock.patch.object(ProjectWorkbookDataUpdate, "_build_endpoint_metrics_payload") as build:
            missing = self.missing()
        build.assert_not_called()
        self.assertFalse([line for line in missing if "corp.test" in line and "upload it again" in line])

    def test_a_rebuild_that_fails_does_not_fall_back_and_stops_the_bundle(self):
        # Standard Libraries
        from unittest import mock

        # Ghostwriter Libraries
        from ghostwriter.reporting.supplemental_export import SupplementalBuildError

        self.store(self.legacy_payload())
        with mock.patch.object(
            ProjectWorkbookDataUpdate, "_build_endpoint_metrics_payload", side_effect=ValueError("cell text")
        ):
            with mock.patch("ghostwriter.rolodex.views.logger") as log:
                response = self.download()
                with self.assertRaises(SupplementalBuildError) as raised:
                    self.client_files()
        self.assertEqual(response.status_code, 302)
        self.assertEqual(raised.exception.documents, ["Endpoint workbook (corp.test)"])
        self.assertNotIn("cell text", str(log.error.call_args))


class EndpointOwedDomainTests(EndpointDeliveryCase):
    """Every domain owed a workbook reaches the same checks, cached or not (review CW-EP-01, round 3)."""

    def test_kept_computers_without_a_cached_workbook_are_built_for_both_and_nothing_is_saved(self):
        for metrics in (None, {}):
            with self.subTest(metrics=metrics):
                self.store_records([self.record()], metrics)
                before = dict(self.project.data_artifacts)
                response = self.download()
                self.assertEqual(response.status_code, 200)
                self.assertIn("endpoint_data_", response["Content-Disposition"])
                self.assert_literal(response.content)
                (content,) = self.client_files().values()
                self.assert_literal(content)
                self.assertFalse([line for line in self.missing() if "corp.test" in line])
                self.project.refresh_from_db()
                self.assertEqual(self.project.data_artifacts, before)

    def test_mixed_cached_and_uncached_domains_whatever_the_case_of_their_keys(self):
        current = ProjectWorkbookDataUpdate._build_endpoint_metrics_payload("corp.test", self.computers)
        self.store_records(
            [self.record("Corp.Test"), self.record("lab.test")],
            {"CORP.TEST": current},
        )
        files = self.client_files()
        self.assertEqual(len(files), 2, sorted(files))
        by_domain = {name.rsplit(" - ", 1)[1][:-5]: content for name, content in files.items()}
        self.assertEqual(set(by_domain), {"corp.test", "lab.test"})
        self.assertEqual(by_domain["corp.test"], base64.b64decode(current["xlsx_base64"]))
        for content in by_domain.values():
            self.assert_no_formula_or_link(content)
        url = reverse("rolodex:project_endpoint_data_download", kwargs={"pk": self.project.pk})
        response = self.http.get(url, {"domain": "lab.test"})
        self.assertEqual(response.status_code, 200)
        self.assert_no_formula_or_link(response.content)

    def test_a_record_without_a_list_of_computers_gets_no_made_up_workbook(self):
        for computers in (None, "not a list", {"Computer": "x"}):
            with self.subTest(computers=computers):
                self.store_records([self.record(computers=computers)])
                response = self.download()
                self.assertEqual(response.status_code, 302)
                messages = [str(message) for message in response.wsgi_request._messages]
                self.assertTrue(any("No endpoint workbook can be made" in message for message in messages))
                self.assertEqual(self.client_files(), {})
                self.assertIn(
                    "Endpoint CSV for corp.test (upload it again: no workbook can be made from what is stored)",
                    self.missing(),
                )

    def test_a_file_with_no_computers_is_still_a_workbook(self):
        self.store_records([self.record(computers=[])])
        response = self.download()
        self.assertEqual(response.status_code, 200)
        self.assert_no_formula_or_link(response.content)
        self.assertEqual(len(self.client_files()), 1)

    def test_a_first_build_that_fails_is_reported_and_stops_the_bundle(self):
        # Ghostwriter Libraries
        from ghostwriter.reporting.supplemental_export import SupplementalBuildError

        self.store_records([self.record()])
        with mock.patch.object(
            ProjectWorkbookDataUpdate, "_build_endpoint_metrics_payload", side_effect=ValueError("cell text")
        ):
            response = self.download()
            with self.assertRaises(SupplementalBuildError) as raised:
                self.client_files()
        self.assertEqual(response.status_code, 302)
        messages = [str(message) for message in response.wsgi_request._messages]
        self.assertTrue(any("Unable to build the endpoint data file" in message for message in messages))
        self.assertEqual(raised.exception.documents, ["Endpoint workbook (corp.test)"])

    def test_the_project_page_survives_a_summary_that_cannot_be_built(self):
        self.store_records([self.record()])
        with mock.patch.object(
            ProjectWorkbookDataUpdate, "_build_endpoint_metrics_payload", side_effect=ValueError("cell text")
        ):
            response = self.http.get(reverse("rolodex:project_detail", kwargs={"pk": self.project.pk}))
        self.assertEqual(response.status_code, 200)


class EndpointCardTests(EndpointDeliveryCase):
    """The Processed Data tab offers every owed endpoint workbook, or says why not (review CW-EP-01, round 4)."""

    def page(self):
        # Standard Libraries
        import re

        response = self.http.get(reverse("rolodex:project_detail", kwargs={"pk": self.project.pk}))
        self.assertEqual(response.status_code, 200)
        cards = [card for card in response.context["processed_data_cards"] if card["type"] == "endpoint"]
        html = response.content.decode()
        base = reverse("rolodex:project_endpoint_data_download", kwargs={"pk": self.project.pk})
        links = sorted(re.findall(re.escape(base) + r'\?domain=([^"]+)"', html))
        return cards, links, html

    def follow(self, key):
        url = reverse("rolodex:project_endpoint_data_download", kwargs={"pk": self.project.pk})
        return self.http.get(url, {"domain": key})

    def stored(self):
        # Ghostwriter Libraries
        from ghostwriter.rolodex.models import Project

        return Project.objects.get(pk=self.project.pk).data_artifacts

    def test_a_file_with_no_computers_and_no_cached_workbook_has_its_download_on_the_card(self):
        self.store_records([self.record(computers=[])])
        before = self.stored()
        cards, links, _html = self.page()
        self.assertEqual(
            [(card["metrics_key"], card["has_file"], card["summary"]["total_computers"]) for card in cards],
            [("corp.test", True, 0)],
        )
        self.assertEqual(links, ["corp.test"])
        response = self.follow(links[0])
        self.assertEqual(response.status_code, 200)
        self.assert_no_formula_or_link(response.content)
        # Drawing the page stored nothing.
        self.assertEqual(self.stored(), before)

    def test_a_cached_workbook_kept_without_its_domain_record_has_its_download(self):
        current = ProjectWorkbookDataUpdate._build_endpoint_metrics_payload("lab.test", self.computers)
        self.store_records([], {"lab.test": current})
        cards, links, _html = self.page()
        self.assertEqual(links, ["lab.test"])
        self.assertEqual(cards[0]["summary"]["total_computers"], len(self.computers))
        response = self.follow("lab.test")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.content, base64.b64decode(current["xlsx_base64"]))

    def test_mixed_domains_in_any_case_have_one_download_each(self):
        current = ProjectWorkbookDataUpdate._build_endpoint_metrics_payload("corp.test", self.computers)
        older = ProjectWorkbookDataUpdate._build_endpoint_metrics_payload("old.test", self.computers)
        self.store_records(
            [self.record("Corp.Test"), self.record("lab.test", computers=[])],
            {"CORP.TEST": current, "Old.Test": older},
        )
        cards, links, _html = self.page()
        self.assertEqual(links, ["corp.test", "lab.test", "old.test"])
        self.assertEqual(
            sorted(card["label"] for card in cards),
            ["Endpoint Data - Corp.Test", "Endpoint Data - lab.test", "Endpoint Data - old.test"],
        )
        for key in links:
            with self.subTest(domain=key):
                response = self.follow(key)
                self.assertEqual(response.status_code, 200)
                self.assert_no_formula_or_link(response.content)

    def test_an_older_workbook_with_nothing_to_build_from_says_to_upload_again(self):
        # Ghostwriter Libraries
        from ghostwriter.rolodex.views import ENDPOINT_STORED_ONLY_MESSAGE

        self.store(self.legacy_payload(), computers=False)
        (card,), links, html = self.page()
        self.assertEqual(links, [])
        self.assertFalse(card["has_file"])
        self.assertEqual(card["workbook_note"], ENDPOINT_STORED_ONLY_MESSAGE)
        # Said on the card in place of the download, not as a wait for processing.
        self.assertIn(f'processed-workbook-note">{ENDPOINT_STORED_ONLY_MESSAGE}</p>', html)
        # The counts kept from the upload are still shown.
        self.assertEqual(card["summary"]["total_computers"], 3)

    def test_a_record_without_its_computers_says_so_and_shows_no_counts(self):
        # Ghostwriter Libraries
        from ghostwriter.rolodex.views import ENDPOINT_UNAVAILABLE_MESSAGE

        for computers in (None, "not a list"):
            with self.subTest(computers=computers):
                self.store_records([self.record(computers=computers)])
                (card,), links, html = self.page()
                self.assertEqual(links, [])
                self.assertTrue(card["summary_unavailable"])
                self.assertIn(f'processed-workbook-note">{ENDPOINT_UNAVAILABLE_MESSAGE}</p>', html)
                self.assertIn("not available", html)
                self.assertNotIn("Total Systems", html)

    def test_a_build_that_fails_on_download_names_the_domain(self):
        self.store_records([self.record("lab.test")])
        _cards, links, _html = self.page()
        self.assertEqual(links, ["lab.test"])
        with mock.patch.object(
            ProjectWorkbookDataUpdate, "_build_endpoint_metrics_payload", side_effect=ValueError("cell text")
        ):
            response = self.follow("lab.test")
        self.assertEqual(response.status_code, 302)
        shown = [str(message) for message in response.wsgi_request._messages]
        self.assertTrue(any("Unable to build the endpoint data file for lab.test" in message for message in shown))
        self.assertFalse(any("cell text" in message for message in shown))

    def test_the_card_counts_the_computers_without_making_a_workbook(self):
        self.store_records([self.record()])
        with mock.patch.object(
            ProjectWorkbookDataUpdate, "_render_endpoint_metrics_workbook", side_effect=AssertionError("made")
        ) as render:
            (card,), links, _html = self.page()
        render.assert_not_called()
        self.assertEqual(card["summary"]["total_computers"], len(self.computers))
        self.assertEqual(links, ["corp.test"])

    # Round 5: a count the card cannot know is said to be not available, never shown as 0.

    def counts_shown(self, html, label):
        """The counts the card of ``label`` shows, as the page writes them."""

        # Standard Libraries
        import re

        card = html[html.index(f"Endpoint Data - {label}") :]
        card = re.sub(r"\s+", " ", card[: card.index("</dl>")])
        pairs = re.findall(r'<dt class="col-6">([^<]+)</dt> <dd class="col-6 text-right">([^<]*)</dd>', card)
        return {label: value.strip() for label, value in pairs}

    def test_counts_a_cached_summary_does_not_hold_are_not_available(self):
        current = ProjectWorkbookDataUpdate._build_endpoint_metrics_payload("lab.test", self.computers)
        not_available = "not available"
        for summary, expected in (
            (None, None),
            ({}, None),
            ({"file_name": "old.csv"}, None),
            (
                {"total_computers": 12},
                {"Total Systems": "12", "Online Systems": not_available, "Systems OOD": not_available},
            ),
            (
                {"total_computers": 12, "online_count": None, "systems_ood": "3", "wifi_count": True},
                {"Total Systems": "12", "Online Systems": not_available, "Systems on WiFi": not_available},
            ),
            (
                {"total_computers": 0, "online_count": 0, "systems_ood": 0, "wifi_count": 0},
                {"Total Systems": "0", "Online Systems": "0", "Systems OOD": "0", "Systems on WiFi": "0"},
            ),
        ):
            with self.subTest(summary=summary):
                payload = dict(current)
                payload.pop("summary")
                if summary is not None:
                    payload["summary"] = summary
                self.store_records([], {"lab.test": payload})
                before = self.stored()
                (card,), links, html = self.page()
                # The workbook is delivered whatever the summary says.
                self.assertEqual(links, ["lab.test"])
                shown = self.counts_shown(html, "lab.test")
                if expected is None:
                    self.assertTrue(card["summary_unavailable"])
                    self.assertEqual(shown.get("Systems"), not_available)
                    self.assertNotIn("Total Systems", shown)
                else:
                    self.assertFalse(card["summary_unavailable"])
                    for label, value in expected.items():
                        self.assertEqual(shown[label], value, label)
                self.assertEqual(self.stored(), before)

    def test_an_incomplete_cached_summary_is_counted_from_the_kept_computers(self):
        current = ProjectWorkbookDataUpdate._build_endpoint_metrics_payload("corp.test", self.computers)
        full = dict(current["summary"])
        for computers, expected in ((True, full), ([], {"total_computers": 0, "online_count": 0})):
            with self.subTest(computers=bool(computers)):
                payload = dict(current, summary={"total_computers": 99})
                self.store_records([self.record(computers=computers)], {"corp.test": payload})
                before = self.stored()
                with mock.patch.object(
                    ProjectWorkbookDataUpdate,
                    "_render_endpoint_metrics_workbook",
                    side_effect=AssertionError("no workbook is made to draw a card"),
                ):
                    (card,), links, html = self.page()
                self.assertEqual(links, ["corp.test"])
                for key in ("total_computers", "online_count"):
                    self.assertEqual(card["summary"][key], expected[key], key)
                shown = self.counts_shown(html, "corp.test")
                self.assertEqual(shown["Total Systems"], str(expected["total_computers"]))
                self.assertNotIn("not available", shown.values())
                self.assertEqual(self.stored(), before)
