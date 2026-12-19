"""Part C review, finding CW-C04: a score's version names the rules that produced it.

The concurrency tests run on PostgreSQL with one connection per thread
(``TransactionTestCase``): a reader beside a writer, and writers beside
each other, under the database's own READ COMMITTED isolation.
"""

import csv
import io
import threading
from unittest import mock

from django.core.files.uploadedfile import SimpleUploadedFile
from django.db import connection, connections, transaction
from django.db.utils import OperationalError
from django.test import Client, TestCase, TransactionTestCase
from django.urls import reverse

from ghostwriter.factories import MgrFactory
from ghostwriter.rolodex.models import OptionScoringMode, ScoringRule, ScoringRuleRevision
from ghostwriter.rolodex.scoring.rules import (
    DEFAULT_RULES_VERSION,
    default_rules,
    default_rules_version,
    load_scoring_modes,
    load_scoring_rules,
    lock_option_rules,
    record_rules_change,
    replay_rules,
    rules_out_of_step,
    score_from_rules,
)

PASSWORD = "SuperNaturalReporting!"
KEY = ("internal", "sql")
OTHER = ("external", "web")
COLUMNS = ("area", "option", "metric", "position", "condition", "score", "explanation", "active")


def in_threads(*functions, timeout=60):
    """Run each function in its own thread, with its own database connection; return what they raised."""

    errors = []

    def run(function):
        try:
            function()
        except Exception as exc:  # pylint: disable=broad-except
            errors.append(exc)
        finally:
            connections.close_all()

    threads = [threading.Thread(target=run, args=(function,)) for function in functions]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout)
    alive = [thread for thread in threads if thread.is_alive()]
    if alive:
        errors.append(AssertionError(f"{len(alive)} thread(s) did not finish"))
    return errors


def set_only_rule(score, label):
    """Replace the option's rules with one rule, as one change. Returns the version written."""

    with transaction.atomic():
        lock_option_rules([KEY])
        ScoringRule.objects.filter(area=KEY[0], option=KEY[1]).delete()
        ScoringRule.objects.create(area=KEY[0], option=KEY[1], metric="score", position=1, condition="true",
                                   score=score, explanation=label)
        return record_rules_change(*KEY)


def version_number(label):
    return int(str(label).rsplit("-", 1)[-1])


class ConcurrentRuleTests(TransactionTestCase):
    def test_a_reader_never_sees_one_versions_rules_with_anothers_number(self):
        # Every version's only rule says which version it is. A reader that
        # paired version N's rules with version N+1's number would show it.
        set_only_rule(1, "v1")
        stop = threading.Event()
        seen = []
        mismatches = []

        def write():
            try:
                for _ in range(120):
                    with transaction.atomic():
                        lock_option_rules([KEY])
                        latest = ScoringRuleRevision.objects.filter(area=KEY[0], option=KEY[1]).count()
                        number = latest + 1
                        ScoringRule.objects.filter(area=KEY[0], option=KEY[1]).update(
                            score=1 + number % 6, explanation=f"v{number}"
                        )
                        self.assertEqual(record_rules_change(*KEY), number)
            finally:
                stop.set()

        def read():
            while not stop.is_set():
                stored = load_scoring_rules()
                label = stored["versions"][KEY]
                rules = stored["rules"][KEY]
                number = version_number(label)
                seen.append(number)
                if len(rules) != 1 or rules[0]["explanation"] != f"v{number}" or (
                    number > 1 and rules[0]["score"] != 1 + number % 6
                ):
                    mismatches.append((label, rules))

        errors = in_threads(write, read, read, read)
        self.assertEqual(errors, [])
        self.assertEqual(mismatches, [])
        self.assertGreater(len(set(seen)), 1)
        self.assertEqual(ScoringRuleRevision.objects.filter(area=KEY[0], option=KEY[1]).count(), 121)

    def test_a_change_that_is_not_committed_yet_is_not_read_in_part(self):
        set_only_rule(1, "v1")
        changed = threading.Event()
        release = threading.Event()
        during = {}

        def write():
            with transaction.atomic():
                lock_option_rules([KEY])
                ScoringRule.objects.filter(area=KEY[0], option=KEY[1]).update(score=6, explanation="v2")
                record_rules_change(*KEY)
                changed.set()
                release.wait(30)

        def read():
            changed.wait(30)
            try:
                stored = load_scoring_rules()
                during["version"] = stored["versions"][KEY]
                during["rules"] = [(rule["score"], rule["explanation"]) for rule in stored["rules"][KEY]]
            finally:
                release.set()

        self.assertEqual(in_threads(write, read), [])
        # The writer had changed the rows and written version 2, uncommitted: the reader has version 1, whole.
        self.assertEqual((during["version"], during["rules"]), ("rules-1", [(1, "v1")]))
        after = load_scoring_rules()
        self.assertEqual((after["versions"][KEY], after["rules"][KEY][0]["explanation"]), ("rules-2", "v2"))

    def test_changes_to_one_option_at_once_get_one_version_each(self):
        writers = 8
        start = threading.Barrier(writers)

        def add(position):
            def run():
                start.wait(30)
                with transaction.atomic():
                    lock_option_rules([KEY])
                    ScoringRule.objects.create(area=KEY[0], option=KEY[1], metric="score", position=position,
                                               condition=f"listeners > {position}", score=2,
                                               explanation=f"rule {position}")
                    record_rules_change(*KEY)
            return run

        errors = in_threads(*[add(position) for position in range(1, writers + 1)])
        self.assertEqual(errors, [])
        revisions = list(ScoringRuleRevision.objects.filter(area=KEY[0], option=KEY[1]).order_by("version"))
        self.assertEqual([revision.version for revision in revisions], list(range(1, writers + 1)))
        # Each version holds one rule more than the one before: no change was lost or doubled.
        self.assertEqual([len(revision.rules) for revision in revisions], list(range(1, writers + 1)))
        final = load_scoring_rules()
        self.assertEqual(final["versions"][KEY], f"rules-{writers}")
        self.assertEqual(len(final["rules"][KEY]), writers)
        self.assertEqual(set(ScoringRule.objects.filter(area=KEY[0], option=KEY[1]).values_list("version", flat=True)),
                         {writers})
        self.assertEqual(rules_out_of_step(), [])

    def test_changes_to_several_options_at_once_do_not_deadlock(self):
        start = threading.Barrier(2)

        def both(keys):
            def run():
                start.wait(30)
                for _ in range(15):
                    with transaction.atomic():
                        # Given in opposite orders; taken in one order.
                        lock_option_rules(keys)
                        for area, option in keys:
                            record_rules_change(area, option)
            return run

        self.assertEqual(in_threads(both([KEY, OTHER]), both([OTHER, KEY])), [])
        for area, option in (KEY, OTHER):
            versions = list(ScoringRuleRevision.objects.filter(area=area, option=option).order_by("version")
                            .values_list("version", flat=True))
            self.assertEqual(versions, list(range(1, 31)))

    def test_the_first_version_of_an_option_is_safe_to_write_twice_at_once(self):
        start = threading.Barrier(4)

        def first():
            start.wait(30)
            with transaction.atomic():
                record_rules_change(*KEY)

        self.assertEqual(in_threads(first, first, first, first), [])
        self.assertEqual(sorted(ScoringRuleRevision.objects.values_list("version", flat=True)), [1, 2, 3, 4])

    def test_the_lock_is_refused_outside_a_transaction(self):
        with self.assertRaises(RuntimeError):
            lock_option_rules([KEY])
        self.assertEqual(connection.vendor, "postgresql")


class ConcurrentScreenTests(TransactionTestCase):
    """The same through the screens, each request on its own connection."""

    def setUp(self):
        self.user = MgrFactory(password=PASSWORD)

    def signed_in(self):
        client = Client()
        self.assertTrue(client.login(username=self.user.username, password=PASSWORD))
        return client

    def add(self, client, position, results):
        def run():
            response = client.post(
                reverse("rolodex:scoring_rule_add"),
                {"option_id": "internal.sql", "metric": "score", "position": position,
                 "condition": f"listeners > {position}", "score": 3, "explanation": "x", "active": "on"},
            )
            results.append(response.status_code)
        return run

    def test_two_people_adding_rules_at_once(self):
        results = []
        clients = [self.signed_in() for _ in range(4)]
        errors = in_threads(*[self.add(client, position, results) for position, client in enumerate(clients, 1)])
        self.assertEqual(errors, [])
        self.assertEqual(sorted(results), [302, 302, 302, 302])
        revisions = list(ScoringRuleRevision.objects.filter(area="internal", option="sql").order_by("version"))
        self.assertEqual([revision.version for revision in revisions], [1, 2, 3, 4])
        self.assertEqual([len(revision.rules) for revision in revisions], [1, 2, 3, 4])
        self.assertTrue(all(revision.changed_by_id == self.user.pk for revision in revisions))

    def test_two_people_taking_the_same_position_at_once(self):
        results = []
        clients = [self.signed_in() for _ in range(3)]
        errors = in_threads(*[self.add(client, 1, results) for client in clients])
        self.assertEqual(errors, [])
        # One is saved. The others are told, and nothing of theirs is kept.
        self.assertEqual(sorted(results), [200, 200, 302])
        self.assertEqual(ScoringRule.objects.filter(area="internal", option="sql").count(), 1)
        self.assertEqual(list(ScoringRuleRevision.objects.values_list("version", flat=True)), [1])
        self.assertEqual(rules_out_of_step(), [])

    def test_an_import_beside_an_edit_and_a_delete(self):
        first = set_only_rule(2, "first")
        self.assertEqual(first, 1)
        rule = ScoringRule.objects.get(area="internal", option="sql")
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(COLUMNS)
        writer.writerow(["internal", "sql", "score", 1, "listeners > 0", 4, "imported one", "yes"])
        writer.writerow(["internal", "sql", "score", 2, "listeners == 0", 1, "imported two", "yes"])
        content = buffer.getvalue().encode("utf-8")
        importer, editor, deleter = self.signed_in(), self.signed_in(), self.signed_in()
        start = threading.Barrier(3)
        results = {}

        def do_import():
            start.wait(30)
            upload = SimpleUploadedFile("rules.csv", content, content_type="text/csv")
            results["import"] = importer.post(reverse("rolodex:scoring_rule_import"), {"csv_file": upload}).status_code

        def do_edit():
            start.wait(30)
            results["edit"] = editor.post(
                reverse("rolodex:scoring_rule_edit", kwargs={"pk": rule.pk}),
                {"option_id": "internal.sql", "metric": "score", "position": 1, "condition": "listeners > 5",
                 "score": 5, "explanation": "edited", "active": "on"},
            ).status_code

        def do_delete():
            start.wait(30)
            results["delete"] = deleter.post(
                reverse("rolodex:scoring_rule_delete", kwargs={"pk": rule.pk})
            ).status_code

        self.assertEqual(in_threads(do_import, do_edit, do_delete), [])
        # Whatever the order, each change that happened got the next version, whole.
        versions = list(ScoringRuleRevision.objects.filter(area="internal", option="sql").order_by("version")
                        .values_list("version", flat=True))
        self.assertEqual(versions, list(range(1, len(versions) + 1)))
        self.assertGreaterEqual(len(versions), 2)
        stored = load_scoring_rules()
        self.assertEqual(stored["versions"][("internal", "sql")], f"rules-{versions[-1]}")
        table = sorted(ScoringRule.objects.filter(area="internal", option="sql")
                       .values_list("position", "condition", "score", "explanation"))
        self.assertEqual(sorted((rule["position"], rule["condition"], rule["score"], rule["explanation"])
                                for rule in stored["rules"][("internal", "sql")]), table)
        self.assertEqual(rules_out_of_step(), [])
        self.assertNotIn(500, results.values())


def waiting_for_a_lock():
    """How many sessions are waiting for an advisory lock right now."""

    with connection.cursor() as cursor:
        cursor.execute("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted")
        return cursor.fetchone()[0]


class StaleEditConcurrencyTests(TransactionTestCase):
    """An edit that waits for the option's lock while another change removes or replaces its rule.

    Review round 2, CW-C04. The edit's form was filled in from the rule as
    it was. When the lock is its, the rule is read again: saving a rule
    that has gone would put it back.
    """

    def setUp(self):
        self.user = MgrFactory(password=PASSWORD)
        set_only_rule(2, "first")
        self.rule = ScoringRule.objects.get(area="internal", option="sql")

    def signed_in(self):
        client = Client()
        self.assertTrue(client.login(username=self.user.username, password=PASSWORD))
        return client

    def edit_while(self, change):
        """Run ``change`` under the option's lock and post an edit that has to wait for it. Return the response."""

        editor = self.signed_in()
        holding = threading.Event()
        result = {}

        def holder():
            with transaction.atomic():
                lock_option_rules([KEY])
                change()
                holding.set()
                # Commit only once the edit is known to be waiting behind this change.
                for _ in range(600):
                    if waiting_for_a_lock():
                        break
                    threading.Event().wait(0.05)
                else:
                    raise AssertionError("the edit never waited for the lock")

        def edit():
            holding.wait(30)
            result["response"] = editor.post(
                reverse("rolodex:scoring_rule_edit", kwargs={"pk": self.rule.pk}),
                {"option_id": "internal.sql", "metric": "score", "position": 1, "condition": "listeners > 5",
                 "score": 5, "explanation": "edited", "active": "on", "expected_version": 1},
            )

        self.assertEqual(in_threads(holder, edit), [])
        return result["response"]

    def test_a_delete_that_commits_while_the_edit_waits(self):
        def delete():
            ScoringRule.objects.filter(pk=self.rule.pk).delete()
            record_rules_change(*KEY)

        response = self.edit_while(delete)
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "was removed while it was being edited")
        # The rule is not back, and the edit wrote no version.
        self.assertFalse(ScoringRule.objects.filter(area="internal", option="sql").exists())
        revisions = list(ScoringRuleRevision.objects.filter(area="internal", option="sql").order_by("version"))
        self.assertEqual([(revision.version, len(revision.rules)) for revision in revisions], [(1, 1), (2, 0)])
        stored = load_scoring_rules()
        self.assertEqual((stored["versions"][KEY], stored["rules"][KEY]), ("rules-2", []))
        self.assertEqual(rules_out_of_step(), [])

    def test_an_import_that_replaces_the_rules_while_the_edit_waits(self):
        def replace():
            ScoringRule.objects.filter(area="internal", option="sql").delete()
            ScoringRule.objects.create(area="internal", option="sql", metric="score", position=1,
                                       condition="listeners > 0", score=4, explanation="imported")
            record_rules_change(*KEY)

        response = self.edit_while(replace)
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "was removed while it was being edited")
        self.assertEqual(list(ScoringRule.objects.filter(area="internal", option="sql")
                              .values_list("condition", "score", "explanation")), [("listeners > 0", 4, "imported")])
        self.assertEqual(list(ScoringRuleRevision.objects.filter(area="internal", option="sql")
                              .order_by("version").values_list("version", flat=True)), [1, 2])

    def test_another_change_to_the_option_while_the_edit_waits(self):
        def add_another():
            ScoringRule.objects.create(area="internal", option="sql", metric="score", position=2,
                                       condition="listeners == 0", score=1, explanation="added")
            record_rules_change(*KEY)

        response = self.edit_while(add_another)
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "were changed after this page was opened")
        self.rule.refresh_from_db()
        self.assertEqual((self.rule.condition, self.rule.score, self.rule.explanation, self.rule.version),
                         ("true", 2, "first", 2))
        self.assertEqual(ScoringRuleRevision.objects.filter(area="internal", option="sql").count(), 2)

    def test_an_edit_nothing_got_in_the_way_of_is_saved(self):
        response = self.signed_in().post(
            reverse("rolodex:scoring_rule_edit", kwargs={"pk": self.rule.pk}),
            {"option_id": "internal.sql", "metric": "score", "position": 1, "condition": "listeners > 5",
             "score": 5, "explanation": "edited", "active": "on", "expected_version": 1},
        )
        self.assertEqual(response.status_code, 302)
        self.rule.refresh_from_db()
        self.assertEqual((self.rule.condition, self.rule.version), ("listeners > 5", 2))


class RevisionReadTests(TestCase):
    """What the scorers are given, and how a stored version is explained later."""

    @classmethod
    def setUpTestData(cls):
        cls.user = MgrFactory(password=PASSWORD)

    def setUp(self):
        self.client_auth = Client()
        self.assertTrue(self.client_auth.login(username=self.user.username, password=PASSWORD))

    def test_the_reviews_interleaving_cannot_pair_old_rules_with_a_new_number(self):
        set_only_rule(1, "v1")
        # The rows are changed and the next revision is written between any
        # two reads the loader makes. It reads the revision, which is whole.
        real = ScoringRuleRevision.objects.order_by

        def order_by_then_change(*args, **kwargs):
            queryset = real(*args, **kwargs)
            ScoringRule.objects.filter(area=KEY[0], option=KEY[1]).update(score=6, explanation="v2")
            return queryset

        with mock.patch.object(ScoringRuleRevision.objects, "order_by", side_effect=order_by_then_change):
            stored = load_scoring_rules()
        self.assertEqual(stored["versions"][KEY], "rules-1")
        self.assertEqual([(rule["score"], rule["explanation"]) for rule in stored["rules"][KEY]], [(1, "v1")])

    def test_rows_changed_outside_the_screens_are_not_in_effect_and_are_pointed_out(self):
        set_only_rule(1, "v1")
        ScoringRule.objects.filter(area=KEY[0], option=KEY[1]).update(score=6)
        stored = load_scoring_rules()
        self.assertEqual((stored["versions"][KEY], stored["rules"][KEY][0]["score"]), ("rules-1", 1))
        self.assertEqual(rules_out_of_step(), ["internal.sql"])
        response = self.client_auth.get(reverse("rolodex:scoring_rules"))
        self.assertContains(response, "changed outside these screens")
        # Saving one on its screen records them as the next version.
        rule = ScoringRule.objects.get(area=KEY[0], option=KEY[1])
        response = self.client_auth.post(
            reverse("rolodex:scoring_rule_edit", kwargs={"pk": rule.pk}),
            {"option_id": "internal.sql", "metric": "score", "position": 1, "condition": "true", "score": 6,
             "explanation": "v1", "active": "on"},
        )
        self.assertEqual(response.status_code, 302)
        stored = load_scoring_rules()
        self.assertEqual((stored["versions"][KEY], stored["rules"][KEY][0]["score"]), ("rules-2", 6))
        self.assertEqual(rules_out_of_step(), [])

    def edit(self, rule, **changes):
        data = {"option_id": "internal.sql", "metric": "score", "position": 1, "condition": "true", "score": 3,
                "explanation": "edited", "active": "on"}
        data.update(changes)
        return self.client_auth.post(reverse("rolodex:scoring_rule_edit", kwargs={"pk": rule.pk}), data)

    def test_the_edit_page_carries_the_version_it_was_opened_at(self):
        set_only_rule(1, "v1")
        rule = ScoringRule.objects.get(area=KEY[0], option=KEY[1])
        response = self.client_auth.get(reverse("rolodex:scoring_rule_edit", kwargs={"pk": rule.pk}))
        self.assertContains(response, 'name="expected_version" value="1"')
        self.assertEqual(response.context["form"]["expected_version"].value(), 1)

    def test_an_edit_from_a_page_opened_before_another_change_is_refused(self):
        set_only_rule(1, "v1")
        rule = ScoringRule.objects.get(area=KEY[0], option=KEY[1])
        # Someone else adds a rule: the option's rules are now version 2.
        with transaction.atomic():
            ScoringRule.objects.create(area=KEY[0], option=KEY[1], metric="score", position=2,
                                       condition="listeners == 0", score=1, explanation="added")
            record_rules_change(*KEY)
        response = self.edit(rule, expected_version=1)
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "were changed after this page was opened")
        rule.refresh_from_db()
        self.assertEqual((rule.score, rule.explanation), (1, "v1"))
        self.assertEqual(ScoringRuleRevision.objects.filter(area=KEY[0], option=KEY[1]).count(), 2)
        # Opened again, it carries the version as it is now, and the edit is saved as the next one.
        page = self.client_auth.get(reverse("rolodex:scoring_rule_edit", kwargs={"pk": rule.pk}))
        current = page.context["form"]["expected_version"].value()
        self.assertEqual(current, 2)
        self.assertEqual(self.edit(rule, expected_version=current).status_code, 302)
        rule.refresh_from_db()
        self.assertEqual((rule.score, rule.version), (3, 3))
        # A version that is not a number is a form error, not a save.
        self.assertEqual(self.edit(rule, expected_version="latest").status_code, 200)
        self.assertEqual(ScoringRuleRevision.objects.filter(area=KEY[0], option=KEY[1]).count(), 3)

    def test_an_edit_of_a_rule_that_is_gone_saves_nothing(self):
        # The removal itself, committed by another request while this one
        # waits, is in StaleEditConcurrencyTests. Here: what the view does
        # once it finds the rule gone under its lock.
        set_only_rule(1, "v1")
        rule = ScoringRule.objects.get(area=KEY[0], option=KEY[1])
        from ghostwriter.rolodex import views_matrices

        real = views_matrices.lock_option_rules
        seen = {}

        def removed_while_waiting(keys):
            ScoringRule.objects.filter(pk=rule.pk).delete()
            seen["gone"] = not ScoringRule.objects.filter(pk=rule.pk).exists()
            return real(keys)

        with mock.patch.object(views_matrices, "lock_option_rules", side_effect=removed_while_waiting):
            response = self.edit(rule)
        self.assertTrue(seen["gone"])
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "was removed while it was being edited")
        # Nothing of the edit was written: no rule with its values, no new version.
        self.assertFalse(ScoringRule.objects.filter(explanation="edited").exists())
        self.assertEqual(ScoringRuleRevision.objects.filter(area=KEY[0], option=KEY[1]).count(), 1)

    def test_rows_with_no_revision_are_scored_as_they_are(self):
        ScoringRule.objects.create(area=KEY[0], option=KEY[1], metric="score", position=1, condition="true",
                                   score=3, explanation="By hand.")
        stored = load_scoring_rules()
        self.assertEqual((stored["versions"][KEY], stored["rules"][KEY][0]["score"]), ("rules-0", 3))
        self.assertEqual(rules_out_of_step(), [])

    def test_an_option_nobody_configured_takes_the_shipped_rules(self):
        stored = load_scoring_rules()
        self.assertEqual(stored["versions"][KEY], default_rules_version(*KEY))
        self.assertEqual(stored["rules"][KEY], default_rules()[KEY])

    def test_deleting_every_rule_does_not_bring_the_shipped_ones_back(self):
        set_only_rule(1, "v1")
        rule = ScoringRule.objects.get(area=KEY[0], option=KEY[1])
        response = self.client_auth.post(reverse("rolodex:scoring_rule_delete", kwargs={"pk": rule.pk}))
        self.assertEqual(response.status_code, 302)
        stored = load_scoring_rules()
        self.assertEqual((stored["versions"][KEY], stored["rules"][KEY]), ("rules-2", []))
        self.assertIsNone(score_from_rules({"listeners": 0}, stored["rules"][KEY], stored["versions"][KEY]).aggregate)
        # Deleting it again changes nothing and writes no version.
        again = self.client_auth.post(reverse("rolodex:scoring_rule_delete", kwargs={"pk": rule.pk}), follow=True)
        self.assertIn("no longer exists", " ".join(str(message) for message in again.context["messages"]))
        self.assertEqual(ScoringRuleRevision.objects.filter(area=KEY[0], option=KEY[1]).count(), 2)

    def test_a_rule_stays_with_its_option_on_an_edit(self):
        set_only_rule(1, "v1")
        rule = ScoringRule.objects.get(area=KEY[0], option=KEY[1])
        self.client_auth.post(
            reverse("rolodex:scoring_rule_edit", kwargs={"pk": rule.pk}),
            {"option_id": "external.web", "metric": "score", "position": 1, "condition": "true", "score": 2,
             "explanation": "moved?", "active": "on"},
        )
        rule.refresh_from_db()
        self.assertEqual((rule.area, rule.option), KEY)
        self.assertFalse(ScoringRuleRevision.objects.filter(area="external", option="web").exists())
        self.assertEqual(rules_out_of_step(), [])

    def test_every_stored_version_can_be_worked_out_again(self):
        set_only_rule(2, "first")
        with transaction.atomic():
            ScoringRule.objects.filter(area=KEY[0], option=KEY[1]).delete()
            ScoringRule.objects.create(area=KEY[0], option=KEY[1], metric="score", position=1,
                                       condition="listeners > 0", score=5, explanation="{listeners} listeners.")
            ScoringRule.objects.create(area=KEY[0], option=KEY[1], metric="score", position=2,
                                       condition="listeners == 0", score=1, explanation="None.")
            record_rules_change(*KEY)
        inputs = {"listeners": 3}
        first = replay_rules(KEY[0], KEY[1], "rules-1", inputs)
        second = replay_rules(KEY[0], KEY[1], "rules-2", inputs)
        self.assertEqual((first.aggregate, first.explanations["score"], first.extra["rule_version"]),
                         (2.0, "first", "rules-1"))
        self.assertEqual((second.aggregate, second.explanations["score"], second.extra["rule_version"]),
                         (5.0, "3 listeners.", "rules-2"))
        self.assertEqual(replay_rules(KEY[0], KEY[1], 2, inputs).aggregate, 5.0)
        clean = dict.fromkeys(
            ("weak_creds", "open_data_stores", "sql_elevated", "internet_exposed", "unsupported", "unencrypted",
             "sql_login_allowed", "listeners"), 0)
        shipped = replay_rules(KEY[0], KEY[1], default_rules_version(*KEY), clean)
        self.assertEqual(shipped.aggregate, 1.0)
        # The rules of a release that is not named, or of another release, are not guessed at.
        self.assertIsNone(replay_rules(KEY[0], KEY[1], DEFAULT_RULES_VERSION, clean))
        self.assertIsNone(replay_rules(KEY[0], KEY[1], DEFAULT_RULES_VERSION + ".000000000000", clean))
        self.assertIsNone(replay_rules(KEY[0], KEY[1], "rules-0", clean))
        self.assertIsNone(replay_rules(KEY[0], KEY[1], "rules-9", inputs))
        self.assertIsNone(replay_rules(KEY[0], KEY[1], "nonsense", inputs))

    def test_a_database_that_cannot_be_read_is_an_error_not_the_shipped_rules(self):
        set_only_rule(6, "ours")
        with mock.patch.object(ScoringRuleRevision.objects, "order_by", side_effect=OperationalError("down")):
            with self.assertRaises(OperationalError):
                load_scoring_rules()
        OptionScoringMode.objects.create(area=KEY[0], option=KEY[1], mode="prefill")
        with mock.patch.object(OptionScoringMode.objects, "values_list", side_effect=OperationalError("down")):
            with self.assertRaises(OperationalError):
                load_scoring_modes()
        # And afterwards the connection still works and gives what was configured.
        self.assertEqual(load_scoring_rules()["rules"][KEY][0]["score"], 6)
        self.assertEqual(load_scoring_modes()[KEY], "prefill")
