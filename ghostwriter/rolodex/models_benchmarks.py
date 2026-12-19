"""Cloud CIS benchmark results: the files a script wrote, their checks, and what an analyst decided.

Kept in tables of their own, not in ``Project.data_artifacts``: a check's
text can be long, an analyst's decision needs a history, and nothing here
belongs in the context a report template is rendered with. The rebuild puts
a summary of the counts in ``data_artifacts`` for the cards and the scores
(:mod:`ghostwriter.rolodex.benchmark_results`).
"""

# Django Imports
from django.db import models

STATUS_COMPLIANT = "Compliant"
STATUS_NOT_COMPLIANT = "Not-Compliant"
STATUS_NA = "N/A"
STATUS_UNKNOWN = "Unknown"
STATUS_MANUAL = "Manual"

# What a script can write, in the order the workbook's legend lists them.
SCRIPT_STATUSES = (STATUS_COMPLIANT, STATUS_NOT_COMPLIANT, STATUS_NA, STATUS_UNKNOWN, STATUS_MANUAL)
# A check the script could not decide. Only these can be given a status by an analyst.
REVIEWABLE_STATUSES = (STATUS_UNKNOWN, STATUS_MANUAL)
# What an analyst can decide.
FINAL_STATUSES = (STATUS_COMPLIANT, STATUS_NOT_COMPLIANT, STATUS_NA)

EVENT_SET = "set"
EVENT_CHANGED = "changed"
EVENT_RESET = "reset"
EVENT_CARRIED = "carried over"
EVENT_DROPPED = "dropped"
# A decision that could not be given to a check of the new file: the check's
# evidence changed, or the file holds more than one check it could belong to.
EVENT_HELD = "not carried"
# A long-details file was kept against a check, or replaced.
EVENT_DETAILS = "details file"
EVENT_ACTIONS = (
    EVENT_SET,
    EVENT_CHANGED,
    EVENT_RESET,
    EVENT_CARRIED,
    EVENT_DROPPED,
    EVENT_HELD,
    EVENT_DETAILS,
)


class BenchmarkResultFile(models.Model):
    """One result file of one benchmark area, for one run of a platform."""

    project = models.ForeignKey("rolodex.Project", on_delete=models.CASCADE, related_name="benchmark_files")
    platform = models.CharField(max_length=16)
    benchmark = models.CharField(max_length=32)
    area = models.CharField(max_length=64)
    # Whose environment the script ran against, as the file name gives it.
    run = models.CharField(max_length=255)
    file_name = models.CharField(max_length=255)
    sha256 = models.CharField(max_length=64)
    row_count = models.PositiveIntegerField(default=0)
    # Rows whose status was not one a script writes. They are held as Unknown.
    unread_statuses = models.PositiveIntegerField(default=0)
    # What the reader could not be sure of in this file: counts only, never
    # the file's text. Kept with the file so the card, the review, the
    # preview and the workbook can all say so, not only the upload's answer.
    parse_notes = models.JSONField(default=dict, blank=True)
    uploaded_by = models.CharField(max_length=150, blank=True)
    uploaded_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["platform", "run", "benchmark", "id"]
        unique_together = (("project", "platform", "benchmark", "area", "run"),)
        verbose_name = "Benchmark result file"
        verbose_name_plural = "Benchmark result files"

    def __str__(self):
        return f"{self.project_id}: {self.file_name}"


class BenchmarkCheck(models.Model):
    """One check of a result file, as the script wrote it, and the analyst's decision on it."""

    result_file = models.ForeignKey(BenchmarkResultFile, on_delete=models.CASCADE, related_name="checks")
    position = models.PositiveIntegerField()
    item = models.TextField()
    # The CIS recommendation number the item starts with. It is what a
    # decision is carried over on when the file is replaced.
    item_number = models.CharField(max_length=64, blank=True)
    level = models.CharField(max_length=4, blank=True)
    script_status = models.CharField(max_length=16)
    # Where this check starts or ends in the file could not be told for
    # certain. Its status is then held as Unknown, whatever the row said,
    # and ``status_as_read`` keeps what was read for the analyst to see.
    boundary_doubt = models.BooleanField(default=False)
    status_as_read = models.CharField(max_length=16, blank=True)
    details = models.TextField(blank=True)
    cis_controls = models.TextField(blank=True)
    # A check whose details the script wrote to a file of its own.
    external_file_name = models.CharField(max_length=255, blank=True)
    external_details = models.TextField(blank=True)
    review_status = models.CharField(max_length=16, blank=True)
    review_note = models.TextField(blank=True)
    reviewed_by = models.CharField(max_length=150, blank=True)
    reviewed_at = models.DateTimeField(null=True, blank=True)
    # A decision made on this check in the file this one replaced, where the
    # script's evidence has changed since. It is shown to the analyst and is
    # not the check's status: only saving a decision again makes it one.
    prior_status = models.CharField(max_length=16, blank=True)
    prior_note = models.TextField(blank=True)
    prior_by = models.CharField(max_length=150, blank=True)
    prior_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["result_file_id", "position"]
        indexes = [models.Index(fields=["result_file", "script_status"], name="rolodex_ben_result__3f1c6a_idx")]
        verbose_name = "Benchmark check"
        verbose_name_plural = "Benchmark checks"

    def __str__(self):
        return self.item[:80]

    @property
    def reviewable(self) -> bool:
        return self.script_status in REVIEWABLE_STATUSES

    @property
    def final_status(self) -> str:
        """The status the workbook shows: the analyst's where there is one, else the script's."""

        if self.reviewable and self.review_status in FINAL_STATUSES:
            return self.review_status
        return self.script_status

    @property
    def unresolved(self) -> bool:
        return self.final_status in REVIEWABLE_STATUSES


class BenchmarkCheckEvent(models.Model):
    """What was decided about a check, by whom and when.

    Not tied to a file row: replacing a file replaces its checks, and the
    history of the decisions made on them has to outlast that.
    """

    project = models.ForeignKey("rolodex.Project", on_delete=models.CASCADE, related_name="benchmark_events")
    platform = models.CharField(max_length=16)
    benchmark = models.CharField(max_length=32)
    area = models.CharField(max_length=64)
    run = models.CharField(max_length=255)
    item_number = models.CharField(max_length=64, blank=True)
    item = models.TextField(blank=True)
    action = models.CharField(max_length=16)
    from_status = models.CharField(max_length=16, blank=True)
    to_status = models.CharField(max_length=16, blank=True)
    note = models.TextField(blank=True)
    by = models.CharField(max_length=150, blank=True)
    at = models.DateTimeField(auto_now_add=True)
    # Which row of which file the event is about, and for a decision moved
    # from one file to the next, which row of which file it came from. The
    # digest and the row number say so after the file itself is gone. Empty
    # on events written before these were kept.
    file_sha256 = models.CharField(max_length=64, blank=True)
    position = models.PositiveIntegerField(null=True, blank=True)
    from_file_sha256 = models.CharField(max_length=64, blank=True)
    from_position = models.PositiveIntegerField(null=True, blank=True)

    class Meta:
        ordering = ["id"]
        indexes = [models.Index(fields=["project", "platform", "run"], name="rolodex_ben_project_9d2b47_idx")]
        verbose_name = "Benchmark check event"
        verbose_name_plural = "Benchmark check events"

    def __str__(self):
        return f"{self.action}: {self.item_number or self.item[:40]}"
