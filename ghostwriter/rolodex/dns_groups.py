"""Group a project's stored DNS findings into DNS and email issues for the report.

The report template prints two groups in place of its DNS and zone transfer
set-up blocks: email (SPF, DKIM, DMARC, BIMI, MTA-STS, TLS-RPT and the mail
server tests) and everything else. Both are worked out from the findings the
DNS upload already stored, so nothing new is uploaded or typed.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Mapping, Optional

# A finding belongs to the email group when its issue text names one of
# these. Everything else is a DNS finding.
EMAIL_ISSUE_PATTERN = re.compile(
    r"\b(spf|dkim|dmarc|bimi|mta-sts|tls-rpt|tlsrpt|mx|mail\s?servers?|open relay|open relays|starttls|smtp)\b"
    r"|port 25",
    re.IGNORECASE,
)

RESULT_PASS = "Pass"
RESULT_FAIL = "Fail"
RESULT_NOT_FOUND = "Not found"

# The checks of ``email_records`` and the words that name each in an issue.
_EMAIL_RECORD_CHECKS = (
    ("spf", re.compile(r"\bspf\b", re.IGNORECASE)),
    ("dkim", re.compile(r"\bdkim\b", re.IGNORECASE)),
    ("dmarc", re.compile(r"\bdmarc\b", re.IGNORECASE)),
    ("mta_sts", re.compile(r"\bmta-sts\b", re.IGNORECASE)),
    ("tls_rpt", re.compile(r"\btls-?rpt\b", re.IGNORECASE)),
    ("bimi", re.compile(r"\bbimi\b", re.IGNORECASE)),
)

# Checks the DNS report is known to run, so no finding means a pass. The
# others are reported only when a finding names them; without one the result
# is left empty rather than called a pass.
_CHECKS_ALWAYS_RUN = frozenset({"spf"})

_NOT_FOUND_PATTERN = re.compile(
    r"does not have|do not have|no \w[\w -]* record|not found|is missing|missing", re.IGNORECASE
)
_DMARC_POLICY_PATTERN = re.compile(r"\bp\s*=\s*(none|quarantine|reject)\b", re.IGNORECASE)


def is_email_issue(issue_text: Any) -> bool:
    """Return whether a DNS finding is about email."""

    return bool(EMAIL_ISSUE_PATTERN.search(str(issue_text or "")))


def _domain_entries(dns_issues: Any) -> List[Mapping[str, Any]]:
    if not isinstance(dns_issues, list):
        return []
    return [entry for entry in dns_issues if isinstance(entry, Mapping) and str(entry.get("domain") or "").strip()]


def _group(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    return {"count": len(rows), "rows": rows}


def build_dns_issue_groups(dns_issues: Any) -> Dict[str, Any]:
    """Return ``dns_issues`` and ``email_issues`` from the stored per-domain findings.

    Each group has ``count`` and ``rows``; a row is one issue with its
    ``finding``, ``impact``, ``recommendation`` and the ``domains`` it was
    found on, in the order the issues were first seen.
    """

    grouped: Dict[bool, Dict[str, Dict[str, Any]]] = {True: {}, False: {}}
    for entry in _domain_entries(dns_issues):
        domain = str(entry.get("domain")).strip()
        issues = entry.get("issues")
        for issue in issues if isinstance(issues, list) else []:
            if not isinstance(issue, Mapping):
                continue
            text = str(issue.get("issue") or "").strip()
            if not text:
                continue
            rows = grouped[is_email_issue(text)]
            row = rows.get(text)
            if row is None:
                row = {
                    "issue": text,
                    "finding": str(issue.get("finding") or ""),
                    "impact": str(issue.get("impact") or ""),
                    "recommendation": str(issue.get("recommendation") or ""),
                    "domains": [],
                }
                rows[text] = row
            if domain not in row["domains"]:
                row["domains"].append(domain)
    return {
        "dns_issues": _group(list(grouped[False].values())),
        "email_issues": _group(list(grouped[True].values())),
    }


def _check_result(check: str, pattern: "re.Pattern[str]", issue_texts: List[str]) -> str:
    named = [text for text in issue_texts if pattern.search(text)]
    if not named:
        return RESULT_PASS if check in _CHECKS_ALWAYS_RUN else ""
    if any(_NOT_FOUND_PATTERN.search(text) for text in named):
        return RESULT_NOT_FOUND
    return RESULT_FAIL


def _dmarc_policy(issue_texts: List[str]) -> Optional[str]:
    for text in issue_texts:
        if re.search(r"\bdmarc\b", text, re.IGNORECASE):
            match = _DMARC_POLICY_PATTERN.search(text)
            if match:
                return match.group(1).lower()
    return None


def build_email_records(dns_issues: Any) -> List[Dict[str, Any]]:
    """Return one row per domain with the result of each email record check.

    A result is ``Pass``, ``Fail`` or ``Not found``. The stored DNS data holds
    failed checks only, so a check the DNS report is not known to run has an
    empty result unless a finding names it.
    """

    records: List[Dict[str, Any]] = []
    for entry in _domain_entries(dns_issues):
        issues = entry.get("issues")
        texts = [
            str(issue.get("issue") or "")
            for issue in (issues if isinstance(issues, list) else [])
            if isinstance(issue, Mapping)
        ]
        row: Dict[str, Any] = {"domain": str(entry.get("domain")).strip()}
        for check, pattern in _EMAIL_RECORD_CHECKS:
            row[check] = _check_result(check, pattern, texts)
        row["dmarc_policy"] = _dmarc_policy(texts) or ""
        records.append(
            {key: row[key] for key in ("domain", "spf", "dkim", "dmarc", "dmarc_policy", "mta_sts", "tls_rpt", "bimi")}
        )
    return records


def build_dns_report_values(dns_issues: Any) -> Dict[str, Any]:
    """Return the three values the report reads beside the DNS workbook values."""

    values = build_dns_issue_groups(dns_issues)
    values["email_records"] = build_email_records(dns_issues)
    return values
