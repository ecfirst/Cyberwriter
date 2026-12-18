"""Flatten ``Project.cap`` into one row per issue and system.

The Corrective Action Plan spreadsheet (``report/xlsx.py``) and the Express
findings summary (``rolodex/express_findings.py``) both read the CAP through
:func:`collect_cap_rows`, so a finding carries the same score in each.
"""

# Standard Libraries
import re
from typing import Any, Callable, Dict, List, Optional

# CAP section -> the scoping (area, option) its issues belong to. Nexpose is
# not listed: its entries merge the external, internal and IoT scans, so the
# caller works out the area from the scan metrics.
CAP_SECTION_SCOPE: Dict[str, tuple] = {
    "dns": ("external", "dns"),
    "osint": ("external", "osint"),
    "web": ("external", "web"),
    "sql": ("internal", "sql"),
    "snmp": ("internal", "snmp"),
    "shares": ("internal", "shares"),
    "virt_backup": ("internal", "virt_backup"),
    "entra_identity": ("iam", "entra_identity"),
    "endpoint": ("internal", "endpoint"),
    "password": ("iam", "password"),
    "ad": ("iam", "ad"),
    "ad_attack_paths": ("iam", "ad_attack_paths"),
    "wireless": ("wireless", "walkthru"),
    "firewall": ("firewall", "configuration"),
}

PRIORITY_HIGH = "High Priority"
PRIORITY_MEDIUM = "Med Priority"
PRIORITY_LOWER = "Lower Priority"

DEFAULT_PRIORITY_RULES = {"high": 8.0, "med": 4.0}
PRIORITY_OVERRIDES = {
    "firewall": {"high": 7.0, "med": 4.0},
    "web": {"high": 8.0, "med": 5.0},
}

_SYSTEM_SPLIT_RE = re.compile(r"[\n,;]+")


def stringify(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (list, tuple, set)):
        parts = [stringify(item) for item in value if item not in (None, "")]
        return ", ".join(part for part in parts if part)
    return str(value).strip()


def coerce_score(score: Any) -> Optional[float]:
    if isinstance(score, bool):
        return float(score)
    if isinstance(score, (int, float)):
        return float(score)
    if isinstance(score, str):
        text = score.strip()
        if not text:
            return None
        try:
            return float(text)
        except ValueError:
            return None
    return None


def determine_priority(section_name: str, numeric_score: Optional[float]) -> str:
    """Return the CAP sheet a score belongs on for its section."""

    if numeric_score is None:
        return PRIORITY_LOWER
    rules = PRIORITY_OVERRIDES.get(section_name, DEFAULT_PRIORITY_RULES)
    if numeric_score >= rules["high"]:
        return PRIORITY_HIGH
    if numeric_score >= rules["med"]:
        return PRIORITY_MEDIUM
    return PRIORITY_LOWER


def _system_names(value: Any) -> List[str]:
    """Split a systems, devices or hosts value into individual names."""

    if value in (None, ""):
        return []
    if isinstance(value, (list, tuple, set)):
        names: List[str] = []
        for item in value:
            names.extend(_system_names(item))
        return names
    return [part.strip() for part in _SYSTEM_SPLIT_RE.split(str(value)) if part.strip()]


def _combine_labels(first: Any, second: Any) -> str:
    first_text = stringify(first)
    second_text = stringify(second)
    if first_text and second_text:
        return f"{first_text}: {second_text}"
    return first_text or second_text


def _build_policy_recommendation(policy_details: Dict[str, Any]) -> str:
    lines: List[str] = []
    for key, value in policy_details.items():
        if key == "score" or value in (None, ""):
            continue
        text = stringify(value)
        if text:
            lines.append(text)
    return "\n".join(lines)


class _Collector:
    def __init__(self, include_unscored_text: bool):
        self.rows: List[Dict[str, Any]] = []
        self.include_unscored_text = include_unscored_text

    def add(
        self,
        section: str,
        score: Any,
        system: str,
        issue: str,
        recommendation: str,
        systems: Optional[List[str]] = None,
    ) -> None:
        self.rows.append(
            {
                "section": section,
                "score": score,
                "numeric_score": coerce_score(score),
                "system": system,
                # Names of the individual systems, where the CAP records them.
                # Empty for a generic label such as "Various Systems".
                "systems": list(systems or []),
                "issue": issue,
                "recommendation": recommendation,
            }
        )

    def issue_entry(self, section: str, issue_name: Any, system_value: str, entry: Any, named: bool) -> None:
        system_text = stringify(system_value)
        systems = [system_text] if named and system_text else []
        if isinstance(entry, dict):
            self.add(
                section,
                entry.get("score"),
                system_text,
                stringify(issue_name),
                stringify(entry.get("recommendation")),
                systems,
            )
        elif self.include_unscored_text and isinstance(entry, str) and entry.strip():
            # A CAP entry held as text only (DNS). It has no score, so the
            # spreadsheet leaves it out; the findings summary ranks it last.
            self.add(section, None, system_text, stringify(issue_name), entry.strip(), systems)

    def issue_entries(
        self, section: str, issue_map: Any, system_func: Callable[[str], str], named: bool = False
    ) -> None:
        if not isinstance(issue_map, dict):
            return
        for issue_name, entry in issue_map.items():
            self.issue_entry(section, issue_name, system_func(issue_name), entry, named)

    def domain_issue_map(self, section: str, domain_map: Any) -> None:
        if not isinstance(domain_map, dict):
            return
        for domain, issues in domain_map.items():
            if not isinstance(issues, dict):
                continue
            label = stringify(domain)
            self.issue_entries(section, issues, lambda _issue, label=label: label, named=True)

    # -- one method per CAP section, in the order the spreadsheet lists them --

    def dns(self, cap: Dict[str, Any]) -> None:
        section = cap.get("dns")
        if isinstance(section, dict):
            self.domain_issue_map("dns", section.get("dns_cap_map"))

    def simple(self, cap: Dict[str, Any], name: str) -> None:
        section = cap.get(name)
        if isinstance(section, dict):
            self.issue_entries(name, section.get(f"{name}_cap_map"), lambda _issue: "Various Systems")

    def password(self, cap: Dict[str, Any]) -> None:
        section = cap.get("password")
        if not isinstance(section, dict):
            return
        policy_map = section.get("policy_cap_map")
        if isinstance(policy_map, dict):
            for domain, details in policy_map.items():
                if not isinstance(details, dict):
                    continue
                policy_details = details.get("policy")
                domain_label = stringify(domain)
                if isinstance(policy_details, dict):
                    self.add(
                        "password",
                        policy_details.get("score"),
                        domain_label,
                        "Password policy doesn't follow best practice",
                        _build_policy_recommendation(policy_details),
                        [domain_label] if domain_label else [],
                    )
                fgpp_details = details.get("fgpp")
                if isinstance(fgpp_details, dict):
                    for fgpp_name, fgpp_policy in fgpp_details.items():
                        if not isinstance(fgpp_policy, dict):
                            continue
                        system_label = _combine_labels(domain, fgpp_name)
                        self.add(
                            "password",
                            fgpp_policy.get("score"),
                            system_label,
                            "Password policy doesn't follow best practice",
                            _build_policy_recommendation(fgpp_policy),
                            [system_label] if system_label else [],
                        )
        badpass_map = section.get("badpass_cap_map")
        if isinstance(badpass_map, dict):
            for system, issues in badpass_map.items():
                if system == "global":
                    continue
                label = stringify(system)
                self.issue_entries("password", issues, lambda _issue, label=label: label, named=True)

    def domain_section(self, cap: Dict[str, Any], name: str) -> None:
        section = cap.get(name)
        if isinstance(section, dict):
            self.domain_issue_map(name, section.get(f"{name}_cap_map"))

    def wireless(self, cap: Dict[str, Any]) -> None:
        section = cap.get("wireless")
        if not isinstance(section, dict):
            return
        cap_map = section.get("wireless_cap_map")
        if not isinstance(cap_map, dict):
            return
        for key, value in cap_map.items():
            if not isinstance(value, dict):
                continue
            if "score" in value or "recommendation" in value:
                self.issue_entry("wireless", key, "Wireless", value, named=False)
            else:
                self.issue_entries("wireless", value, lambda _issue: "Wireless")

    def nexpose(self, cap: Dict[str, Any]) -> None:
        section = cap.get("nexpose")
        if not isinstance(section, dict):
            return
        entries = section.get("nexpose_cap_map")
        if not isinstance(entries, list):
            return
        distilled = bool(section.get("distilled"))
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            action_text = stringify(entry.get("action"))
            issue_text = stringify(entry.get("issue"))
            title = issue_text
            if distilled and action_text:
                issue_text = f"Action needed: {action_text}"
            elif not issue_text and action_text:
                issue_text = action_text
            self.add(
                "nexpose",
                entry.get("score"),
                stringify(entry.get("systems")),
                issue_text,
                action_text,
                _system_names(entry.get("systems")),
            )
            # The vulnerability title, kept for matching a row to its scan.
            self.rows[-1]["title"] = title

    def firewall(self, cap: Dict[str, Any]) -> None:
        section = cap.get("firewall")
        if not isinstance(section, dict):
            return
        cap_entries = section.get("firewall_cap_map")
        if isinstance(cap_entries, list):
            for entry in cap_entries:
                if not isinstance(entry, dict):
                    continue
                recommendation = stringify(entry.get("solution"))
                if not recommendation:
                    recommendation = stringify(entry.get("recommendation"))
                self.add(
                    "firewall",
                    entry.get("score"),
                    stringify(entry.get("devices")),
                    stringify(entry.get("issue")),
                    recommendation,
                    _system_names(entry.get("devices")),
                )
                # Which audit the finding came from: Vuln, Config, Rule or
                # Complexity. The spreadsheet does not use it.
                self.rows[-1]["source_type"] = stringify(entry.get("type"))
        global_entries = section.get("global")
        if isinstance(global_entries, dict):
            first_global = len(self.rows)
            self.issue_entries("firewall", global_entries, lambda _issue: "Firewall(s)")
            for row in self.rows[first_global:]:
                # From the firewall questions, not from an uploaded report.
                row["source_type"] = "questionnaire"

    def web(self, cap: Dict[str, Any]) -> None:
        section = cap.get("web")
        if not isinstance(section, dict):
            return
        entries = section.get("web_cap_map")
        if not isinstance(entries, list):
            return
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            self.add(
                "web",
                entry.get("score"),
                stringify(entry.get("hosts")),
                stringify(entry.get("issue")),
                stringify(entry.get("action")),
                _system_names(entry.get("hosts")),
            )


def collect_cap_rows(cap_data: Any, *, include_unscored_text: bool = False) -> List[Dict[str, Any]]:
    """Return the CAP as a flat list of rows, in the order the spreadsheet lists them.

    Each row has ``section``, ``score`` (as stored), ``numeric_score``,
    ``system`` (the text for the System(s)/Resource column), ``systems`` (the
    individual names, where known), ``issue`` and ``recommendation``.

    ``include_unscored_text`` also returns entries the CAP holds as text with
    no score. The spreadsheet has never listed those.
    """

    if not isinstance(cap_data, dict) or not cap_data:
        return []
    collector = _Collector(include_unscored_text)
    collector.dns(cap_data)
    collector.simple(cap_data, "osint")
    collector.simple(cap_data, "sql")
    collector.simple(cap_data, "snmp")
    collector.simple(cap_data, "shares")
    collector.simple(cap_data, "virt_backup")
    collector.simple(cap_data, "entra_identity")
    collector.password(cap_data)
    collector.domain_section(cap_data, "ad")
    collector.domain_section(cap_data, "ad_attack_paths")
    collector.domain_section(cap_data, "endpoint")
    collector.wireless(cap_data)
    collector.nexpose(cap_data)
    collector.firewall(cap_data)
    collector.web(cap_data)
    return collector.rows
