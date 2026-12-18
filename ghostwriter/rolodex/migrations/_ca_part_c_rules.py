"""The starting scoring rules as they were first seeded (CA model spec, section 9).

A frozen copy for migration ``0110``: it does not follow later changes to
``ghostwriter/rolodex/scoring/rule_defaults.py``.

``(area, option, ((condition, score, explanation), ...))``, read from the top;
the first rule that holds gives the score.
"""

SCORING_RULES = (
    (
        "external",
        "nexpose",
        (
            (
                "validated_exploitable > 0",
                6,
                "{validated_exploitable} vulnerability(ies) confirmed exploitable.",
            ),
            (
                "unique_high > 0",
                5,
                "{unique_high} unique High finding(s).",
            ),
            (
                "unique_medium >= 10",
                4,
                "{unique_medium} unique Medium findings and no High.",
            ),
            (
                "unique_medium >= 1",
                3,
                "{unique_medium} unique Medium finding(s) and no High.",
            ),
            (
                "unique_low > 0",
                2,
                "Low findings only ({unique_low}).",
            ),
            (
                "unique_high == 0 and unique_medium == 0 and unique_low == 0",
                1,
                "No findings.",
            ),
        ),
    ),
    (
        "external",
        "web",
        (
            (
                "unique_high > 0",
                5,
                "{unique_high} unique High finding(s).",
            ),
            (
                "unique_medium >= 5",
                4,
                "{unique_medium} unique Medium findings and no High.",
            ),
            (
                "unique_medium >= 1",
                3,
                "{unique_medium} unique Medium finding(s) and no High.",
            ),
            (
                "unique_low > 0",
                2,
                "Low findings only ({unique_low}).",
            ),
            (
                "unique_high == 0 and unique_medium == 0 and unique_low == 0",
                1,
                "No findings.",
            ),
        ),
    ),
    (
        "external",
        "dns",
        (
            (
                "zone_transfer == true",
                5,
                "A domain allows zone transfers.",
            ),
            (
                "dmarc_missing == true or spf_missing == true",
                4,
                "A domain has no DMARC policy or no SPF record.",
            ),
            (
                "dmarc_none == true",
                3,
                "A domain's DMARC policy is p=none.",
            ),
            (
                "issue_count > 0",
                2,
                "{issue_count} other DNS or email finding(s).",
            ),
            (
                "issue_count == 0 and zone_transfer == false",
                1,
                "No findings on the {domains} domain(s) checked.",
            ),
        ),
    ),
    (
        "external",
        "osint",
        (
            (
                "open_buckets > 0",
                5,
                "{open_buckets} storage bucket(s) found open.",
            ),
            (
                "breach_with_password > 0",
                4,
                "{breach_with_password} breach account(s) with a password or hash.",
            ),
            (
                "leaks > 0",
                3,
                "{leaks} leak(s), none known to hold a password.",
            ),
            (
                "exposure_count > 0",
                2,
                "Exposure counts only ({exposure_count}).",
            ),
            (
                "open_buckets == 0 and leaks == 0 and exposure_count == 0",
                1,
                "Nothing found.",
            ),
        ),
    ),
    (
        "internal",
        "nexpose",
        (
            (
                "validated_on_required == true",
                6,
                "A vulnerability was confirmed exploitable on a host of the Required bucket.",
            ),
            (
                "validated_exploitable > 0 or high_host_pct > 25",
                5,
                "{high_host_pct}% of hosts have a High finding ({scanned_text}); confirmed "
                "exploitable: {validated_exploitable}.",
            ),
            (
                "high_host_pct >= 5",
                4,
                "{high_host_pct}% of hosts have a High finding ({scanned_text}).",
            ),
            (
                "high_host_pct > 0 or medium_host_pct > 25",
                3,
                "{high_host_pct}% of hosts have a High finding and {medium_host_pct}% a Medium "
                "({scanned_text}).",
            ),
            (
                "any_findings == true and high_hosts == 0 and medium_host_pct <= 25",
                2,
                "Medium or Low findings only; {medium_host_pct}% of hosts have a Medium "
                "({scanned_text}).",
            ),
            (
                "any_findings == true and high_hosts == 0 and medium_hosts == 0",
                2,
                "Low findings only ({scanned_text}).",
            ),
            (
                "any_findings == false",
                1,
                "No findings ({scanned_text}).",
            ),
        ),
    ),
    (
        "internal",
        "iot_iomt",
        (
            (
                "unique_high > 0",
                5,
                "{unique_high} unique High finding(s) on the devices scanned.",
            ),
            (
                "unique_medium > 0",
                3,
                "{unique_medium} unique Medium finding(s) and no High.",
            ),
            (
                "unique_low > 0",
                2,
                "Low findings only ({unique_low}).",
            ),
            (
                "unique_high == 0 and unique_medium == 0 and unique_low == 0",
                1,
                "No findings.",
            ),
        ),
    ),
    (
        "internal",
        "endpoint",
        (
            (
                "unprotected_pct > 25",
                6,
                "{unprotected_pct}% of the {computers_assessed} computers assessed have no current, "
                "running protection.",
            ),
            (
                "unprotected_pct > 10",
                5,
                "{unprotected_pct}% of the {computers_assessed} computers assessed have no current, "
                "running protection.",
            ),
            (
                "unprotected_pct > 5",
                4,
                "{unprotected_pct}% of the {computers_assessed} computers assessed have no current, "
                "running protection.",
            ),
            (
                "unprotected_pct > 2",
                3,
                "{unprotected_pct}% of the {computers_assessed} computers assessed have no current, "
                "running protection.",
            ),
            (
                "unprotected_pct > 0",
                2,
                "{unprotected_pct}% of the {computers_assessed} computers assessed have no current, "
                "running protection.",
            ),
            (
                "unprotected == 0",
                1,
                "All {computers_assessed} computers assessed are protected.",
            ),
        ),
    ),
    (
        "internal",
        "snmp",
        (
            (
                "read_write == true",
                6,
                "Read-write access was found.",
            ),
            (
                "systems > 10",
                4,
                "Read access on {systems} systems.",
            ),
            (
                "systems >= 1",
                3,
                "Read access on {systems} system(s).",
            ),
            (
                "systems == 0 or strings_found == 0",
                1,
                "No community string was accepted.",
            ),
        ),
    ),
    (
        "internal",
        "sql",
        (
            (
                "weak_creds > 0 or open_data_stores > 0 or sql_elevated > 0",
                6,
                "Default or guessed credentials: {weak_creds}. Open data stores: {open_data_stores}. "
                "Ordinary users with elevated rights: {sql_elevated}.",
            ),
            (
                "internet_exposed > 0",
                5,
                "{internet_exposed} database(s) reachable from the internet.",
            ),
            (
                "unsupported > 0",
                4,
                "{unsupported} database(s) on an unsupported version.",
            ),
            (
                "unencrypted > 0 or sql_login_allowed > 0",
                3,
                "Unencrypted connections: {unencrypted}. An ordinary user able to log in: "
                "{sql_login_allowed}.",
            ),
            (
                "listeners > 0",
                2,
                "{listeners} listener(s) found and nothing more serious recorded.",
            ),
            (
                "listeners == 0",
                1,
                "No database listeners found.",
            ),
        ),
    ),
    (
        "internal",
        "system_configuration",
        (
            (
                "pass_pct < 50",
                5,
                "{pass_pct}% of the {checked} settings checked passed.",
            ),
            (
                "pass_pct < 70",
                4,
                "{pass_pct}% of the {checked} settings checked passed.",
            ),
            (
                "pass_pct < 85",
                3,
                "{pass_pct}% of the {checked} settings checked passed.",
            ),
            (
                "pass_pct < 95",
                2,
                "{pass_pct}% of the {checked} settings checked passed.",
            ),
            (
                "pass_pct >= 95",
                1,
                "{pass_pct}% of the {checked} settings checked passed.",
            ),
        ),
    ),
    (
        "internal",
        "db_benchmark",
        (
            (
                "fail_pct > 50",
                5,
                "{fail_pct}% of the {checked} settings checked failed.",
            ),
            (
                "fail_pct > 30",
                4,
                "{fail_pct}% of the {checked} settings checked failed.",
            ),
            (
                "fail_pct > 15",
                3,
                "{fail_pct}% of the {checked} settings checked failed.",
            ),
            (
                "fail_pct > 5",
                2,
                "{fail_pct}% of the {checked} settings checked failed.",
            ),
            (
                "fail_pct <= 5",
                1,
                "{fail_pct}% of the {checked} settings checked failed.",
            ),
        ),
    ),
    (
        "iam",
        "password",
        (
            (
                "privileged_cracked == true or cracked_pct > 50",
                6,
                "A privileged account's password was cracked, or more than half of all hashes "
                "({cracked_pct}% of {hashes_tested}).",
            ),
            (
                "cracked_pct > 25 or min_length < 8",
                5,
                "{cracked_pct}% of {hashes_tested} hashes cracked; shortest minimum length "
                "{min_length}.",
            ),
            (
                "cracked_pct > 10 or (min_length < 12 and lockout_set == false)",
                4,
                "{cracked_pct}% of {hashes_tested} hashes cracked; shortest minimum length "
                "{min_length}, with no lockout in a domain.",
            ),
            (
                "any_cracked == true or policy_meets_reference == false",
                3,
                "A password was cracked, or a domain's policy is below the reference.",
            ),
            (
                "policy_meets_reference == true",
                1,
                "The policy of each of the {domains} domain(s) meets the reference.",
            ),
        ),
    ),
    (
        "wireless",
        "walkthru",
        (
            (
                "rogue_confirmed > 0 or psk_recovered > 0",
                6,
                "Rogue access points confirmed on the client's network: {rogue_confirmed}. "
                "Pre-shared keys recovered: {psk_recovered}.",
            ),
            (
                "open_not_guest > 0",
                5,
                "{open_not_guest} open network(s) that are not captive guest networks.",
            ),
            (
                "weak_psk == true or rogue_unconfirmed > 0 or undeclared > 0",
                4,
                "A weak pre-shared key, an apparent rogue access point that is not confirmed "
                "({rogue_unconfirmed}), or a network the client did not declare ({undeclared}).",
            ),
            (
                "hidden > 0",
                3,
                "Hidden networks only ({hidden}).",
            ),
            (
                "open_not_guest == 0 and weak_psk == false and rogue_unconfirmed == 0 and hidden == 0",
                1,
                "No findings.",
            ),
        ),
    ),
    (
        "wireless",
        "segmentation",
        (
            (
                "reach == \"dc_or_database\"",
                6,
                "The guest network reaches a domain controller or a database.",
            ),
            (
                "reach == \"internal\"",
                5,
                "The guest network reaches other internal systems.",
            ),
            (
                "reach == \"management\"",
                3,
                "The guest network reaches management interfaces only.",
            ),
            (
                "reach == \"isolated\"",
                1,
                "The guest network is isolated.",
            ),
        ),
    ),
    (
        "firewall",
        "os",
        (
            (
                "known_exploited > 0",
                6,
                "{known_exploited} CVE(s) of the running version known to be exploited.",
            ),
            (
                "cve_high > 0",
                5,
                "{cve_high} Critical or High CVE(s) for the running version.",
            ),
            (
                "cve_medium > 0",
                3,
                "{cve_medium} Medium CVE(s) and none higher.",
            ),
            (
                "cve_low > 0",
                2,
                "Low CVEs only ({cve_low}).",
            ),
            (
                "cve_high == 0 and cve_medium == 0 and cve_low == 0",
                1,
                "No CVEs for the running version.",
            ),
        ),
    ),
    (
        "firewall",
        "configuration",
        (
            (
                "unique_high > 0",
                5,
                "{unique_high} unique High finding(s).",
            ),
            (
                "unique_medium >= 5",
                4,
                "{unique_medium} unique Medium findings and no High.",
            ),
            (
                "unique_medium >= 1",
                3,
                "{unique_medium} unique Medium finding(s) and no High.",
            ),
            (
                "unique_low > 0",
                2,
                "Low findings only ({unique_low}).",
            ),
            (
                "unique_high == 0 and unique_medium == 0 and unique_low == 0",
                1,
                "No findings.",
            ),
        ),
    ),
    (
        "firewall",
        "rules",
        (
            (
                "any_any > 0",
                5,
                "{any_any} any-to-any rule(s).",
            ),
            (
                "no_reason_pct > 25",
                4,
                "{no_reason_pct}% of the {rules_total} rules have no stated reason.",
            ),
            (
                "complexity_count > 0 or no_reason_pct >= 5",
                3,
                "Complexity findings: {complexity_count}. Rules with no stated reason: "
                "{no_reason_pct}% of {rules_total}.",
            ),
            (
                "no_reason_pct > 0",
                2,
                "{no_reason_pct}% of the {rules_total} rules have no stated reason.",
            ),
            (
                "no_reason_pct == 0 and any_any == 0",
                1,
                "Every one of the {rules_total} rules has a stated reason.",
            ),
        ),
    ),
    (
        "cloud",
        "m365",
        (
            (
                "fail_pct > 50",
                5,
                "{fail_pct}% of the {checked} settings checked failed.",
            ),
            (
                "fail_pct > 30",
                4,
                "{fail_pct}% of the {checked} settings checked failed.",
            ),
            (
                "fail_pct > 15",
                3,
                "{fail_pct}% of the {checked} settings checked failed.",
            ),
            (
                "fail_pct > 5",
                2,
                "{fail_pct}% of the {checked} settings checked failed.",
            ),
            (
                "fail_pct <= 5",
                1,
                "{fail_pct}% of the {checked} settings checked failed.",
            ),
        ),
    ),
    (
        "cloud",
        "azure",
        (
            (
                "fail_pct > 50",
                5,
                "{fail_pct}% of the {checked} settings checked failed.",
            ),
            (
                "fail_pct > 30",
                4,
                "{fail_pct}% of the {checked} settings checked failed.",
            ),
            (
                "fail_pct > 15",
                3,
                "{fail_pct}% of the {checked} settings checked failed.",
            ),
            (
                "fail_pct > 5",
                2,
                "{fail_pct}% of the {checked} settings checked failed.",
            ),
            (
                "fail_pct <= 5",
                1,
                "{fail_pct}% of the {checked} settings checked failed.",
            ),
        ),
    ),
    (
        "cloud",
        "aws",
        (
            (
                "fail_pct > 50",
                5,
                "{fail_pct}% of the {checked} settings checked failed.",
            ),
            (
                "fail_pct > 30",
                4,
                "{fail_pct}% of the {checked} settings checked failed.",
            ),
            (
                "fail_pct > 15",
                3,
                "{fail_pct}% of the {checked} settings checked failed.",
            ),
            (
                "fail_pct > 5",
                2,
                "{fail_pct}% of the {checked} settings checked failed.",
            ),
            (
                "fail_pct <= 5",
                1,
                "{fail_pct}% of the {checked} settings checked failed.",
            ),
        ),
    ),
    (
        "cloud",
        "oci",
        (
            (
                "fail_pct > 50",
                5,
                "{fail_pct}% of the {checked} settings checked failed.",
            ),
            (
                "fail_pct > 30",
                4,
                "{fail_pct}% of the {checked} settings checked failed.",
            ),
            (
                "fail_pct > 15",
                3,
                "{fail_pct}% of the {checked} settings checked failed.",
            ),
            (
                "fail_pct > 5",
                2,
                "{fail_pct}% of the {checked} settings checked failed.",
            ),
            (
                "fail_pct <= 5",
                1,
                "{fail_pct}% of the {checked} settings checked failed.",
            ),
        ),
    ),
    (
        "cloud",
        "gcp",
        (
            (
                "fail_pct > 50",
                5,
                "{fail_pct}% of the {checked} settings checked failed.",
            ),
            (
                "fail_pct > 30",
                4,
                "{fail_pct}% of the {checked} settings checked failed.",
            ),
            (
                "fail_pct > 15",
                3,
                "{fail_pct}% of the {checked} settings checked failed.",
            ),
            (
                "fail_pct > 5",
                2,
                "{fail_pct}% of the {checked} settings checked failed.",
            ),
            (
                "fail_pct <= 5",
                1,
                "{fail_pct}% of the {checked} settings checked failed.",
            ),
        ),
    ),
)
