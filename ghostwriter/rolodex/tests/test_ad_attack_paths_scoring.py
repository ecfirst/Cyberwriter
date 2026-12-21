"""Tests for the AD Attack Paths rubric scoring engine."""

from django.test import SimpleTestCase

from ghostwriter.rolodex import ad_attack_paths_scoring as aap
from ghostwriter.rolodex.ad_attack_paths_scoring import (
    compute_aggregate,
    count_laps_not_covered,
    score_adcs_ca_config,
    score_adcs_vulnerable_templates,
    score_attack_paths,
    score_attack_paths_domain,
    score_constrained_delegation,
    score_gpp_passwords,
    score_kerberoastable,
    score_laps_coverage,
    score_ldap_bind_test,
    score_privileged_not_protected,
    score_rbcd,
    score_shadow_credentials,
    score_unconstrained_delegation,
)


def _rows(n, **fields):
    return [dict(fields) for _ in range(n)]


class KerberoastableScoringTests(SimpleTestCase):
    """Also covers AS-REP Roastable, which shares the same logic/columns."""

    def test_zero_rows_scores_low(self):
        self.assertEqual(score_kerberoastable([]), 1)

    def test_non_privileged_tiers(self):
        self.assertEqual(score_kerberoastable(_rows(2, Privileged="No")), 2)
        self.assertEqual(score_kerberoastable(_rows(3, Privileged="No")), 2)
        self.assertEqual(score_kerberoastable(_rows(4, Privileged="No")), 3)
        self.assertEqual(score_kerberoastable(_rows(10, Privileged="No")), 3)
        self.assertEqual(score_kerberoastable(_rows(11, Privileged="No")), 4)

    def test_any_privileged_row_scores_five(self):
        rows = [{"Privileged": "Yes", "Days Since Pwd Set": "100"}]
        self.assertEqual(score_kerberoastable(rows), 5)

    def test_privileged_and_stale_password_scores_six(self):
        rows = [{"Privileged": "Yes", "Days Since Pwd Set": "400"}]
        self.assertEqual(score_kerberoastable(rows), 6)

    def test_privileged_takes_priority_over_non_privileged_count(self):
        rows = _rows(20, Privileged="No") + [{"Privileged": "Yes", "Days Since Pwd Set": "1"}]
        self.assertEqual(score_kerberoastable(rows), 5)


class UnconstrainedDelegationScoringTests(SimpleTestCase):
    def test_tiers(self):
        self.assertEqual(score_unconstrained_delegation([]), 1)
        self.assertEqual(score_unconstrained_delegation(_rows(1, Type="Computer")), 4)
        self.assertEqual(score_unconstrained_delegation(_rows(1, Type="User")), 5)
        self.assertEqual(score_unconstrained_delegation(_rows(2, Type="User")), 6)

    def test_unrecognized_type_does_not_escalate(self):
        self.assertEqual(score_unconstrained_delegation(_rows(3, Type="")), 4)


class ConstrainedDelegationScoringTests(SimpleTestCase):
    def test_standard_tiers(self):
        self.assertEqual(score_constrained_delegation([]), 1)
        self.assertEqual(score_constrained_delegation(_rows(3, ProtocolTransition="No")), 2)
        self.assertEqual(score_constrained_delegation(_rows(10, ProtocolTransition="No")), 3)
        self.assertEqual(score_constrained_delegation(_rows(21, ProtocolTransition="No")), 4)

    def test_t2a4d_tiers(self):
        self.assertEqual(score_constrained_delegation(_rows(1, ProtocolTransition="Yes")), 4)
        self.assertEqual(score_constrained_delegation(_rows(3, ProtocolTransition="Yes")), 5)
        self.assertEqual(score_constrained_delegation(_rows(10, ProtocolTransition="Yes")), 6)


class RbcdScoringTests(SimpleTestCase):
    def test_row_count_tiers(self):
        self.assertEqual(score_rbcd([]), 1)
        self.assertEqual(score_rbcd(_rows(2, AllowedPrincipal="S-1-5-21")), 2)
        self.assertEqual(score_rbcd(_rows(3, AllowedPrincipal="S-1-5-21")), 3)
        self.assertEqual(score_rbcd(_rows(11, AllowedPrincipal="S-1-5-21")), 4)

    def test_undecodable_principal_caps_at_four(self):
        rows = [{"AllowedPrincipal": "Unable to decode security descriptor"}]
        self.assertEqual(score_rbcd(rows), 4)


class ShadowCredentialsScoringTests(SimpleTestCase):
    def test_tiers_capped_below_percentage_and_privileged_criteria(self):
        self.assertEqual(score_shadow_credentials([]), 1)
        self.assertEqual(score_shadow_credentials(_rows(3)), 2)
        self.assertEqual(score_shadow_credentials(_rows(4)), 3)
        self.assertEqual(score_shadow_credentials(_rows(100)), 3)


class PrivilegedNotProtectedScoringTests(SimpleTestCase):
    def test_no_rows_is_fully_covered(self):
        self.assertEqual(score_privileged_not_protected([], 10), 1)

    def test_percentage_tiers(self):
        self.assertEqual(score_privileged_not_protected(_rows(1), 10), 2)  # 90% coverage
        self.assertEqual(score_privileged_not_protected(_rows(3), 10), 3)  # 70% coverage
        self.assertEqual(score_privileged_not_protected(_rows(6), 10), 4)  # 40% coverage
        self.assertEqual(score_privileged_not_protected(_rows(9), 10), 5)  # 10% coverage

    def test_group_empty_or_missing(self):
        self.assertEqual(score_privileged_not_protected(_rows(5), 5), 6)

    def test_group_empty_but_below_five_does_not_hit_top_tier(self):
        self.assertEqual(score_privileged_not_protected(_rows(3), 3), 5)

    def test_falls_back_to_raw_count_when_total_unknown(self):
        self.assertEqual(score_privileged_not_protected(_rows(2), 0), 3)
        self.assertEqual(score_privileged_not_protected(_rows(4), 0), 4)
        self.assertEqual(score_privileged_not_protected(_rows(5), 0), 5)


class LapsCoverageScoringTests(SimpleTestCase):
    def test_schema_absent(self):
        rows = [{"Expiration": "LAPS schema not found in AD"}]
        self.assertEqual(score_laps_coverage(rows), 6)

    def test_no_computers_tracked(self):
        self.assertEqual(score_laps_coverage([]), 1)

    def test_coverage_tiers(self):
        covered = _rows(9, LegacyLAPS="Yes")
        uncovered = _rows(1, LegacyLAPS="No")
        self.assertEqual(score_laps_coverage(covered + uncovered), 1)  # 90%
        self.assertEqual(score_laps_coverage(_rows(10, LegacyLAPS="No")), 5)  # 0%
        self.assertEqual(
            score_laps_coverage(_rows(3, LegacyLAPS="Yes") + _rows(7, LegacyLAPS="No")), 4
        )  # 30%

    def test_windows_laps_also_counts_as_covered(self):
        rows = _rows(10, LegacyLAPS="No", WindowsLAPS="Yes")
        self.assertEqual(score_laps_coverage(rows), 1)

    def test_not_covered_boundary_scores_four(self):
        # 3 covered + 9 not-covered = 75% not-covered, right at the <=0.75
        # boundary for tier 4.
        rows = _rows(3, LegacyLAPS="Yes") + _rows(9, LegacyLAPS="No")
        self.assertEqual(count_laps_not_covered(rows), 9)
        self.assertEqual(score_laps_coverage(rows), 4)

    def test_just_over_not_covered_boundary_scores_five(self):
        # 1 covered + 9 not-covered = 90% not-covered, just past the tier 4
        # boundary.
        rows = _rows(1, LegacyLAPS="Yes") + _rows(9, LegacyLAPS="No")
        self.assertEqual(count_laps_not_covered(rows), 9)
        self.assertEqual(score_laps_coverage(rows), 5)

    def test_count_laps_not_covered_ignores_non_yes_values(self):
        rows = [
            {"LegacyLAPS": "Yes", "WindowsLAPS": "No"},
            {"LegacyLAPS": "No", "WindowsLAPS": "Yes"},
            {"LegacyLAPS": "No", "WindowsLAPS": "No"},
            {"LegacyLAPS": "", "WindowsLAPS": ""},
        ]
        self.assertEqual(count_laps_not_covered(rows), 2)


class GppPasswordsScoringTests(SimpleTestCase):
    def test_tiers(self):
        self.assertEqual(score_gpp_passwords([]), 1)
        self.assertEqual(score_gpp_passwords(_rows(1)), 5)


class LdapBindTestScoringTests(SimpleTestCase):
    def test_clean(self):
        rows = _rows(2, AnonymousBind="No", UnsignedBind="No")
        self.assertEqual(score_ldap_bind_test(rows), 1)

    def test_unsigned_bind_tiers(self):
        rows = [
            {"AnonymousBind": "No", "UnsignedBind": "Yes"},
            {"AnonymousBind": "No", "UnsignedBind": "No"},
        ]
        self.assertEqual(score_ldap_bind_test(rows), 3)
        self.assertEqual(score_ldap_bind_test(_rows(2, AnonymousBind="No", UnsignedBind="Yes")), 4)

    def test_anonymous_bind_tiers(self):
        rows = [
            {"AnonymousBind": "Yes", "UnsignedBind": "No"},
            {"AnonymousBind": "No", "UnsignedBind": "No"},
        ]
        self.assertEqual(score_ldap_bind_test(rows), 5)
        self.assertEqual(score_ldap_bind_test(_rows(2, AnonymousBind="Yes")), 6)


class AdcsVulnerableTemplatesScoringTests(SimpleTestCase):
    def test_tiers(self):
        self.assertEqual(score_adcs_vulnerable_templates([]), 1)
        self.assertEqual(score_adcs_vulnerable_templates([{"ESCFindings": "ESC9"}]), 4)
        self.assertEqual(score_adcs_vulnerable_templates([{"ESCFindings": "ESC2"}]), 5)
        self.assertEqual(score_adcs_vulnerable_templates([{"ESCFindings": "ESC1"}]), 6)

    def test_multiple_templates_with_findings_scores_six(self):
        rows = [{"ESCFindings": "ESC9"}, {"ESCFindings": "ESC13"}]
        self.assertEqual(score_adcs_vulnerable_templates(rows), 6)

    def test_unrecognized_findings_text_does_not_escalate(self):
        self.assertEqual(score_adcs_vulnerable_templates([{"ESCFindings": ""}]), 1)


class AdcsCaConfigScoringTests(SimpleTestCase):
    def test_tiers(self):
        self.assertEqual(score_adcs_ca_config([]), 1)
        self.assertEqual(score_adcs_ca_config([{"Findings": "ESC6 detected"}]), 5)
        self.assertEqual(
            score_adcs_ca_config([{"Findings": "ESC6"}, {"Findings": "ESC7"}]), 6
        )

    def test_every_row_treated_as_a_real_finding(self):
        # No "housekeeping row" detection: any row without a matching ESC token
        # simply doesn't contribute, but isn't excluded/nulled either.
        self.assertEqual(score_adcs_ca_config([{"Findings": "no issues"}]), 1)

    def test_esc5_on_ntauthcertificates_scores_6_alone(self):
        self.assertEqual(
            score_adcs_ca_config(
                [{"Findings": "ESC5", "Detail": "Write access to NTAuthCertificates object"}]
            ),
            6,
        )

    def test_esc5_elsewhere_scores_5_alone(self):
        self.assertEqual(
            score_adcs_ca_config(
                [{"Findings": "ESC5", "Detail": "Write access to the Enrollment Services container"}]
            ),
            5,
        )

    def test_esc10_on_every_row_with_no_tier5_finding_scores_6(self):
        self.assertEqual(
            score_adcs_ca_config(
                [{"Findings": "ESC10"}, {"Findings": "ESC10"}]
            ),
            6,
        )

    def test_esc10_on_only_some_rows_scores_4(self):
        self.assertEqual(
            score_adcs_ca_config(
                [{"Findings": "ESC10"}, {"Findings": "no issues"}]
            ),
            4,
        )

    def test_esc11_alone_scores_4(self):
        self.assertEqual(score_adcs_ca_config([{"Findings": "ESC11"}]), 4)


class AggregateScoringTests(SimpleTestCase):
    def test_empty_returns_none(self):
        self.assertIsNone(compute_aggregate({}))

    def test_max_of_scores(self):
        self.assertEqual(compute_aggregate({"a": 6, "b": 1, "c": 1}), 6.0)

    def test_compounding_bump_when_two_or_more_high(self):
        self.assertEqual(compute_aggregate({"a": 5, "b": 5, "c": 1}), 5.5)

    def test_compounding_bump_capped_at_six(self):
        self.assertEqual(compute_aggregate({"a": 6, "b": 5, "c": 5}), 6.0)

    def test_single_high_does_not_bump(self):
        self.assertEqual(compute_aggregate({"a": 5, "b": 1}), 5.0)


class ScoreAttackPathsDomainTests(SimpleTestCase):
    """Tests for scoring a single domain, including assessor overrides."""

    def test_scores_only_that_domains_rows(self):
        artifacts = {"corp.example.com": {"kerberoastable": _rows(5, Privileged="No")}}
        domain_entry = {"domain": "corp.example.com"}
        result = score_attack_paths_domain(artifacts, domain_entry, None)
        self.assertEqual(result["metric_scores"]["kerberoastable"], 3)

    def test_override_wins_over_computed_score(self):
        artifacts = {"corp.example.com": {"kerberoastable": _rows(5, Privileged="No")}}
        domain_entry = {"domain": "corp.example.com", "kerberoastable_score_override": 6}
        result = score_attack_paths_domain(artifacts, domain_entry, None)
        self.assertEqual(result["metric_scores"]["kerberoastable"], 6)

    def test_invalid_override_falls_back_to_computed_score(self):
        artifacts = {"corp.example.com": {"kerberoastable": _rows(5, Privileged="No")}}
        domain_entry = {"domain": "corp.example.com", "kerberoastable_score_override": 9}
        result = score_attack_paths_domain(artifacts, domain_entry, None)
        self.assertEqual(result["metric_scores"]["kerberoastable"], 3)

    def test_privileged_not_protected_uses_matching_ad_domain_only(self):
        artifacts = {"corp.example.com": {"privileged_not_protected": _rows(1)}}
        domain_entry = {"domain": "corp.example.com"}
        ad_domain_entry = {"domain": "corp.example.com", "domain_admins": 8, "ent_admins": 2}
        result = score_attack_paths_domain(artifacts, domain_entry, ad_domain_entry)
        # 1 of 10 not protected -> 90% coverage -> tier 2.
        self.assertEqual(result["metric_scores"]["privileged_not_protected"], 2)

    def test_privileged_not_protected_can_also_be_overridden(self):
        artifacts = {"corp.example.com": {"privileged_not_protected": _rows(1)}}
        domain_entry = {
            "domain": "corp.example.com",
            "privileged_not_protected_score_override": 1,
        }
        ad_domain_entry = {"domain": "corp.example.com", "domain_admins": 8, "ent_admins": 2}
        result = score_attack_paths_domain(artifacts, domain_entry, ad_domain_entry)
        self.assertEqual(result["metric_scores"]["privileged_not_protected"], 1)


class ScoreAttackPathsRollupTests(SimpleTestCase):
    """Tests for the project-wide roll-up across all of a project's domains."""

    def test_scores_each_domain_independently(self):
        artifacts = {
            "corp.example.com": {"kerberoastable": _rows(5, Privileged="No")},  # tier 3
            "child.example.com": {"kerberoastable": _rows(2, Privileged="No")},  # tier 2
        }
        attack_paths_domains = [
            {"domain": "corp.example.com"},
            {"domain": "child.example.com"},
        ]
        result = score_attack_paths(artifacts, attack_paths_domains, [])
        self.assertEqual(
            result["domains"]["corp.example.com"]["metric_scores"]["kerberoastable"], 3
        )
        self.assertEqual(
            result["domains"]["child.example.com"]["metric_scores"]["kerberoastable"], 2
        )
        # The roll-up is the worst (max) across domains, not a combined count.
        self.assertEqual(result["metric_scores"]["kerberoastable"], 3)

    def test_rollup_aggregate_is_worst_domain_aggregate(self):
        artifacts = {
            "corp.example.com": {
                "kerberoastable": [{"Privileged": "Yes", "Days Since Pwd Set": "400"}]
            },
            "child.example.com": {},
        }
        attack_paths_domains = [
            {"domain": "corp.example.com"},
            {"domain": "child.example.com"},
        ]
        result = score_attack_paths(artifacts, attack_paths_domains, [])
        self.assertEqual(result["domains"]["corp.example.com"]["aggregate"], 6.0)
        self.assertEqual(result["domains"]["child.example.com"]["aggregate"], 1.0)
        self.assertEqual(result["aggregate"], 6.0)

    def test_privileged_not_protected_matches_ad_domain_by_name(self):
        artifacts = {
            "corp.example.com": {"privileged_not_protected": _rows(1)},
            "child.example.com": {"privileged_not_protected": _rows(1)},
        }
        attack_paths_domains = [
            {"domain": "corp.example.com"},
            {"domain": "child.example.com"},
        ]
        ad_domains = [
            {"domain": "corp.example.com", "domain_admins": 9, "ent_admins": 1},  # 90% -> 2
            {"domain": "child.example.com", "domain_admins": 1, "ent_admins": 1},  # 50% -> 3
        ]
        result = score_attack_paths(artifacts, attack_paths_domains, ad_domains)
        self.assertEqual(
            result["domains"]["corp.example.com"]["metric_scores"]["privileged_not_protected"], 2
        )
        self.assertEqual(
            result["domains"]["child.example.com"]["metric_scores"]["privileged_not_protected"], 3
        )

    def test_no_domains_scores_everything_low_and_aggregate_is_one(self):
        result = score_attack_paths({}, [], [])
        self.assertTrue(all(score == 1 for score in result["metric_scores"].values()))
        self.assertEqual(result["aggregate"], 1.0)
        self.assertEqual(result["domains"], {})

    def test_missing_inputs_does_not_raise(self):
        result = score_attack_paths(None, None, None)
        self.assertEqual(result["aggregate"], 1.0)


# ---------------------------------------------------------------------------
# The ACL / identity metrics and the virtualization and backup metrics
# ---------------------------------------------------------------------------

_DOMAIN_DN = "DC=corp,DC=example,DC=com"
_DOMAIN_SID = "S-1-5-21-1111111111-2222222222-3333333333"
_SYNC_NOTE = "Entra Connect sync account (server: SYNC01)"


def _dcsync_row(capable="Yes", note="Unexpected", principal="svc-repl"):
    return {
        "Domain": _DOMAIN_DN,
        "Principal": f"{principal} ({_DOMAIN_SID}-1601)",
        "GetChanges": "Yes",
        "GetChangesAll": capable,
        "GetChangesFiltered": "No",
        "DCSyncCapable": capable,
        "Inherited": "No",
        "Note": note,
    }


class DnToDnsTests(SimpleTestCase):
    def test_joins_the_dc_components(self):
        self.assertEqual(aap.dn_to_dns("DC=corp,DC=example,DC=com"), "corp.example.com")
        self.assertEqual(aap.dn_to_dns(" dc=Child , DC=Corp,DC=Example "), "child.corp.example")

    def test_text_that_is_not_a_distinguished_name_gives_nothing(self):
        self.assertEqual(aap.dn_to_dns("DC01.corp.example.com"), "")
        self.assertEqual(aap.dn_to_dns("DC01"), "")
        self.assertEqual(aap.dn_to_dns(""), "")
        self.assertEqual(aap.dn_to_dns(None), "")


class DomainFilterTests(SimpleTestCase):
    def test_two_domain_file_keeps_only_the_selected_domain(self):
        rows = [
            {"Domain": "DC=corp,DC=example,DC=com", "Setting": "MachineAccountQuota"},
            {"Domain": "DC=child,DC=corp,DC=example,DC=com", "Setting": "MachineAccountQuota"},
            {"Domain": "dc=CORP,dc=Example,dc=Com", "Setting": "KrbtgtPasswordAgeDays"},
        ]
        kept = aap.filter_rows_for_domain(rows, "Corp.Example.com")
        self.assertEqual([row["Setting"] for row in kept], ["MachineAccountQuota", "KrbtgtPasswordAgeDays"])
        child = aap.filter_rows_for_domain(rows, "child.corp.example.com")
        self.assertEqual(len(child), 1)

    def test_row_whose_domain_is_not_a_distinguished_name_is_kept(self):
        rows = [
            {"Domain": "DC01.corp.example.com", "Setting": "MachineAccountQuota"},
            {"Domain": "", "Setting": "KrbtgtPasswordAgeDays"},
            {"Domain": "DC=other,DC=example", "Setting": "AdministratorEnabled"},
        ]
        kept = aap.filter_rows_for_domain(rows, "corp.example.com")
        self.assertEqual(len(kept), 2)

    def test_file_without_the_column_is_not_filtered(self):
        rows = [{"DC": "DC01", "Setting": "LLMNR"}, {"DC": "DC02", "Setting": "LLMNR"}]
        self.assertEqual(aap.filter_rows_for_domain(rows, "corp.example.com"), rows)

    def test_missing_rows_give_an_empty_list(self):
        self.assertEqual(aap.filter_rows_for_domain(None, "corp.example.com"), [])

    def test_domains_in_rows_lists_what_the_file_holds(self):
        rows = [
            {"Domain": "DC=corp,DC=example"},
            {"Domain": "DC=child,DC=corp,DC=example"},
            {"Domain": "DC=CORP,DC=example"},
            {"Domain": "DC01"},
        ]
        self.assertEqual(aap.domains_in_rows(rows), ["child.corp.example", "corp.example"])

    def test_filtered_keys_are_the_files_with_a_domain_column(self):
        self.assertNotIn("dc_legacy_protocols", aap.ATTACK_PATHS_DOMAIN_FILTERED_KEYS)
        self.assertIn("dcsync_rights", aap.ATTACK_PATHS_DOMAIN_FILTERED_KEYS)
        self.assertIn("virt_backup_inventory", aap.ATTACK_PATHS_DOMAIN_FILTERED_KEYS)
        # dSHeuristics is forest-wide: a Forest column, no Domain column.
        self.assertNotIn("ds_heuristics", aap.ATTACK_PATHS_DOMAIN_FILTERED_KEYS)
        self.assertEqual(len(aap.ATTACK_PATHS_DOMAIN_FILTERED_KEYS), 12)


class DcsyncRightsScoringTests(SimpleTestCase):
    def test_no_rows(self):
        self.assertEqual(aap.score_dcsync_rights([]), 1)
        self.assertEqual(aap.count_dcsync_rights([]), 0)

    def test_single_entra_connect_account_scores_two_and_is_not_counted(self):
        rows = [_dcsync_row(note=_SYNC_NOTE, principal="MSOL_0a1b2c3d4e5f")]
        self.assertEqual(aap.score_dcsync_rights(rows), 2)
        self.assertEqual(aap.count_dcsync_rights(rows), 0)

    def test_partial_replication_rights_only(self):
        rows = [_dcsync_row(capable="No")]
        self.assertEqual(aap.score_dcsync_rights(rows), 2)
        self.assertEqual(aap.count_dcsync_rights(rows), 0)

    def test_two_entra_connect_accounts(self):
        rows = [
            _dcsync_row(note=_SYNC_NOTE, principal="MSOL_0a1b2c3d4e5f"),
            _dcsync_row(note=_SYNC_NOTE, principal="MSOL_9f8e7d6c5b4a"),
        ]
        self.assertEqual(aap.score_dcsync_rights(rows), 3)
        self.assertEqual(aap.count_dcsync_rights(rows), 0)

    def test_one_unexpected_capable_principal(self):
        rows = [_dcsync_row()]
        self.assertEqual(aap.score_dcsync_rights(rows), 6)
        self.assertEqual(aap.count_dcsync_rights(rows), 1)

    def test_unexpected_principal_beats_entra_connect_accounts(self):
        rows = [_dcsync_row(note=_SYNC_NOTE), _dcsync_row(note=_SYNC_NOTE), _dcsync_row()]
        self.assertEqual(aap.score_dcsync_rights(rows), 6)
        self.assertEqual(aap.count_dcsync_rights(rows), 1)

    def test_values_match_ignoring_case_and_spaces(self):
        rows = [_dcsync_row(capable=" yes ", note=" unexpected ")]
        self.assertEqual(aap.score_dcsync_rights(rows), 6)

    def test_capable_row_with_an_undocumented_note_is_unexpected(self):
        rows = [_dcsync_row(note="")]
        self.assertEqual(aap.score_dcsync_rights(rows), 6)
        self.assertEqual(aap.count_dcsync_rights(rows), 1)


def _acl_row(principal, right, applies_to="-", target_type="DomainRoot"):
    return {
        "Domain": _DOMAIN_DN,
        "TargetType": target_type,
        "Target": "DC=corp,DC=example,DC=com",
        "Principal": principal,
        "Right": right,
        "AppliesTo": applies_to,
        "Inherited": "No",
    }


class Tier0AclExposureScoringTests(SimpleTestCase):
    def test_no_rows(self):
        self.assertEqual(aap.score_tier0_acl_exposure([]), 1)

    def test_account_operators_create_child_on_dc_ou(self):
        rows = [_acl_row("Account Operators (S-1-5-32-548)", "CreateChild", "bf967a86", "DCOU")]
        self.assertEqual(aap.score_tier0_acl_exposure(rows), 2)

    def test_user_can_write_spn_on_privileged_user(self):
        rows = [
            _acl_row(
                f"jsmith ({_DOMAIN_SID}-1105)", "WriteProperty", "servicePrincipalName", "PrivilegedUser"
            )
        ]
        self.assertEqual(aap.score_tier0_acl_exposure(rows), 4)

    def test_creator_owns_privileged_user(self):
        rows = [_acl_row(f"creator ({_DOMAIN_SID}-2000)", "Owner", "-", "PrivilegedUser")]
        self.assertEqual(aap.score_tier0_acl_exposure(rows), 4)

    def test_exchange_group_write_dacl_on_domain_root(self):
        rows = [_acl_row(f"Exchange Windows Permissions ({_DOMAIN_SID}-1121)", "WriteDacl")]
        self.assertEqual(aap.score_tier0_acl_exposure(rows), 5)

    def test_user_can_link_gpo_on_domain_root(self):
        rows = [_acl_row(f"gpoadmin ({_DOMAIN_SID}-1130)", "WriteProperty", "gPLink")]
        self.assertEqual(aap.score_tier0_acl_exposure(rows), 5)

    def test_user_write_dacl_on_adminsdholder(self):
        rows = [_acl_row(f"helpdesk ({_DOMAIN_SID}-1140)", "WriteDacl", "-", "AdminSDHolder")]
        self.assertEqual(aap.score_tier0_acl_exposure(rows), 6)

    def test_authenticated_users_create_child_on_dc_ou(self):
        rows = [_acl_row("S-1-5-11", "CreateChild", "bf967a86", "DCOU")]
        self.assertEqual(aap.score_tier0_acl_exposure(rows), 6)

    def test_unresolved_sid_generic_all_on_privileged_group(self):
        rows = [_acl_row(f"{_DOMAIN_SID}-4711", "GenericAll", "-", "PrivilegedGroup")]
        self.assertEqual(aap.score_tier0_acl_exposure(rows), 6)

    def test_metric_is_the_worst_row(self):
        rows = [
            _acl_row("Backup Operators (S-1-5-32-551)", "GenericAll"),
            _acl_row(f"Organization Management ({_DOMAIN_SID}-1150)", "CreateChild", "bf967a86", "DCOU"),
        ]
        self.assertEqual(aap.score_tier0_acl_exposure(rows), 4)

    def test_principal_classes(self):
        self.assertEqual(aap.classify_tier0_principal("Everyone (S-1-1-0)"), "broad")
        self.assertEqual(aap.classify_tier0_principal(f"Domain Users ({_DOMAIN_SID}-513)"), "broad")
        self.assertEqual(aap.classify_tier0_principal(f"{_DOMAIN_SID}-515"), "broad")
        self.assertEqual(aap.classify_tier0_principal("Print Operators (S-1-5-32-550)"), "operators")
        self.assertEqual(
            aap.classify_tier0_principal(f"exchange trusted subsystem ({_DOMAIN_SID}-1119)"), "exchange"
        )
        self.assertEqual(aap.classify_tier0_principal(f"svc-exchange ({_DOMAIN_SID}-1513)"), "other")
        self.assertEqual(aap.classify_tier0_principal(""), "other")

    def test_right_classes(self):
        for right in ("GenericAll", "GenericWrite", "WriteDacl", "WriteOwner"):
            self.assertEqual(aap.classify_tier0_right(right), "direct")
        for applies_to in (
            "All properties",
            "member",
            "msDS-KeyCredentialLink",
            "msDS-AllowedToActOnBehalfOfOtherIdentity",
        ):
            self.assertEqual(aap.classify_tier0_right("WriteProperty", applies_to), "direct")
        self.assertEqual(aap.classify_tier0_right("Self", "member"), "direct")
        self.assertEqual(aap.classify_tier0_right("ExtendedRight", "User-Force-Change-Password"), "direct")
        self.assertEqual(aap.classify_tier0_right("ExtendedRight", "All extended rights"), "direct")
        self.assertEqual(aap.classify_tier0_right("Owner", "-", "Tier0GPO"), "direct")
        self.assertEqual(aap.classify_tier0_right("WriteProperty", "gPLink"), "link")
        self.assertEqual(aap.classify_tier0_right("WriteProperty", "servicePrincipalName"), "indirect")
        self.assertEqual(aap.classify_tier0_right("CreateChild", "bf967a86"), "indirect")
        self.assertEqual(aap.classify_tier0_right("Owner", "-", "PrivilegedUser"), "indirect")

    def test_pairing_the_table_does_not_name_takes_the_lowest_class(self):
        self.assertEqual(aap.classify_tier0_right("WriteProperty", "description"), "indirect")
        self.assertEqual(aap.classify_tier0_right("SomethingNew"), "indirect")


def _setting_row(setting, value, finding, domain=_DOMAIN_DN):
    return {"Domain": domain, "Setting": setting, "Value": value, "Finding": finding, "Detail": ""}


class DomainSettingsScoringTests(SimpleTestCase):
    def test_no_yes_rows(self):
        rows = [
            _setting_row("MachineAccountQuota", "0", "No"),
            _setting_row("AdministratorEnabled", "True", "Info"),
            _setting_row("KrbtgtPasswordAgeDays", "-", "Unknown"),
        ]
        self.assertEqual(aap.score_domain_settings(rows), 1)
        self.assertEqual(aap.count_domain_settings(rows), 0)
        self.assertEqual(aap.unknown_count("domain_settings", rows), 1)

    def test_no_rows(self):
        self.assertEqual(aap.score_domain_settings([]), 1)

    def test_machine_account_quota(self):
        rows = [_setting_row("MachineAccountQuota", "10", "Yes")]
        self.assertEqual(aap.score_domain_settings(rows), 4)
        self.assertEqual(aap.count_domain_settings(rows), 1)

    def test_krbtgt_password_age_tiers(self):
        for value, expected in (("300", 3), ("365", 3), ("900", 4), ("1095", 4), ("1500", 5)):
            rows = [_setting_row("KrbtgtPasswordAgeDays", value, "Yes")]
            self.assertEqual(aap.score_domain_settings(rows), expected, value)

    def test_rodc_krbtgt_password_age(self):
        rows = [_setting_row("RODCKrbtgtPasswordAgeDays", "2000", "Yes")]
        self.assertEqual(aap.score_domain_settings(rows), 3)

    def test_administrator_password_age_with_account_enabled(self):
        rows = [
            _setting_row("AdministratorPasswordAgeDays", "500", "Yes"),
            _setting_row("AdministratorEnabled", "True", "Info"),
        ]
        self.assertEqual(aap.score_domain_settings(rows), 4)
        self.assertEqual(aap.count_domain_settings(rows), 1)

    def test_administrator_password_age_tiers(self):
        disabled = _setting_row("AdministratorEnabled", "False", "Info")
        enabled = _setting_row("AdministratorEnabled", "True", "Info")
        young = _setting_row("AdministratorPasswordAgeDays", "500", "Yes")
        old = _setting_row("AdministratorPasswordAgeDays", "1200", "Yes")
        self.assertEqual(aap.score_domain_settings([young, disabled]), 3)
        self.assertEqual(aap.score_domain_settings([old, disabled]), 4)
        self.assertEqual(aap.score_domain_settings([old, enabled]), 5)

    def test_enabled_administrator_of_another_domain_adds_nothing(self):
        rows = [
            _setting_row("AdministratorPasswordAgeDays", "500", "Yes"),
            _setting_row("AdministratorEnabled", "True", "Info", domain="DC=other,DC=example"),
        ]
        self.assertEqual(aap.score_domain_settings(rows), 3)

    def test_value_that_is_not_a_number_takes_the_lowest_tier(self):
        rows = [_setting_row("KrbtgtPasswordAgeDays", "N/A", "Yes")]
        self.assertEqual(aap.score_domain_settings(rows), 3)


def _trust_row(findings, direction="BiDirectional", partner="partner.example"):
    return {
        "Domain": _DOMAIN_DN,
        "TrustPartner": partner,
        "Direction": direction,
        "TrustType": "Uplevel",
        "TrustAttributes": "0x8 (FOREST_TRANSITIVE)",
        "IntraForest": "No",
        "SIDFiltering": "Enabled",
        "SelectiveAuth": "No",
        "Findings": findings,
    }


class TrustsScoringTests(SimpleTestCase):
    def test_only_intra_forest_rows(self):
        rows = [_trust_row("-"), _trust_row("-", partner="child.corp.example.com")]
        self.assertEqual(aap.score_trusts(rows), 1)
        self.assertEqual(aap.count_trusts(rows), 0)

    def test_no_rows(self):
        self.assertEqual(aap.score_trusts([]), 1)

    def test_informational_token_only(self):
        rows = [_trust_row("Info: no selective authentication")]
        self.assertEqual(aap.score_trusts(rows), 1)
        self.assertEqual(aap.count_trusts(rows), 0)

    def test_rc4_only(self):
        rows = [_trust_row("RC4 only")]
        self.assertEqual(aap.score_trusts(rows), 3)
        self.assertEqual(aap.count_trusts(rows), 1)

    def test_sid_filtering_disabled_on_inbound_trust(self):
        self.assertEqual(aap.score_trusts([_trust_row("SID filtering disabled", "Inbound")]), 3)

    def test_sid_filtering_disabled_on_bidirectional_trust(self):
        rows = [_trust_row("SID filtering disabled; RC4 only", "BiDirectional")]
        self.assertEqual(aap.score_trusts(rows), 5)
        self.assertEqual(aap.count_trusts(rows), 1)

    def test_two_trusts_each_scoring_five(self):
        rows = [
            _trust_row("SID filtering disabled", "Outbound", "one.example"),
            _trust_row("TGT delegation enabled across the trust", "Inbound", "two.example"),
        ]
        self.assertEqual(aap.score_trusts(rows), 6)
        self.assertEqual(aap.count_trusts(rows), 2)

    def test_forest_trust_treated_as_external_follows_direction(self):
        token = "Forest trust treated as external"
        self.assertEqual(aap.score_trusts([_trust_row(token, "Outbound")]), 5)
        self.assertEqual(aap.score_trusts([_trust_row(token, "Inbound")]), 3)

    def test_informational_token_beside_a_finding_does_not_change_the_score(self):
        rows = [_trust_row("RC4 only; Info: no selective authentication", "Inbound")]
        self.assertEqual(aap.score_trusts(rows), 3)
        self.assertEqual(aap.count_trusts(rows), 1)


_DC_SETTINGS = (
    "LmCompatibilityLevel",
    "NoLMHash",
    "LLMNR",
    "mDNS",
    "NetBIOS-NS",
    "LdapChannelBinding",
    "PrintSpooler",
)


def _dc_rows(dc, findings=None, values=None, read_method="PSRemoting"):
    """Seven rows for one DC; ``findings`` and ``values`` are per setting, default ``No`` and ``-``."""

    findings = findings or {}
    values = values or {}
    rows = []
    for setting in _DC_SETTINGS:
        default = "Info" if setting == "mDNS" else "No"
        rows.append(
            {
                "DC": dc,
                "Setting": setting,
                "Value": values.get(setting, "-"),
                "Finding": findings.get(setting, default),
                "Detail": "",
                "ReadMethod": read_method,
            }
        )
    return rows


def _unread_dc_rows(dc):
    return _dc_rows(dc, {setting: "Unknown" for setting in _DC_SETTINGS}, read_method="Failed")


class DcLegacyProtocolsScoringTests(SimpleTestCase):
    def test_all_no(self):
        rows = _dc_rows("DC01") + _dc_rows("DC02")
        self.assertEqual(aap.score_dc_legacy_protocols(rows), 1)
        self.assertEqual(aap.count_dc_legacy_protocols(rows), 0)
        self.assertEqual(aap.unknown_count("dc_legacy_protocols", rows), 0)

    def test_llmnr_on_one_of_two_dcs(self):
        rows = _dc_rows("DC01", {"LLMNR": "Yes"}) + _dc_rows("DC02")
        self.assertEqual(aap.score_dc_legacy_protocols(rows), 2)
        self.assertEqual(aap.count_dc_legacy_protocols(rows), 1)

    def test_llmnr_on_all_dcs(self):
        rows = _dc_rows("DC01", {"LLMNR": "Yes"}) + _dc_rows("DC02", {"LLMNR": "Yes"})
        self.assertEqual(aap.score_dc_legacy_protocols(rows), 3)
        self.assertEqual(aap.count_dc_legacy_protocols(rows), 2)

    def test_netbios_tiers(self):
        some = _dc_rows("DC01", {"NetBIOS-NS": "Yes"}) + _dc_rows("DC02")
        every = _dc_rows("DC01", {"NetBIOS-NS": "Yes"}) + _dc_rows("DC02", {"NetBIOS-NS": "Yes"})
        self.assertEqual(aap.score_dc_legacy_protocols(some), 2)
        self.assertEqual(aap.score_dc_legacy_protocols(every), 3)

    def test_ldap_channel_binding_tiers(self):
        some = _dc_rows("DC01", {"LdapChannelBinding": "Yes"}) + _dc_rows("DC02")
        every = _dc_rows("DC01", {"LdapChannelBinding": "Yes"}) + _dc_rows(
            "DC02", {"LdapChannelBinding": "Yes"}
        )
        self.assertEqual(aap.score_dc_legacy_protocols(some), 3)
        self.assertEqual(aap.score_dc_legacy_protocols(every), 4)

    def test_all_dcs_means_the_dcs_that_could_be_read(self):
        rows = _dc_rows("DC01", {"LLMNR": "Yes"}) + _unread_dc_rows("DC02")
        self.assertEqual(aap.score_dc_legacy_protocols(rows), 3)
        self.assertEqual(aap.unknown_count("dc_legacy_protocols", rows), 1)

    def test_print_spooler(self):
        rows = _dc_rows("DC01", {"PrintSpooler": "Yes"}) + _dc_rows("DC02")
        self.assertEqual(aap.score_dc_legacy_protocols(rows), 4)

    def test_lm_compatibility_level_not_set(self):
        rows = _dc_rows("DC01", {"LmCompatibilityLevel": "Yes"}, {"LmCompatibilityLevel": "Not set"})
        self.assertEqual(aap.score_dc_legacy_protocols(rows), 4)

    def test_lm_compatibility_level_three_or_four(self):
        for value in ("3", "4"):
            rows = _dc_rows("DC01", {"LmCompatibilityLevel": "Yes"}, {"LmCompatibilityLevel": value})
            self.assertEqual(aap.score_dc_legacy_protocols(rows), 4, value)

    def test_lm_compatibility_level_two_or_lower(self):
        for value in ("0", "1", "2"):
            rows = _dc_rows("DC01", {"LmCompatibilityLevel": "Yes"}, {"LmCompatibilityLevel": value})
            rows += _dc_rows("DC02")
            self.assertEqual(aap.score_dc_legacy_protocols(rows), 5, value)

    def test_no_lm_hash(self):
        rows = _dc_rows("DC01", {"NoLMHash": "Yes"}, {"NoLMHash": "0"})
        self.assertEqual(aap.score_dc_legacy_protocols(rows), 5)

    def test_every_row_unknown(self):
        rows = _unread_dc_rows("DC01") + _unread_dc_rows("DC02") + _unread_dc_rows("DC03")
        # No domain controller could be read: not assessed, never a 1.
        self.assertIsNone(aap.score_dc_legacy_protocols(rows))
        self.assertEqual(aap.count_dc_legacy_protocols(rows), 0)
        self.assertEqual(aap.unknown_count("dc_legacy_protocols", rows), 3)

    def test_mdns_is_never_scored_or_counted(self):
        rows = _dc_rows("DC01", {"mDNS": "Yes"})
        self.assertEqual(aap.score_dc_legacy_protocols(rows), 1)
        self.assertEqual(aap.count_dc_legacy_protocols(rows), 0)

    def test_metric_is_the_worst_setting(self):
        rows = _dc_rows("DC01", {"LLMNR": "Yes", "PrintSpooler": "Yes"}) + _dc_rows("DC02")
        self.assertEqual(aap.score_dc_legacy_protocols(rows), 4)
        self.assertEqual(aap.count_dc_legacy_protocols(rows), 2)


def _footprint_row(kind, finding="Info", days="-", name="MSOL_0a1b2c3d4e5f"):
    detail = "Entra Connect server: SYNC01; created 2021-03-04" if kind == "SyncAccount" else ""
    return {
        "Domain": _DOMAIN_DN,
        "Object": name,
        "Type": kind,
        "Detail": detail,
        "PasswordLastSet": "-",
        "DaysSincePwdSet": days,
        "Finding": finding,
    }


class EntraConnectFootprintScoringTests(SimpleTestCase):
    def test_no_rows(self):
        self.assertEqual(aap.score_entra_connect_footprint([]), 1)
        self.assertEqual(aap.count_entra_connect_footprint([]), 0)

    def test_one_sync_account_and_the_hybrid_join_scp(self):
        rows = [_footprint_row("SyncAccount"), _footprint_row("HybridJoinSCP")]
        self.assertEqual(aap.score_entra_connect_footprint(rows), 1)
        self.assertEqual(aap.count_entra_connect_footprint(rows), 0)

    def test_two_sync_accounts(self):
        rows = [_footprint_row("SyncAccount"), _footprint_row("SyncAccount", name="MSOL_9f8e7d6c5b4a")]
        self.assertEqual(aap.score_entra_connect_footprint(rows), 2)
        self.assertEqual(aap.count_entra_connect_footprint(rows), 0)

    def test_seamless_sso_key_200_days_old(self):
        rows = [_footprint_row("SyncAccount"), _footprint_row("SeamlessSSO", "Yes", "200", "AZUREADSSOACC")]
        self.assertEqual(aap.score_entra_connect_footprint(rows), 3)
        self.assertEqual(aap.count_entra_connect_footprint(rows), 1)

    def test_seamless_sso_key_900_days_old(self):
        rows = [_footprint_row("SeamlessSSO", "Yes", "900", "AZUREADSSOACC")]
        self.assertEqual(aap.score_entra_connect_footprint(rows), 4)

    def test_seamless_sso_boundary_and_unreadable_age(self):
        self.assertEqual(
            aap.score_entra_connect_footprint([_footprint_row("SeamlessSSO", "Yes", "365")]), 3
        )
        self.assertEqual(
            aap.score_entra_connect_footprint([_footprint_row("SeamlessSSO", "Yes", "N/A")]), 3
        )

    def test_seamless_sso_that_is_not_a_finding_scores_low(self):
        rows = [_footprint_row("SeamlessSSO", "No", "12", "AZUREADSSOACC")]
        self.assertEqual(aap.score_entra_connect_footprint(rows), 1)

    def test_unknown_rows_are_counted_apart(self):
        rows = [_footprint_row("SeamlessSSO", "Unknown", "-", "AZUREADSSOACC")]
        self.assertIsNone(aap.score_entra_connect_footprint(rows))
        rows.append(_footprint_row("HybridJoinSCP"))
        self.assertEqual(aap.score_entra_connect_footprint(rows), 1)
        self.assertEqual(aap.unknown_count("entra_connect_footprint", rows), 1)


def _esx_row(group="ESX Admins", exists="Yes", member="-", member_type="-", finding="Info"):
    return {
        "Domain": _DOMAIN_DN,
        "Group": group,
        "Exists": exists,
        "Member": member,
        "MemberType": member_type,
        "Finding": finding,
        "Detail": "",
    }


def _esx_member_rows(n, finding="Yes"):
    return [
        _esx_row(
            member=f"CN=user{index},OU=Staff,DC=corp,DC=example,DC=com", member_type="user", finding=finding
        )
        for index in range(n)
    ]


def _esx_missing_rows(finding):
    return [
        _esx_row(group=name, exists="No", finding=finding)
        for name in ("ESX Admins", "ESXi Admins", "ESX Admin")
    ]


def _account_operators_row(member="(no members)"):
    return _esx_row(group="Account Operators", member=member)


class EsxAdminsGroupScoringTests(SimpleTestCase):
    def test_only_info_rows(self):
        rows = _esx_missing_rows("Info") + [_account_operators_row()]
        self.assertEqual(aap.score_esx_admins_group(rows), 1)
        self.assertEqual(aap.count_esx_admins_group(rows), 0)

    def test_no_rows(self):
        self.assertEqual(aap.score_esx_admins_group([]), 1)

    def test_group_exists_and_is_empty(self):
        rows = [_esx_row(), _account_operators_row()]
        self.assertEqual(aap.score_esx_admins_group(rows), 1)
        self.assertEqual(aap.count_esx_admins_group(rows), 0)

    def test_member_who_is_already_a_domain_admin(self):
        rows = _esx_member_rows(1, finding="No") + [_account_operators_row()]
        self.assertEqual(aap.score_esx_admins_group(rows), 1)
        self.assertEqual(aap.count_esx_admins_group(rows), 0)

    def test_missing_group_and_account_operators_empty(self):
        rows = _esx_missing_rows("Yes") + [_account_operators_row()]
        self.assertEqual(aap.score_esx_admins_group(rows), 4)
        self.assertEqual(aap.count_esx_admins_group(rows), 1)

    def test_missing_group_and_account_operators_has_members(self):
        rows = _esx_missing_rows("Yes") + [_account_operators_row("opsuser1; opsuser2")]
        self.assertEqual(aap.score_esx_admins_group(rows), 5)
        self.assertEqual(aap.count_esx_admins_group(rows), 1)

    def test_two_members(self):
        rows = _esx_member_rows(2) + [_account_operators_row()]
        self.assertEqual(aap.score_esx_admins_group(rows), 5)
        self.assertEqual(aap.count_esx_admins_group(rows), 2)

    def test_ten_members(self):
        rows = _esx_member_rows(10) + [_account_operators_row()]
        self.assertEqual(aap.score_esx_admins_group(rows), 6)
        self.assertEqual(aap.count_esx_admins_group(rows), 10)

    def test_every_row_unknown(self):
        rows = [
            _esx_row(group=name, exists="Unknown", finding="Unknown")
            for name in ("ESX Admins", "ESXi Admins")
        ]
        rows.append(_esx_row(group="Account Operators", exists="Unknown", finding="Unknown"))
        self.assertIsNone(aap.score_esx_admins_group(rows))
        self.assertEqual(aap.count_esx_admins_group(rows), 0)
        self.assertEqual(aap.unknown_count("esx_admins_group", rows), 3)

    def test_vsphere_fact_takes_one_member_to_the_top_tier(self):
        rows = _esx_member_rows(1) + [_account_operators_row()]
        self.assertEqual(aap.score_esx_admins_group(rows), 5)
        self.assertEqual(aap.score_esx_admins_group(rows, vsphere_default_admin_group=True), 6)

    def test_vsphere_fact_changes_nothing_without_a_member_finding(self):
        missing = _esx_missing_rows("Yes") + [_account_operators_row()]
        self.assertEqual(aap.score_esx_admins_group(missing, vsphere_default_admin_group=True), 4)
        clean = _esx_member_rows(1, finding="No") + [_account_operators_row()]
        self.assertEqual(aap.score_esx_admins_group(clean, vsphere_default_admin_group=True), 1)

    def test_members_and_a_missing_group_count_together(self):
        rows = (
            _esx_member_rows(2)
            + [_esx_row(group="ESXi Admins", exists="No", finding="Yes")]
            + [_esx_row(group="ESX Admin", exists="No", finding="Yes")]
            + [_account_operators_row()]
        )
        self.assertEqual(aap.count_esx_admins_group(rows), 3)
        self.assertEqual(aap.score_esx_admins_group(rows), 5)

    def test_account_operators_that_could_not_be_read_does_not_raise_the_score(self):
        rows = _esx_missing_rows("Yes") + [
            _esx_row(group="Account Operators", member="-", finding="Unknown")
        ]
        self.assertEqual(aap.score_esx_admins_group(rows), 4)


def _backup_row(source, flags="", enabled="True"):
    return {
        "Domain": _DOMAIN_DN,
        "Account": "CN=svc-backup,OU=Service,DC=corp,DC=example,DC=com",
        "Source": source,
        "Enabled": enabled,
        "Flags": flags,
        "DaysSincePwdSet": "120",
        "LastLogonDate": "",
        "SPN": "",
    }


class BackupAccountRisksScoringTests(SimpleTestCase):
    def _check(self, rows, score, count=None, unknown=None):
        self.assertEqual(aap.score_backup_account_risks(rows), score)
        if count is not None:
            self.assertEqual(aap.count_backup_account_risks(rows), count)
        if unknown is not None:
            self.assertEqual(aap.unknown_count("backup_account_risks", rows), unknown)

    def test_no_rows(self):
        self._check([], 1, count=0, unknown=0)

    def test_service_account_without_flags(self):
        self._check([_backup_row("ServiceAccountMatch")], 1, count=0)

    def test_domain_admin_in_backup_operators(self):
        self._check([_backup_row("BackupOperators", "DomainAdmin; BackupOperator")], 1, count=0)

    def test_password_never_expires_only(self):
        self._check([_backup_row("ServiceAccountMatch", "PwdNeverExpires")], 2, count=0)

    def test_old_password(self):
        self._check([_backup_row("ServiceAccountMatch", "OldPassword; PwdNeverExpires")], 3, count=1)

    def test_admin_count(self):
        self._check([_backup_row("ServiceAccountMatch", "AdminCount")], 3, count=1)

    def test_kerberoastable_service_account(self):
        self._check([_backup_row("ServiceAccountMatch", "Kerberoastable")], 4, count=1)

    def test_backup_operators_member(self):
        self._check([_backup_row("BackupOperators", "BackupOperator")], 4, count=1)

    def test_backup_operators_member_that_could_not_be_read(self):
        self._check([_backup_row("BackupOperators", "BackupOperator", enabled="Unknown")], 4, unknown=1)

    def test_roastable_backup_operators_member(self):
        self._check([_backup_row("BackupOperators", "Kerberoastable; BackupOperator")], 5, count=1)
        self._check([_backup_row("BackupOperators", "ASREPRoastable; BackupOperator")], 5, count=1)

    def test_unconstrained_delegation(self):
        self._check([_backup_row("ServiceAccountMatch", "UnconstrainedDelegation")], 5, count=1)

    def test_service_account_in_domain_admins(self):
        self._check([_backup_row("ServiceAccountMatch", "DomainAdmin")], 5, count=1)

    def test_roastable_service_account_in_domain_admins(self):
        self._check([_backup_row("ServiceAccountMatch", "DomainAdmin; Kerberoastable")], 6, count=1)

    def test_disabled_account_is_ignored(self):
        rows = [_backup_row("ServiceAccountMatch", "DomainAdmin; Kerberoastable", enabled="False")]
        self._check(rows, 1, count=0, unknown=0)

    def test_both_sources_count_as_a_service_account(self):
        rows = [_backup_row("BackupOperators; ServiceAccountMatch", "DomainAdmin; BackupOperator")]
        self._check(rows, 5, count=1)

    def test_metric_is_the_worst_enabled_row(self):
        rows = [
            _backup_row("ServiceAccountMatch", "PwdNeverExpires"),
            _backup_row("BackupOperators", "BackupOperator"),
            _backup_row("ServiceAccountMatch", "DomainAdmin; Kerberoastable", enabled="False"),
        ]
        self._check(rows, 4, count=1)


def _inventory_row(
    object_type="Computer", role="Hypervisor", confidence="High", os_name="Windows Server 2022"
):
    return {
        "Domain": _DOMAIN_DN,
        "Object": "CN=HOST01,OU=Servers,DC=corp,DC=example,DC=com",
        "ObjectType": object_type,
        "Role": role,
        "Signals": "OperatingSystem",
        "Confidence": confidence,
        "OperatingSystem": os_name,
        "Enabled": "True",
        "PasswordLastSet": "",
        "LastLogonDate": "",
    }


class VirtBackupInventoryCountsTests(SimpleTestCase):
    def test_counts(self):
        rows = [
            _inventory_row(role="Hypervisor", confidence="High"),
            _inventory_row(role="Hypervisor", confidence="Medium"),
            _inventory_row(role="Backup", confidence="High"),
            _inventory_row(role="VirtMgmt", confidence="Low"),
            _inventory_row(object_type="User", role="Backup", confidence="High", os_name=""),
            _inventory_row(object_type="User", role="Unknown", confidence="Low", os_name=""),
        ]
        self.assertEqual(
            aap.virt_backup_inventory_counts(rows),
            {
                "virt_backup_computers": 3,
                "virt_backup_hypervisors": 2,
                "virt_backup_low_confidence": 2,
                "virt_backup_esxi_joined": "No",
                "virt_backup_unknown": 0,
            },
        )

    def test_domain_joined_esxi_host(self):
        for os_name in ("VMware ESXi", "vmkernel 8.0", "ESX"):
            counts = aap.virt_backup_inventory_counts([_inventory_row(os_name=os_name)])
            self.assertEqual(counts["virt_backup_esxi_joined"], "Yes", os_name)

    def test_esxi_text_on_a_user_row_does_not_count(self):
        rows = [_inventory_row(object_type="User", role="VirtMgmt", os_name="ESXi")]
        self.assertEqual(aap.virt_backup_inventory_counts(rows)["virt_backup_esxi_joined"], "No")

    def test_no_rows(self):
        self.assertEqual(
            aap.virt_backup_inventory_counts([]),
            {
                "virt_backup_computers": 0,
                "virt_backup_hypervisors": 0,
                "virt_backup_low_confidence": 0,
                "virt_backup_esxi_joined": "No",
                "virt_backup_unknown": 0,
            },
        )

    def test_context_file_is_not_a_metric(self):
        self.assertEqual(aap.ATTACK_PATHS_CONTEXT_KEYS, ["virt_backup_inventory", "acl_principal_members"])
        for context_key in aap.ATTACK_PATHS_CONTEXT_KEYS:
            self.assertNotIn(context_key, aap.ATTACK_PATHS_METRIC_KEYS)
            self.assertNotIn(f"{context_key}_score_override", aap.ATTACK_PATHS_SCORE_OVERRIDE_FIELDS)


_NEW_METRIC_KEYS = [
    "dcsync_rights",
    "tier0_acl_exposure",
    "domain_settings",
    "trusts",
    "dc_legacy_protocols",
    "entra_connect_footprint",
    "esx_admins_group",
    "backup_account_risks",
    # The deferred AD checks (test_ad_deferred_checks).
    "pre_win2000_access",
    "ds_heuristics",
    "operator_group_members",
    "orphaned_admin_count",
]


class NewMetricRegistrationTests(SimpleTestCase):
    def test_new_metrics_follow_the_rubric_twelve_in_order(self):
        self.assertEqual(len(aap.ATTACK_PATHS_METRIC_KEYS), 24)
        self.assertEqual(aap.ATTACK_PATHS_METRIC_KEYS[11], "adcs_ca_config")
        self.assertEqual(aap.ATTACK_PATHS_METRIC_KEYS[12:], _NEW_METRIC_KEYS)
        for metric_key in _NEW_METRIC_KEYS:
            self.assertIn(f"{metric_key}_score_override", aap.ATTACK_PATHS_SCORE_OVERRIDE_FIELDS)

    def test_domain_result_holds_every_metric(self):
        result = score_attack_paths_domain({}, {"domain": "corp.example.com"}, None)
        self.assertEqual(list(result["metric_scores"]), aap.ATTACK_PATHS_METRIC_KEYS)

    def test_count_functions_cover_the_inventory_files(self):
        expected = set(_NEW_METRIC_KEYS) - {"tier0_acl_exposure"} | {"laps_coverage"}
        self.assertEqual(set(aap.ATTACK_PATHS_COUNT_FUNCTIONS), expected)
        self.assertIs(aap.ATTACK_PATHS_COUNT_FUNCTIONS["laps_coverage"], count_laps_not_covered)

    def test_unknown_count_is_zero_for_a_metric_without_unknown_rows(self):
        self.assertEqual(aap.unknown_count("dcsync_rights", [_dcsync_row()]), 0)
        self.assertEqual(aap.unknown_count("kerberoastable", _rows(3)), 0)
        self.assertEqual(aap.unknown_count("esx_admins_group", None), 0)

    def test_constants_cover_every_new_metric(self):
        files = _NEW_METRIC_KEYS + aap.ATTACK_PATHS_CONTEXT_KEYS
        self.assertEqual(set(aap.ATTACK_PATHS_NEW_CSV_HEADER_MAP), set(files))
        self.assertEqual(set(aap.ATTACK_PATHS_NEW_FILE_HINTS), set(files))
        self.assertEqual(list(aap.ATTACK_PATHS_NEW_METRIC_LABELS), _NEW_METRIC_KEYS)
        # The ACL principal members file is context, and raises a CAP entry of its own.
        self.assertEqual(set(aap.ATTACK_PATHS_NEW_CAP_ENTRIES), set(_NEW_METRIC_KEYS) | {"acl_principal_members"})
        self.assertEqual(list(aap.ATTACK_PATHS_NEW_RUBRIC), _NEW_METRIC_KEYS)
        self.assertEqual(list(aap.ATTACK_PATHS_CONTEXT_LABELS), aap.ATTACK_PATHS_CONTEXT_KEYS)

    def test_header_map_keys_are_the_lower_cased_labels(self):
        for metric_key, headers in aap.ATTACK_PATHS_NEW_CSV_HEADER_MAP.items():
            for header, label in headers.items():
                self.assertEqual(header, label.lower(), metric_key)

    def test_cap_entries(self):
        scores = {key: entry["score"] for key, entry in aap.ATTACK_PATHS_NEW_CAP_ENTRIES.items()}
        self.assertEqual(
            scores,
            {
                "dcsync_rights": 10,
                "tier0_acl_exposure": 9,
                "domain_settings": 6,
                "trusts": 8,
                "dc_legacy_protocols": 7,
                "entra_connect_footprint": 5,
                "esx_admins_group": 9,
                "backup_account_risks": 8,
                "pre_win2000_access": 8,
                "ds_heuristics": 8,
                "operator_group_members": 7,
                "orphaned_admin_count": 5,
                "acl_principal_members": 9,
            },
        )
        issues = set()
        for metric_key, entry in aap.ATTACK_PATHS_NEW_CAP_ENTRIES.items():
            self.assertEqual(set(entry), {"issue", "recommendation", "score", "short_action"}, metric_key)
            self.assertTrue(entry["issue"] and entry["recommendation"] and entry["short_action"])
            self.assertLessEqual(len(entry["short_action"]), 140, metric_key)
            self.assertNotIn("\n", entry["short_action"])
            issues.add(entry["issue"])
        # One issue per entry: the metrics' and the ACL principal members'.
        self.assertEqual(len(issues), len(aap.ATTACK_PATHS_NEW_CAP_ENTRIES))
        self.assertEqual(
            aap.ATTACK_PATHS_NEW_CAP_ENTRIES["dcsync_rights"]["issue"],
            "Non-Administrative Principals Hold Directory Replication (DCSync) Rights",
        )

    def test_rubric_rows_are_score_and_condition(self):
        for metric_key, tiers in aap.ATTACK_PATHS_NEW_RUBRIC.items():
            scores = [score for score, _condition in tiers]
            self.assertEqual(scores, sorted(scores), metric_key)
            self.assertEqual(scores[0], 1, metric_key)
            for score, condition in tiers:
                self.assertIn(score, range(1, 7))
                self.assertTrue(condition)
                self.assertNotIn("\n", condition)

    def test_file_hints_name_the_script_output(self):
        self.assertEqual(aap.ATTACK_PATHS_NEW_FILE_HINTS["dcsync_rights"], "<client>_AD_DCSync-Rights.csv")
        self.assertEqual(
            aap.ATTACK_PATHS_NEW_FILE_HINTS["virt_backup_inventory"],
            "<client>_AD_Virt-Backup-Infrastructure.csv",
        )


class NewMetricDomainScoringTests(SimpleTestCase):
    """The new metrics inside the per-domain scorer and the project roll-up."""

    domain = "corp.example.com"

    def _score(self, files, domain_entry=None, context=None):
        entry = {"domain": self.domain}
        entry.update(domain_entry or {})
        return score_attack_paths_domain({self.domain: files}, entry, None, context)

    def test_new_metrics_are_scored_from_the_domains_files(self):
        result = self._score(
            {
                "dcsync_rights": [_dcsync_row()],
                "domain_settings": [_setting_row("MachineAccountQuota", "10", "Yes")],
                "backup_account_risks": [_backup_row("ServiceAccountMatch", "PwdNeverExpires")],
            }
        )
        self.assertEqual(result["metric_scores"]["dcsync_rights"], 6)
        self.assertEqual(result["metric_scores"]["domain_settings"], 4)
        self.assertEqual(result["metric_scores"]["backup_account_risks"], 2)
        self.assertEqual(result["metric_scores"]["tier0_acl_exposure"], 1)
        self.assertEqual(result["aggregate"], 6.0)

    def test_override_beats_the_computed_score(self):
        files = {"dcsync_rights": [_dcsync_row()]}
        result = self._score(files, {"dcsync_rights_score_override": 3})
        self.assertEqual(result["metric_scores"]["dcsync_rights"], 3)
        self.assertEqual(result["aggregate"], 3.0)

    def test_override_can_raise_a_metric_whose_rows_are_unknown(self):
        files = {"esx_admins_group": [_esx_row(exists="Unknown", finding="Unknown")]}
        self.assertIsNone(self._score(files)["metric_scores"]["esx_admins_group"])
        result = self._score(files, {"esx_admins_group_score_override": 5})
        self.assertEqual(result["metric_scores"]["esx_admins_group"], 5)

    def test_aggregate_bump_with_two_new_metrics_at_five_or_more(self):
        files = {
            "trusts": [_trust_row("SID filtering disabled", "Outbound")],
            "backup_account_risks": [_backup_row("ServiceAccountMatch", "DomainAdmin")],
        }
        result = self._score(files)
        self.assertEqual(result["metric_scores"]["trusts"], 5)
        self.assertEqual(result["metric_scores"]["backup_account_risks"], 5)
        self.assertEqual(result["aggregate"], 5.5)

    def test_aggregate_bump_with_a_new_and_an_existing_metric(self):
        files = {
            "gpp_passwords": _rows(1),
            "domain_settings": [_setting_row("KrbtgtPasswordAgeDays", "1500", "Yes")],
        }
        self.assertEqual(self._score(files)["aggregate"], 5.5)

    def test_one_new_metric_at_five_does_not_bump(self):
        files = {"domain_settings": [_setting_row("KrbtgtPasswordAgeDays", "1500", "Yes")]}
        self.assertEqual(self._score(files)["aggregate"], 5.0)

    def test_esx_admins_group_without_the_vsphere_fact(self):
        files = {"esx_admins_group": _esx_member_rows(1)}
        self.assertEqual(self._score(files)["metric_scores"]["esx_admins_group"], 5)
        self.assertEqual(self._score(files, context={})["metric_scores"]["esx_admins_group"], 5)
        context = {"vsphere_default_admin_group": False}
        self.assertEqual(self._score(files, context=context)["metric_scores"]["esx_admins_group"], 5)

    def test_esx_admins_group_with_the_vsphere_fact(self):
        files = {"esx_admins_group": _esx_member_rows(1)}
        context = {"vsphere_default_admin_group": True}
        self.assertEqual(self._score(files, context=context)["metric_scores"]["esx_admins_group"], 6)

    def test_vsphere_fact_is_also_read_from_the_facts_block(self):
        files = {"esx_admins_group": _esx_member_rows(1)}
        context = {"facts": {"vsphere_default_admin_group": True}}
        self.assertEqual(self._score(files, context=context)["metric_scores"]["esx_admins_group"], 6)

    def test_dc_legacy_protocols_without_a_file_is_not_assessed(self):
        result = self._score({})
        self.assertIsNone(result["metric_scores"]["dc_legacy_protocols"])
        self.assertEqual(result["aggregate"], 1.0)

    def test_dc_legacy_protocols_with_an_empty_file_scores_low(self):
        result = self._score({"dc_legacy_protocols": []})
        self.assertEqual(result["metric_scores"]["dc_legacy_protocols"], 1)

    def test_dc_legacy_protocols_override_applies_without_a_file(self):
        result = self._score({}, {"dc_legacy_protocols_score_override": 4})
        self.assertEqual(result["metric_scores"]["dc_legacy_protocols"], 4)
        self.assertEqual(result["aggregate"], 4.0)

    def test_other_new_metrics_score_low_without_a_file(self):
        result = self._score({})
        for metric_key in _NEW_METRIC_KEYS:
            if metric_key in aap.ATTACK_PATHS_NOT_ASSESSED_WITHOUT_FILE:
                # Not assessed without its file: the DC legacy file, and the deferred AD checks.
                self.assertIsNone(result["metric_scores"][metric_key], metric_key)
                continue
            self.assertEqual(result["metric_scores"][metric_key], 1, metric_key)

    def test_context_file_rows_are_never_scored(self):
        result = self._score({"virt_backup_inventory": [_inventory_row(os_name="VMware ESXi")]})
        self.assertNotIn("virt_backup_inventory", result["metric_scores"])
        self.assertEqual(result["aggregate"], 1.0)


class NewMetricRollupTests(SimpleTestCase):
    def test_rollup_takes_the_worst_domain_and_passes_the_context(self):
        artifacts = {
            "corp.example.com": {"esx_admins_group": _esx_member_rows(1)},
            "child.example.com": {"trusts": [_trust_row("RC4 only")]},
        }
        domains = [{"domain": "corp.example.com"}, {"domain": "child.example.com"}]
        result = score_attack_paths(artifacts, domains, [])
        self.assertEqual(result["metric_scores"]["esx_admins_group"], 5)
        self.assertEqual(result["metric_scores"]["trusts"], 3)
        self.assertEqual(result["aggregate"], 5.0)

        with_fact = score_attack_paths(artifacts, domains, [], {"vsphere_default_admin_group": True})
        self.assertEqual(with_fact["domains"]["corp.example.com"]["metric_scores"]["esx_admins_group"], 6)
        self.assertEqual(with_fact["domains"]["child.example.com"]["metric_scores"]["esx_admins_group"], 1)
        self.assertEqual(with_fact["aggregate"], 6.0)

    def test_metric_assessed_in_one_domain_rolls_up_from_that_domain(self):
        artifacts = {
            "corp.example.com": {"dc_legacy_protocols": _dc_rows("DC01", {"PrintSpooler": "Yes"})},
            "child.example.com": {},
        }
        domains = [{"domain": "corp.example.com"}, {"domain": "child.example.com"}]
        result = score_attack_paths(artifacts, domains, [])
        self.assertEqual(result["metric_scores"]["dc_legacy_protocols"], 4)
        self.assertIsNone(result["domains"]["child.example.com"]["metric_scores"]["dc_legacy_protocols"])

    def test_metric_no_domain_assessed_rolls_up_to_none(self):
        result = score_attack_paths({}, [{"domain": "corp.example.com"}], [])
        self.assertIsNone(result["metric_scores"]["dc_legacy_protocols"])
        self.assertEqual(result["metric_scores"]["dcsync_rights"], 1)
        self.assertEqual(result["aggregate"], 1.0)

    def test_existing_callers_need_no_context(self):
        result = score_attack_paths({}, [{"domain": "corp.example.com"}])
        self.assertEqual(len(result["metric_scores"]), 24)


# ---------------------------------------------------------------------------
# Review finding CW-B03: a row that could not be read is neither a finding nor
# a clean result. Each of the eight later metrics gets the same five cases: a
# finding, an explicit "no finding", an empty file, a file of nothing but
# unread rows, and unread rows beside a finding.
# ---------------------------------------------------------------------------


def _blank(row, *columns):
    """Return ``row`` with ``columns`` emptied, as a short or damaged row is stored."""

    row = dict(row)
    for column in columns:
        row[column] = ""
    return row


def _reword(row, **cells):
    row = dict(row)
    row.update(cells)
    return row


class UnreadRowsTests(SimpleTestCase):
    """Per metric: (score function, count function, the five files)."""

    def _check(self, metric, rows, score, count=None, unknown=None, **score_kwargs):
        scorer = getattr(aap, f"score_{metric}")
        self.assertEqual(scorer(rows, **score_kwargs), score, metric)
        if count is not None:
            self.assertEqual(aap.ATTACK_PATHS_COUNT_FUNCTIONS.get(metric, len)(rows), count, metric)
        if unknown is not None:
            self.assertEqual(aap.unknown_count(metric, rows), unknown, metric)

    def test_every_later_metric_has_an_unknown_count(self):
        self.assertEqual(
            sorted(aap.ATTACK_PATHS_UNKNOWN_COUNT_FUNCTIONS),
            sorted(list(aap.ATTACK_PATHS_NEW_METRIC_LABELS) + ["acl_principal_members"]),
        )
        for metric in aap.ATTACK_PATHS_NEW_METRIC_LABELS:
            self.assertEqual(aap.unknown_count(metric, []), 0)
            self.assertEqual(aap.unknown_count(metric, None), 0)

    def test_dcsync_rights(self):
        positive = _dcsync_row()
        negative = _dcsync_row(capable="No")
        blank = _blank(_dcsync_row(), "DCSyncCapable")
        misspelt = _reword(_dcsync_row(), DCSyncCapable="Y")
        self._check("dcsync_rights", [positive], 6, count=1, unknown=0)
        self._check("dcsync_rights", [negative], 2, count=0, unknown=0)
        self._check("dcsync_rights", [], 1, count=0, unknown=0)
        # A row that does not say whether the principal can DCSync is not "partial rights only".
        self._check("dcsync_rights", [blank], None, count=0, unknown=1)
        self._check("dcsync_rights", [blank, misspelt], None, count=0, unknown=2)
        self._check("dcsync_rights", [blank, positive], 6, count=1, unknown=1)
        self._check("dcsync_rights", [blank, negative], 2, count=0, unknown=1)

    def test_tier0_acl_exposure(self):
        positive = _acl_row(f"helpdesk ({_DOMAIN_SID}-1601)", "WriteDacl", target_type="AdminSDHolder")
        operators = _acl_row("Account Operators (S-1-5-32-548)", "CreateChild", target_type="DCOU")
        no_right = _blank(positive, "Right")
        odd_right = _reword(positive, Right="FullControl")
        no_principal = _blank(operators, "Principal")
        no_property = _acl_row(f"jsmith ({_DOMAIN_SID}-1105)", "WriteProperty", applies_to="")
        self._check("tier0_acl_exposure", [positive], 6, count=1, unknown=0)
        self._check("tier0_acl_exposure", [operators], 2, count=1, unknown=0)
        self._check("tier0_acl_exposure", [], 1, count=0, unknown=0)
        # Every row is a finding, so an unread one is still counted and never scores 1.
        for row in (no_right, odd_right, no_principal, no_property):
            self._check("tier0_acl_exposure", [row], 4, count=1, unknown=1)
        self._check("tier0_acl_exposure", [no_right, positive], 6, count=2, unknown=1)
        owner = _acl_row(f"creator ({_DOMAIN_SID}-2000)", "Owner", target_type="")
        self.assertEqual(aap.unknown_count("tier0_acl_exposure", [owner]), 1)

    def test_domain_settings(self):
        positive = _setting_row("MachineAccountQuota", "10", "Yes")
        negative = _setting_row("MachineAccountQuota", "0", "No")
        unknown = _setting_row("KrbtgtPasswordAgeDays", "-", "Unknown")
        blank = _setting_row("KrbtgtPasswordAgeDays", "400", "")
        misspelt = _setting_row("KrbtgtPasswordAgeDays", "400", "Yess")
        self._check("domain_settings", [positive], 4, count=1, unknown=0)
        self._check("domain_settings", [negative], 1, count=0, unknown=0)
        self._check("domain_settings", [], 1, count=0, unknown=0)
        self._check("domain_settings", [unknown, blank, misspelt], None, count=0, unknown=3)
        self._check("domain_settings", [unknown, blank, positive], 4, count=1, unknown=2)
        self._check("domain_settings", [blank, negative], 1, count=0, unknown=1)

    def test_domain_settings_finding_without_its_age_is_counted_and_reported(self):
        no_age = _setting_row("KrbtgtPasswordAgeDays", "N/A", "Yes")
        self._check("domain_settings", [no_age], 3, count=1, unknown=1)
        unnamed = _setting_row("", "5", "Yes")
        self._check("domain_settings", [unnamed], 3, count=1, unknown=1)
        # The quota needs no number: the finding itself is the score.
        self._check("domain_settings", [_setting_row("MachineAccountQuota", "", "Yes")], 4, count=1, unknown=0)

    def test_trusts(self):
        positive = _trust_row("SID filtering disabled", "Outbound")
        negative = _trust_row("-")
        blank = _trust_row("")
        self._check("trusts", [positive], 5, count=1, unknown=0)
        self._check("trusts", [negative], 1, count=0, unknown=0)
        self._check("trusts", [_trust_row("Info: no selective authentication")], 1, count=0, unknown=0)
        self._check("trusts", [], 1, count=0, unknown=0)
        self._check("trusts", [blank, blank], None, count=0, unknown=2)
        self._check("trusts", [blank, positive], 5, count=1, unknown=1)
        self._check("trusts", [blank, negative], 1, count=0, unknown=1)

    def test_trust_finding_without_a_direction_takes_the_lower_tier_and_is_reported(self):
        for direction in ("", "Disabled", "Sideways"):
            rows = [_trust_row("SID filtering disabled", direction)]
            self._check("trusts", rows, 3, count=1, unknown=1)
        # RC4 and TGT delegation do not depend on the direction.
        self._check("trusts", [_trust_row("RC4 only", "")], 3, count=1, unknown=0)
        self._check("trusts", [_trust_row("Certificate trust broken")], 3, count=1, unknown=1)

    def test_dc_legacy_protocols(self):
        positive = _dc_rows("DC01", {"PrintSpooler": "Yes"})
        negative = _dc_rows("DC02")
        unread = _unread_dc_rows("DC03")
        blank = [_blank(row, "Finding") for row in _dc_rows("DC04")]
        misspelt = [_reword(row, Finding="Nope") for row in _dc_rows("DC05")]
        self._check("dc_legacy_protocols", positive, 4, count=1, unknown=0)
        self._check("dc_legacy_protocols", negative, 1, count=0, unknown=0)
        self._check("dc_legacy_protocols", [], 1, count=0, unknown=0)
        self._check("dc_legacy_protocols", unread, None, count=0, unknown=1)
        # A blank or misspelt Finding is not a "No", whatever the read method says.
        self._check("dc_legacy_protocols", blank + misspelt, None, count=0, unknown=2)
        self._check("dc_legacy_protocols", unread + blank + positive, 4, count=1, unknown=2)
        self._check("dc_legacy_protocols", unread + negative, 1, count=0, unknown=1)

    def test_dc_legacy_protocols_needs_a_scored_setting_that_was_read(self):
        # mDNS is never scored: a controller that answered for nothing else was not read.
        rows = _dc_rows("DC01", {setting: "Unknown" for setting in _DC_SETTINGS if setting != "mDNS"})
        self.assertEqual([row["Finding"] for row in rows if row["Setting"] == "mDNS"], ["Info"])
        self._check("dc_legacy_protocols", rows, None, count=0, unknown=1)

    def test_entra_connect_footprint(self):
        positive = _footprint_row("SeamlessSSO", "Yes", "900", "AZUREADSSOACC")
        negative = _footprint_row("SeamlessSSO", "No", "12", "AZUREADSSOACC")
        blank = _footprint_row("SeamlessSSO", "", "900", "AZUREADSSOACC")
        misspelt = _footprint_row("SeamlessSSO", "True", "900", "AZUREADSSOACC")
        no_type = _footprint_row("", "Info")
        self._check("entra_connect_footprint", [positive], 4, count=1, unknown=0)
        self._check("entra_connect_footprint", [negative], 1, count=0, unknown=0)
        self._check("entra_connect_footprint", [], 1, count=0, unknown=0)
        self._check("entra_connect_footprint", [blank, misspelt, no_type], None, count=0, unknown=3)
        self._check("entra_connect_footprint", [blank, positive], 4, count=1, unknown=1)
        self._check("entra_connect_footprint", [blank, negative], 1, count=0, unknown=1)
        # A flagged key with no readable age is a finding on the lower tier, and is reported.
        no_age = _footprint_row("SeamlessSSO", "Yes", "N/A", "AZUREADSSOACC")
        self._check("entra_connect_footprint", [no_age], 3, count=1, unknown=1)

    def test_esx_admins_group(self):
        positive = _esx_member_rows(1) + [_account_operators_row()]
        negative = _esx_member_rows(1, finding="No") + [_account_operators_row()]
        blank = [_blank(row, "Finding") for row in _esx_member_rows(2)]
        misspelt = [_reword(row, Finding="Maybe") for row in _esx_member_rows(1)]
        self._check("esx_admins_group", positive, 5, count=1, unknown=0)
        self._check("esx_admins_group", negative, 1, count=0, unknown=0)
        self._check("esx_admins_group", [], 1, count=0, unknown=0)
        self._check("esx_admins_group", blank + misspelt, None, count=0, unknown=3)
        self._check("esx_admins_group", blank + positive, 5, count=1, unknown=2)
        self._check("esx_admins_group", blank + negative, 1, count=0, unknown=2)

    def test_esx_admins_group_account_operators_row_is_not_evidence_for_a_one(self):
        rows = [_blank(row, "Finding") for row in _esx_missing_rows("Info")] + [_account_operators_row()]
        self._check("esx_admins_group", rows, None, count=0, unknown=3)

    def test_esx_admins_group_flagged_row_that_does_not_say_whether_the_group_exists(self):
        rows = [_esx_row(exists="", finding="Yes"), _account_operators_row()]
        # Counted as the missing group, the lower of the two tiers, and reported.
        self._check("esx_admins_group", rows, 4, count=1, unknown=1)
        rows = _esx_missing_rows("Yes") + [_account_operators_row(member="")]
        self._check("esx_admins_group", rows, 4, count=1, unknown=1)

    def test_backup_account_risks(self):
        positive = _backup_row("ServiceAccountMatch", "DomainAdmin")
        negative = _backup_row("ServiceAccountMatch")
        disabled = _backup_row("ServiceAccountMatch", "DomainAdmin", enabled="False")
        unread = _backup_row("BackupOperators", "", enabled="Unknown")
        blank = _backup_row("BackupOperators", "", enabled="")
        self._check("backup_account_risks", [positive], 5, count=1, unknown=0)
        self._check("backup_account_risks", [negative], 1, count=0, unknown=0)
        self._check("backup_account_risks", [disabled], 1, count=0, unknown=0)
        self._check("backup_account_risks", [], 1, count=0, unknown=0)
        self._check("backup_account_risks", [unread, blank], None, count=0, unknown=2)
        self._check("backup_account_risks", [unread, positive], 5, count=1, unknown=1)
        self._check("backup_account_risks", [unread, negative], 1, count=0, unknown=1)

    def test_backup_account_with_a_flag_or_source_the_table_does_not_know_is_reported(self):
        odd_flag = _backup_row("ServiceAccountMatch", "DomainAdmin; Tier0Owner")
        self._check("backup_account_risks", [odd_flag], 5, count=1, unknown=1)
        only_odd = _backup_row("ServiceAccountMatch", "Tier0Owner")
        self._check("backup_account_risks", [only_odd], None, count=0, unknown=1)
        no_source = _backup_row("", "DomainAdmin")
        self._check("backup_account_risks", [no_source], None, count=0, unknown=1)
        # An account that could not be read still scores on the flags it does carry.
        self._check(
            "backup_account_risks", [_backup_row("BackupOperators", "BackupOperator", "Unknown")], 4, unknown=1
        )

    def test_inventory_counts_do_not_read_an_unread_row_as_nothing(self):
        unread = [_inventory_row(object_type=""), _inventory_row(confidence="Certain")]
        counts = aap.virt_backup_inventory_counts(unread)
        self.assertEqual(
            counts,
            {
                "virt_backup_computers": None,
                "virt_backup_hypervisors": None,
                "virt_backup_low_confidence": None,
                "virt_backup_esxi_joined": None,
                "virt_backup_unknown": 2,
            },
        )
        mixed = aap.virt_backup_inventory_counts(unread + [_inventory_row()])
        self.assertEqual(mixed["virt_backup_computers"], 1)
        self.assertEqual(mixed["virt_backup_unknown"], 2)
        self.assertEqual(mixed["virt_backup_esxi_joined"], "No")
        esxi = aap.virt_backup_inventory_counts([_inventory_row(object_type="", os_name="VMware ESXi")])
        self.assertIsNone(esxi["virt_backup_esxi_joined"])
        self.assertEqual(
            aap.virt_backup_inventory_counts([_inventory_row(os_name="VMware ESXi")])["virt_backup_esxi_joined"],
            "Yes",
        )


class UnreadRowsDomainTests(SimpleTestCase):
    """The same rule through the per-domain scorer, the roll-up and the derived values."""

    domain = "corp.example.com"

    def _score(self, files, domain_entry=None):
        entry = {"domain": self.domain}
        entry.update(domain_entry or {})
        return score_attack_paths_domain({self.domain: files}, entry, None)

    def test_file_of_unread_rows_is_not_assessed_and_left_out_of_the_aggregate(self):
        files = {
            "domain_settings": [_setting_row("MachineAccountQuota", "-", "Unknown")],
            "dc_legacy_protocols": _unread_dc_rows("DC01"),
            "trusts": [_trust_row("RC4 only")],
        }
        result = self._score(files)
        self.assertIsNone(result["metric_scores"]["domain_settings"])
        self.assertIsNone(result["metric_scores"]["dc_legacy_protocols"])
        self.assertEqual(result["metric_scores"]["trusts"], 3)
        self.assertEqual(result["aggregate"], 3.0)

    def test_override_scores_a_metric_that_is_not_assessed(self):
        files = {"domain_settings": [_setting_row("MachineAccountQuota", "", "")]}
        self.assertIsNone(self._score(files)["metric_scores"]["domain_settings"])
        result = self._score(files, {"domain_settings_score_override": 1})
        self.assertEqual(result["metric_scores"]["domain_settings"], 1)

    def test_rollup_takes_the_domain_that_was_read(self):
        artifacts = {
            "corp.example.com": {"dcsync_rights": [_blank(_dcsync_row(), "DCSyncCapable")]},
            "child.example.com": {"dcsync_rights": [_dcsync_row(capable="No")]},
        }
        domains = [{"domain": "corp.example.com"}, {"domain": "child.example.com"}]
        result = score_attack_paths(artifacts, domains, [])
        self.assertIsNone(result["domains"]["corp.example.com"]["metric_scores"]["dcsync_rights"])
        self.assertEqual(result["metric_scores"]["dcsync_rights"], 2)
        only = score_attack_paths(artifacts, domains[:1], [])
        self.assertIsNone(only["metric_scores"]["dcsync_rights"])

    def test_twelve_older_metrics_are_scored_as_before(self):
        files = {
            "kerberoastable": [{"Privileged": ""}, {"Privileged": "maybe"}],
            "ldap_bind_test": [{"AnonymousBind": "", "UnsignedBind": ""}],
            "laps_coverage": [{"LegacyLAPS": "", "WindowsLAPS": ""}],
        }
        result = self._score(files)
        self.assertEqual(result["metric_scores"]["kerberoastable"], 2)
        self.assertEqual(result["metric_scores"]["ldap_bind_test"], 1)
        self.assertEqual(result["metric_scores"]["laps_coverage"], 5)
        self.assertEqual(aap.unknown_count("ldap_bind_test", files["ldap_bind_test"]), 0)

    def test_derived_values_hold_an_unknown_count_for_every_later_metric(self):
        values = aap.derived_domain_values(
            {
                "dcsync_rights": [_blank(_dcsync_row(), "DCSyncCapable"), _dcsync_row()],
                "trusts": [],
                "virt_backup_inventory": [_inventory_row(confidence="")],
            }
        )
        self.assertEqual(values["dcsync_rights_unknown"], 1)
        self.assertEqual(values["trusts_unknown"], 0)
        self.assertIsNone(values["tier0_acl_exposure_unknown"])
        self.assertEqual(values["virt_backup_unknown"], 1)
        self.assertIsNone(values["virt_backup_computers"])
        for metric in aap.ATTACK_PATHS_NEW_METRIC_LABELS:
            self.assertIn(f"{metric}_unknown", aap.ATTACK_PATHS_DERIVED_DOMAIN_KEYS)
        self.assertIn("virt_backup_unknown", aap.ATTACK_PATHS_DERIVED_DOMAIN_KEYS)
        self.assertIsNone(aap.derived_domain_values(None)["virt_backup_unknown"])


def _valid_rows_by_file():
    """One row per file that every exported cell rule accepts."""

    return {
        "dcsync_rights": _dcsync_row(),
        "tier0_acl_exposure": _acl_row(f"helpdesk ({_DOMAIN_SID}-1601)", "WriteDacl"),
        "domain_settings": _setting_row("MachineAccountQuota", "10", "Yes"),
        "trusts": _trust_row("RC4 only"),
        "dc_legacy_protocols": _dc_rows("DC01")[0],
        "entra_connect_footprint": _footprint_row("SyncAccount"),
        "esx_admins_group": _esx_row(),
        "backup_account_risks": _backup_row("BackupOperators", "BackupOperator"),
        "virt_backup_inventory": _inventory_row(),
    }


class NewFileCellRuleTests(SimpleTestCase):
    """``ATTACK_PATHS_NEW_CELL_RULES``: what the upload handler is to refuse."""

    def _spec(self, key):
        from ghostwriter.rolodex.scoring.types import UploadSpec

        return UploadSpec(
            key=key,
            label=key,
            artifact_key=key,
            required_headers=tuple(aap.ATTACK_PATHS_NEW_CSV_HEADER_MAP[key].values()),
            cell_rules=aap.ATTACK_PATHS_NEW_CELL_RULES.get(key, {}),
            free_text_headers=aap.ATTACK_PATHS_NEW_FREE_TEXT_HEADERS.get(key, ()),
        )

    def _read(self, key, row):
        from django.core.files.uploadedfile import SimpleUploadedFile

        from ghostwriter.rolodex import option_uploads

        spec = self._spec(key)
        lines = ["\t".join(spec.required_headers), "\t".join(row[header] for header in spec.required_headers)]
        upload = SimpleUploadedFile(f"{key}.csv", ("\r\n".join(lines) + "\r\n").encode("utf-16"))
        return option_uploads.read_upload(upload, spec)["rows"]

    def test_rules_name_columns_of_their_file_and_cover_the_nine_files(self):
        self.assertEqual(sorted(aap.ATTACK_PATHS_NEW_CELL_RULES), sorted(aap.ATTACK_PATHS_NEW_CSV_HEADER_MAP))
        for key, rules in aap.ATTACK_PATHS_NEW_CELL_RULES.items():
            columns = set(aap.ATTACK_PATHS_NEW_CSV_HEADER_MAP[key].values())
            self.assertTrue(rules, key)
            self.assertLessEqual(set(rules), columns, key)
            self.assertLessEqual(set(aap.ATTACK_PATHS_NEW_FREE_TEXT_HEADERS.get(key, ())), columns, key)
            for column, rule in rules.items():
                self.assertIn(rule.kind, ("choice", "text"), (key, column))
                self.assertEqual(bool(rule.choices), rule.kind == "choice", (key, column))

    def test_finding_columns_list_the_four_words_of_the_specs(self):
        for key in ("domain_settings", "dc_legacy_protocols", "entra_connect_footprint", "esx_admins_group"):
            rule = aap.ATTACK_PATHS_NEW_CELL_RULES[key]["Finding"]
            self.assertEqual(rule.choices, ("Yes", "No", "Info", "Unknown"))
            self.assertTrue(rule.required)
        self.assertEqual(
            aap.ATTACK_PATHS_NEW_CELL_RULES["backup_account_risks"]["Enabled"].choices,
            ("True", "False", "Unknown"),
        )
        self.assertEqual(
            aap.ATTACK_PATHS_NEW_CELL_RULES["esx_admins_group"]["Exists"].choices, ("Yes", "No", "Unknown")
        )

    def test_a_valid_row_of_each_file_is_accepted(self):
        for key, row in _valid_rows_by_file().items():
            self.assertEqual(self._read(key, row), [row], key)

    def test_a_word_outside_the_list_or_a_blank_is_refused_for_every_rule(self):
        from ghostwriter.rolodex import option_uploads

        for key, row in _valid_rows_by_file().items():
            for column, rule in aap.ATTACK_PATHS_NEW_CELL_RULES[key].items():
                cases = [""] if rule.required else []
                if rule.kind == "choice":
                    cases.append("Perhaps")
                self.assertTrue(cases, (key, column))
                for value in cases:
                    with self.assertRaises(option_uploads.UploadError, msg=(key, column, value)) as raised:
                        self._read(key, _reword(row, **{column: value}))
                    self.assertIn(column, str(raised.exception))
                    self.assertNotIn("Perhaps", str(raised.exception))
