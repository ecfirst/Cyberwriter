"""The Entra identity baseline option (``iam.entra_identity``).

``IAM_Audit.ps1`` writes four files for a Microsoft Entra tenant: the thirteen
baseline checks ``EB-01`` to ``EB-13`` and three detail files (privileged role
holders, application permissions, accounts that cannot use MFA). The baseline
is per project and has nothing to do with an Active Directory domain, so it
also works for a client that has none.

A check scores above 1 only when its status is ``Not-Compliant``. A check the
tool reports as ``Unknown`` is not scored and not counted: it is left not
assessed, as a blank status or a word the tool does not write is, and the
card warns which checks those are (decided 2026-12-18; the scoring spec's
"``Unknown`` scores 1 and increments ``baseline_unknown``" no longer
applies). Three checks read a detail file to
decide how bad a failure is; without the file, or when its rows leave out
what the rule reads, the check's fallback score is used and the card says so.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Mapping, Optional, Tuple

from ghostwriter.rolodex.numbers import whole_number
from ghostwriter.rolodex.option_uploads import upload_present, upload_rows
from ghostwriter.rolodex.scoring.common import finalize, is_true, norm
from ghostwriter.rolodex.scoring.context import option_flag
from ghostwriter.rolodex.scoring.types import CellRule, OptionDefinition, OptionScore, UploadSpec

ARTIFACT_KEY = "entra_identity"

STATUS_COMPLIANT = "Compliant"
STATUS_NOT_COMPLIANT = "Not-Compliant"
STATUS_UNKNOWN = "Unknown"
STATUS_NA = "N/A"
STATUS_INFO = "Info"
# Not written by the tool: a row whose status is some other word, and a check with no row.
STATUS_INVALID = "Invalid"
STATUS_MISSING = "Missing"

# (check ID, metric key, label), in the order the tool writes them.
_CHECKS: Tuple[Tuple[str, str, str], ...] = (
    ("EB-01", "security_defaults", "Security defaults state"),
    ("EB-02", "mfa_all_users", "MFA required for all users"),
    ("EB-03", "mfa_admins", "MFA required for administrative roles"),
    ("EB-04", "legacy_auth_blocked", "Legacy authentication blocked"),
    ("EB-05", "device_code_blocked", "Device code flow blocked"),
    ("EB-06", "mfa_capable", "Member users are MFA capable"),
    ("EB-07", "global_admin_count", "Global Administrator count"),
    ("EB-08", "privileged_synced", "Privileged roles held by synced accounts"),
    ("EB-09", "privileged_guests", "Privileged roles held by guests or service principals"),
    ("EB-10", "user_consent", "User consent to applications"),
    ("EB-11", "high_priv_apps", "Applications holding high-privilege Graph application permissions"),
    ("EB-12", "directory_sync", "Directory sync health and password hash sync"),
    ("EB-13", "sync_role_members", "Directory Synchronization Accounts role members"),
)

ENTRA_IDENTITY_CHECK_KEYS: Tuple[str, ...] = tuple(key for _, key, _ in _CHECKS)
ENTRA_IDENTITY_CHECK_IDS: Dict[str, str] = {key: check_id for check_id, key, _ in _CHECKS}
ENTRA_IDENTITY_CHECK_LABELS: Dict[str, str] = {key: label for _, key, label in _CHECKS}
_KEY_BY_ID: Dict[str, str] = {check_id: key for check_id, key, _ in _CHECKS}

# The check that only records a setting. It never scores above 1.
_INFO_ONLY_CHECK = "security_defaults"

# Score of a Not-Compliant check that needs nothing but its status, with the sentence that explains it.
_FIXED_SCORES: Dict[str, Tuple[int, str]] = {
    "mfa_all_users": (5, "MFA is not enforced for all users."),
    "mfa_admins": (6, "MFA is not enforced for administrative roles."),
    "legacy_auth_blocked": (5, "Legacy authentication is not blocked."),
    "device_code_blocked": (3, "The device code sign-in flow is not blocked."),
    "privileged_guests": (5, "A guest account holds the Global Administrator role."),
    "directory_sync": (3, "Directory synchronization is unhealthy or password hash synchronization is off."),
    "sync_role_members": (5, "An unexpected account holds the Directory Synchronization Accounts role."),
}

# Score used when a check is Not-Compliant and its detail file cannot settle how bad it is.
ENTRA_IDENTITY_FALLBACK_SCORES: Dict[str, int] = {
    "mfa_capable": 3,
    "global_admin_count": 3,
    "privileged_synced": 5,
    "user_consent": 3,
    "high_priv_apps": 4,
}

_LEGACY_CONSENT_POLICY = "microsoft-user-default-legacy"
_GLOBAL_ADMINISTRATOR = "globaladministrator"

# EB-11: permission class -> (score for a third-party application, score for a tenant application, permissions).
_PERMISSION_CLASSES: Tuple[Tuple[str, int, int, Tuple[str, ...]], ...] = (
    (
        "tenant takeover",
        5,
        4,
        (
            "RoleManagement.ReadWrite.Directory",
            "AppRoleAssignment.ReadWrite.All",
            "Application.ReadWrite.All",
            "Directory.ReadWrite.All",
            "UserAuthenticationMethod.ReadWrite.All",
            "Policy.ReadWrite.ConditionalAccess",
            "PrivilegedAccess.ReadWrite.AzureAD",
            "Domain.ReadWrite.All",
        ),
    ),
    ("directory write", 4, 3, ("User.ReadWrite.All", "Group.ReadWrite.All", "GroupMember.ReadWrite.All")),
    (
        "data access",
        4,
        3,
        (
            "Mail.Read",
            "Mail.ReadWrite",
            "Mail.Send",
            "Files.ReadWrite.All",
            "Sites.ReadWrite.All",
            "Sites.FullControl.All",
            "full_access_as_app",
        ),
    ),
)
# Lower-cased permission -> (class, third-party score, tenant score).
_PERMISSION_SCORES: Dict[str, Tuple[str, int, int]] = {
    permission.lower(): (label, third_party, tenant)
    for label, third_party, tenant, permissions in _PERMISSION_CLASSES
    for permission in permissions
}
_ALL_DISABLED_SCORE = 2


# ---------------------------------------------------------------------------
# Uploads
# ---------------------------------------------------------------------------

BASELINE = UploadSpec(
    key="baseline",
    label="Entra identity baseline",
    artifact_key=ARTIFACT_KEY,
    artifact_subkey="baseline",
    required_headers=("ID", "Check", "Status", "Detail", "CISRef"),
    file_hint="<client>_AD_Entra-Identity-Baseline.csv",
    required=True,
    help_text="The thirteen checks EB-01 to EB-13. Nothing is scored without this file.",
    cell_rules={
        "ID": CellRule("choice", tuple(check_id for check_id, _, _ in _CHECKS), required=True),
        "Status": CellRule(
            "choice",
            (STATUS_COMPLIANT, STATUS_NOT_COMPLIANT, STATUS_UNKNOWN, STATUS_NA, STATUS_INFO),
            required=True,
        ),
    },
    free_text_headers=("Check", "Detail"),
)
PRIVILEGED_ROLES = UploadSpec(
    key="privileged_roles",
    label="Privileged roles",
    artifact_key=ARTIFACT_KEY,
    artifact_subkey="privileged_roles",
    required_headers=("Role", "Principal", "PrincipalType", "OnPremSynced", "AccountEnabled", "UserType"),
    file_hint="<client>_AD_Entra-Privileged-Roles.csv",
    help_text="Decides the scores of EB-07 and EB-08.",
    cell_rules={
        "Role": CellRule("text", required=True),
        "Principal": CellRule("text", required=True),
        # User, Group, ServicePrincipal, Other, or "User (via group '<name>')": not a closed list.
        "PrincipalType": CellRule("text", required=True),
        # True or False for a user, "-" for anything else.
        "OnPremSynced": CellRule("choice", ("True", "False", "-"), required=True),
    },
)
APP_PERMISSIONS = UploadSpec(
    key="app_permissions",
    label="Application permissions",
    artifact_key=ARTIFACT_KEY,
    artifact_subkey="app_permissions",
    required_headers=("Application", "AppId", "Owner", "Resource", "Permission", "Enabled"),
    file_hint="<client>_AD_Entra-App-Permissions.csv",
    help_text="Decides the score of EB-11.",
    cell_rules={
        "Owner": CellRule(
            "choice",
            ("Microsoft", "Tenant", "Third-party", "Tenant or third-party (tenant ID unavailable)"),
            required=True,
        ),
        "Permission": CellRule("text", required=True),
        # The spec lists True and False. IAM_Audit.ps1 also writes Unknown for an application it
        # could not look up; such a row is scored as enabled and reported.
        "Enabled": CellRule("choice", ("True", "False", "Unknown")),
    },
)
NOT_MFA_CAPABLE = UploadSpec(
    key="not_mfa_capable",
    label="Accounts not capable of MFA",
    artifact_key=ARTIFACT_KEY,
    artifact_subkey="not_mfa_capable",
    required_headers=("UserPrincipalName", "IsAdmin", "MethodsRegistered"),
    file_hint="<client>_AD_Entra-Not-MFA-Capable.csv",
    help_text="Decides the score of EB-06.",
    cell_rules={
        "UserPrincipalName": CellRule("text", required=True),
        "IsAdmin": CellRule("choice", ("True", "False"), required=True),
    },
)
UPLOADS: Tuple[UploadSpec, ...] = (BASELINE, PRIVILEGED_ROLES, APP_PERMISSIONS, NOT_MFA_CAPABLE)


# ---------------------------------------------------------------------------
# Reading the rows
# ---------------------------------------------------------------------------

_CHECK_ID_RE = re.compile(r"^EB-?0*(\d{1,2})$")
_CIS_REF_RE = re.compile(r"^\d+(?:\.\d+)*$")
# The five words, lower-cased with the spaces taken out, and the spellings of two of them
# without their punctuation. Nothing else is a status: "Compliant?" is not "Compliant".
_STATUS_WORDS: Dict[str, str] = {
    "compliant": STATUS_COMPLIANT,
    "not-compliant": STATUS_NOT_COMPLIANT,
    "notcompliant": STATUS_NOT_COMPLIANT,
    "non-compliant": STATUS_NOT_COMPLIANT,
    "noncompliant": STATUS_NOT_COMPLIANT,
    "unknown": STATUS_UNKNOWN,
    "n/a": STATUS_NA,
    "na": STATUS_NA,
    "info": STATUS_INFO,
}


def _plural(count: int, one: str, many: str) -> str:
    return f"{count} {one if count == 1 else many}"


def _id_list(keys: List[str]) -> str:
    return ", ".join(ENTRA_IDENTITY_CHECK_IDS[key] for key in keys)


def _check_id(value: Any) -> str:
    """Return a check ID as ``EB-NN``, or ``""`` when the cell does not hold one."""

    match = _CHECK_ID_RE.match(norm(value).upper())
    return f"EB-{int(match.group(1)):02d}" if match else ""


def _status(value: Any) -> str:
    """Return the tool's status word in its written form, or ``Invalid``."""

    return _STATUS_WORDS.get(norm(value), STATUS_INVALID)


def _cis_ref(value: Any) -> str:
    """Return a CIS recommendation number such as ``5.2.2.1``, or ``-`` when the cell holds none."""

    text = "".join(str(value or "").split())
    return text if _CIS_REF_RE.match(text) else "-"


def _name(value: Any) -> str:
    return str(value or "").strip().lower()


def _is_user(row: Mapping[str, Any]) -> bool:
    return _name(row.get("PrincipalType")).startswith("user")


_TRUE_WORDS = {"true", "yes", "y", "1"}
_FALSE_WORDS = {"false", "no", "n", "0"}
_OWNER_WORDS = {"microsoft", "tenant", "third-party", "tenantorthird-party(tenantidunavailable)"}


def _is_false(value: Any) -> bool:
    return norm(value) in _FALSE_WORDS


def _admin_unread(row: Mapping[str, Any]) -> bool:
    """Say whether a row of the MFA file leaves out whether the account is an administrator."""

    return norm(row.get("IsAdmin")) not in _TRUE_WORDS | _FALSE_WORDS


def _synced_unread(row: Mapping[str, Any]) -> bool:
    """Say whether a row of the roles file leaves out whether the account is synchronized.

    The tool writes True or False for a user and ``-`` for anything else. A
    blank, another word, or ``-`` on a user's row says nothing.
    """

    value = norm(row.get("OnPremSynced"))
    if value in _TRUE_WORDS | _FALSE_WORDS:
        return False
    return value != "-" or _is_user(row) or not _name(row.get("PrincipalType"))


def _holder_unread(row: Mapping[str, Any]) -> bool:
    """Say whether a row of the roles file leaves out the role, who holds it or what kind of holder."""

    return not (_name(row.get("Role")) and _name(row.get("Principal")) and _name(row.get("PrincipalType")))


def _app_unread(row: Mapping[str, Any]) -> bool:
    """Say whether a row of the permissions file leaves out the owner or whether it is enabled."""

    return (
        norm(row.get("Owner")) not in _OWNER_WORDS or norm(row.get("Enabled")) not in _TRUE_WORDS | _FALSE_WORDS
    )


def _rows_word(count: int) -> str:
    return _plural(count, "row", "rows")


def _is_global_admin(row: Mapping[str, Any]) -> bool:
    return norm(row.get("Role")) == _GLOBAL_ADMINISTRATOR


# ---------------------------------------------------------------------------
# The checks that read a detail file
# ---------------------------------------------------------------------------

# What a detail rule returns: (score, explanation, warnings, whether the fallback score was used).
_Rule = Tuple[int, str, List[str], bool]


def _fallback(key: str, finding: str, reason: str) -> _Rule:
    score = ENTRA_IDENTITY_FALLBACK_SCORES[key]
    check_id = ENTRA_IDENTITY_CHECK_IDS[key]
    reason = f"{reason[0].lower()}{reason[1:]}"
    return (
        score,
        f"{finding}; {reason}, so the fallback score applies.",
        [f"{check_id}: {reason}, so the fallback score of {score} was used."],
        True,
    )


def score_mfa_capable(artifacts: Mapping[str, Any]) -> _Rule:
    """EB-06: 5 with an administrator on the list; otherwise by how many accounts are on it."""

    finding = "Member accounts are not registered for MFA"
    if not upload_present(artifacts, NOT_MFA_CAPABLE):
        return _fallback("mfa_capable", finding, "The file of accounts not capable of MFA was not uploaded")
    rows = upload_rows(artifacts, NOT_MFA_CAPABLE)
    total = len(rows)
    if not total:
        return _fallback("mfa_capable", finding, "The file of accounts not capable of MFA holds no rows")
    admins = sum(1 for row in rows if is_true(row.get("IsAdmin")))
    accounts = _plural(total, "member account is", "member accounts are")
    if admins:
        return 5, f"{accounts} not registered for MFA, {admins} of them with an administrative role.", [], False
    score = 2 if total <= 10 else 3 if total <= 50 else 4
    unread = sum(1 for row in rows if _admin_unread(row))
    if unread:
        # "None of them an administrator" is not something these rows say.
        gap = f"{_rows_word(unread)} of the file of accounts not capable of MFA"
        if score > ENTRA_IDENTITY_FALLBACK_SCORES["mfa_capable"]:
            explanation = (
                f"{accounts} not registered for MFA; {gap} do not say whether the account has an "
                "administrative role."
            )
            return score, explanation, [], False
        return _fallback(
            "mfa_capable",
            finding,
            f"{gap[0].upper()}{gap[1:]} do not say whether the account has an administrative role",
        )
    return score, f"{accounts} not registered for MFA, none of them with an administrative role.", [], False


def score_global_admin_count(artifacts: Mapping[str, Any]) -> _Rule:
    """EB-07: 3 with fewer than two or five to eight Global Administrators; 4 above eight."""

    finding = "The number of Global Administrators is outside the recommended range"
    if not upload_present(artifacts, PRIVILEGED_ROLES):
        return _fallback("global_admin_count", finding, "The privileged roles file was not uploaded")
    rows = upload_rows(artifacts, PRIVILEGED_ROLES)
    admins = {
        _name(row.get("Principal"))
        for row in rows
        if _is_global_admin(row) and _is_user(row) and _name(row.get("Principal"))
    }
    count = len(admins)
    # A row with no role, holder or kind of holder may be one more Global Administrator.
    unread = sum(1 for row in rows if _holder_unread(row) and (_is_global_admin(row) or not _name(row.get("Role"))))
    if unread and count <= 8:
        return _fallback(
            "global_admin_count",
            finding,
            f"{_rows_word(unread)} of the privileged roles file do not give the role, the holder or the "
            "kind of holder, so the Global Administrators cannot be counted",
        )
    if 2 <= count <= 4:
        return _fallback(
            "global_admin_count",
            finding,
            f"The privileged roles file lists {count} Global Administrators, which is inside the range",
        )
    holders = _plural(count, "user holds", "users hold")
    if count > 8:
        return 4, f"{holders} the Global Administrator role, more than eight.", [], False
    if count < 2:
        return 3, f"{holders} the Global Administrator role, fewer than two.", [], False
    return 3, f"{holders} the Global Administrator role, more than four.", [], False


def score_privileged_synced(artifacts: Mapping[str, Any]) -> _Rule:
    """EB-08: 6 when a synced account is a Global Administrator; otherwise 5."""

    finding = "Privileged roles are held by accounts synchronized from on-premises Active Directory"
    if not upload_present(artifacts, PRIVILEGED_ROLES):
        return _fallback("privileged_synced", finding, "The privileged roles file was not uploaded")
    rows = upload_rows(artifacts, PRIVILEGED_ROLES)
    synced = [row for row in rows if is_true(row.get("OnPremSynced"))]
    unread = sum(1 for row in rows if _synced_unread(row))
    if not synced:
        if unread:
            return _fallback(
                "privileged_synced",
                finding,
                f"{_rows_word(unread)} of the privileged roles file do not say whether the account is "
                "synchronized, and no other row names a synchronized account",
            )
        return _fallback(
            "privileged_synced", finding, "The privileged roles file lists no synchronized account"
        )
    accounts = len({_name(row.get("Principal")) for row in synced})
    holders = _plural(accounts, "synchronized account holds", "synchronized accounts hold")
    if any(_is_global_admin(row) for row in synced):
        return 6, f"{holders} a privileged role, including Global Administrator.", [], False
    if unread:
        # "None is a Global Administrator" is not something the unread rows say.
        explanation = (
            f"{holders} a privileged role; {_rows_word(unread)} of the file do not say whether the "
            "account is synchronized."
        )
        return 5, explanation, [], False
    return 5, f"{holders} a privileged role; none is a Global Administrator.", [], False


def score_user_consent(detail: Any) -> _Rule:
    """EB-10: 4 under the legacy default consent policy; otherwise 3."""

    if _LEGACY_CONSENT_POLICY in str(detail or "").lower():
        return 4, "Users can consent to applications under the legacy default policy.", [], False
    return (
        ENTRA_IDENTITY_FALLBACK_SCORES["user_consent"],
        "Users can consent to applications; the result does not name the legacy default policy.",
        [],
        False,
    )


def _outside_microsoft(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return [row for row in rows if norm(row.get("Owner")) != "microsoft"]


def _application_count(rows: List[Dict[str, Any]]) -> int:
    return len({_name(row.get("AppId")) or _name(row.get("Application")) for row in rows})


def score_high_priv_apps(artifacts: Mapping[str, Any]) -> _Rule:
    """EB-11: the worst enabled permission held by an application that is not Microsoft's own."""

    finding = "Applications hold high-privilege application permissions"
    if not upload_present(artifacts, APP_PERMISSIONS):
        return _fallback("high_priv_apps", finding, "The application permissions file was not uploaded")
    rows = _outside_microsoft(upload_rows(artifacts, APP_PERMISSIONS))
    if not rows:
        return _fallback(
            "high_priv_apps",
            finding,
            "The application permissions file lists no application outside Microsoft's own",
        )
    # Only a row that says it is disabled is left out: a blank or Unknown is scored as enabled.
    enabled = [row for row in rows if not _is_false(row.get("Enabled"))]
    if not enabled:
        applications = _plural(_application_count(rows), "application holds", "applications hold")
        return (
            _ALL_DISABLED_SCORE,
            f"{applications} a high-privilege application permission, but every one is disabled.",
            [],
            False,
        )

    best = 0
    best_words = ""
    unlisted = 0
    for row in enabled:
        entry = _PERMISSION_SCORES.get(_name(row.get("Permission")))
        if entry is None:
            unlisted += 1
            continue
        label, third_party, tenant = entry
        # Anything that is not plainly the tenant's own is judged as a third party's.
        is_tenant = norm(row.get("Owner")) == "tenant"
        value = tenant if is_tenant else third_party
        if value > best:
            best = value
            best_words = f"a {'tenant' if is_tenant else 'third-party'} application with a {label} permission"
    warnings: List[str] = []
    if unlisted:
        warnings.append(
            f"EB-11: {_plural(unlisted, 'row', 'rows')} of the application permissions file could not be scored: "
            "the permission is not in the scoring table."
        )
    if not best:
        score, explanation, fallback_warnings, _ = _fallback(
            "high_priv_apps",
            finding,
            "The application permissions file names no permission from the scoring table",
        )
        return score, explanation, warnings + fallback_warnings, True
    holders = _plural(_application_count(enabled), "enabled application holds", "enabled applications hold")
    explanation = f"{holders} a high-privilege application permission; the worst is {best_words}."
    return best, explanation, warnings, False


# ---------------------------------------------------------------------------
# The baseline as a whole
# ---------------------------------------------------------------------------

_PASSING_EXPLANATIONS: Dict[str, str] = {
    STATUS_COMPLIANT: "The check is compliant.",
    STATUS_NA: "The check does not apply to this tenant.",
    STATUS_INFO: "The check reports information only.",
}
_UNKNOWN_EXPLANATION = "The tool could not read this check, so it is not scored."


def _score_check(
    key: str, status: str, detail: Any, artifacts: Mapping[str, Any]
) -> Tuple[Optional[int], str, List[str], bool]:
    """Score one check from its status and, where its rule needs one, its detail file."""

    if status in (STATUS_INVALID, STATUS_MISSING):
        return None, "", [], False
    if status == STATUS_UNKNOWN:
        # Not read is not the same as compliant: nothing is scored from it.
        return None, _UNKNOWN_EXPLANATION, [], False
    if key == _INFO_ONLY_CHECK:
        return 1, "The state of security defaults is recorded for information and is never scored.", [], False
    if status != STATUS_NOT_COMPLIANT:
        return 1, _PASSING_EXPLANATIONS[status], [], False
    if key in _FIXED_SCORES:
        score, explanation = _FIXED_SCORES[key]
        return score, explanation, [], False
    if key == "mfa_capable":
        return score_mfa_capable(artifacts)
    if key == "global_admin_count":
        return score_global_admin_count(artifacts)
    if key == "privileged_synced":
        return score_privileged_synced(artifacts)
    if key == "user_consent":
        return score_user_consent(detail)
    return score_high_priv_apps(artifacts)


def evaluate_baseline(artifacts: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
    """Work the uploaded files into statuses, scores, counts and warnings.

    Returns ``None`` when the baseline file has not been uploaded: the detail
    files mean nothing without it.
    """

    if not upload_present(artifacts, BASELINE):
        return None

    warnings: List[str] = []
    rows_by_key: Dict[str, Mapping[str, Any]] = {}
    stray = 0
    repeated: List[str] = []
    for row in upload_rows(artifacts, BASELINE):
        key = _KEY_BY_ID.get(_check_id(row.get("ID")))
        if key is None:
            stray += 1
        elif key in rows_by_key:
            if key not in repeated:
                repeated.append(key)
            # Of two rows for one check, the failed one is the one to believe.
            if (
                _status(row.get("Status")) == STATUS_NOT_COMPLIANT
                and _status(rows_by_key[key].get("Status")) != STATUS_NOT_COMPLIANT
            ):
                rows_by_key[key] = row
        else:
            rows_by_key[key] = row
    if stray:
        warnings.append(
            f"Ignored {_plural(stray, 'row', 'rows')} of the baseline file with no check ID from EB-01 to EB-13."
        )
    if repeated:
        warnings.append(
            f"The baseline file lists {_id_list(repeated)} more than once; a Not-Compliant row was used "
            "where there is one, otherwise the first."
        )

    statuses: Dict[str, str] = {}
    cis_refs: Dict[str, str] = {}
    scores: Dict[str, Optional[int]] = {}
    explanations: Dict[str, str] = {}
    fallback_used: List[str] = []
    for key in ENTRA_IDENTITY_CHECK_KEYS:
        row = rows_by_key.get(key)
        status = STATUS_MISSING if row is None else _status(row.get("Status"))
        statuses[key] = status
        cis_refs[key] = "-" if row is None else _cis_ref(row.get("CISRef"))
        score, explanation, rule_warnings, used_fallback = _score_check(
            key, status, None if row is None else row.get("Detail"), artifacts
        )
        scores[key] = score
        if explanation:
            explanations[key] = explanation
        warnings.extend(rule_warnings)
        if used_fallback:
            fallback_used.append(key)

    missing = [key for key in ENTRA_IDENTITY_CHECK_KEYS if statuses[key] == STATUS_MISSING]
    if missing:
        warnings.append(f"The baseline file has no row for {_id_list(missing)}: not assessed.")
    unknown = [key for key in ENTRA_IDENTITY_CHECK_KEYS if statuses[key] == STATUS_UNKNOWN]
    if unknown:
        verb = "It is" if len(unknown) == 1 else "They are"
        warnings.append(
            f"The tool could not read {_id_list(unknown)} and reports Unknown. {verb} not scored and not "
            "counted as compliant or as not compliant: check by hand before relying on the score."
        )
    invalid = [key for key in ENTRA_IDENTITY_CHECK_KEYS if statuses[key] == STATUS_INVALID]
    if invalid:
        warnings.append(
            f"The status of {_id_list(invalid)} is not Compliant, Not-Compliant, Unknown, N/A or Info: "
            "not assessed."
        )

    # The detail files, whatever the checks say: what they count, and what their rows leave out.
    synced_accounts: Optional[int] = None
    if upload_present(artifacts, PRIVILEGED_ROLES):
        role_rows = upload_rows(artifacts, PRIVILEGED_ROLES)
        synced_accounts = len(
            {_name(row.get("Principal")) for row in role_rows if is_true(row.get("OnPremSynced"))}
        )
        unread = sum(1 for row in role_rows if _synced_unread(row))
        if unread:
            warnings.append(
                f"{_rows_word(unread)} of the privileged roles file do not say whether the account is "
                "synchronized. They are not counted among the synchronized accounts."
            )
            if not synced_accounts and unread >= len(role_rows):
                # No row says "not synchronized": the count is unknown, not 0.
                synced_accounts = None
    high_priv_apps: Optional[int] = None
    if upload_present(artifacts, APP_PERMISSIONS):
        app_rows = upload_rows(artifacts, APP_PERMISSIONS)
        high_priv_apps = _application_count(_outside_microsoft(app_rows))
        unread = sum(1 for row in app_rows if _app_unread(row))
        if unread:
            warnings.append(
                f"{_rows_word(unread)} of the application permissions file do not give the owner or whether "
                "the application is enabled. They are counted and scored as enabled applications outside "
                "Microsoft's own."
            )
    not_mfa_capable: Optional[int] = None
    if upload_present(artifacts, NOT_MFA_CAPABLE):
        mfa_rows = upload_rows(artifacts, NOT_MFA_CAPABLE)
        not_mfa_capable = len(mfa_rows)
        unread = sum(1 for row in mfa_rows if _admin_unread(row))
        if unread:
            warnings.append(
                f"{_rows_word(unread)} of the file of accounts not capable of MFA do not say whether the "
                "account has an administrative role."
            )

    return {
        "statuses": statuses,
        "cis_refs": cis_refs,
        "scores": scores,
        "explanations": explanations,
        "fallback_used": fallback_used,
        "warnings": warnings,
        "counts": {
            "baseline_not_compliant": sum(1 for value in statuses.values() if value == STATUS_NOT_COMPLIANT),
            "privileged_synced_accounts": synced_accounts,
            "high_priv_apps": high_priv_apps,
            "not_mfa_capable": not_mfa_capable,
        },
    }


_COUNT_KEYS: Tuple[str, ...] = (
    "baseline_not_compliant",
    "privileged_synced_accounts",
    "high_priv_apps",
    "not_mfa_capable",
)


# Unknown checks are no longer counted. The key is written blank so a count
# stored by an earlier version does not stay in a project's workbook values.
_RETIRED_UNKNOWN_COUNT = "baseline_unknown"


OPTION_ID = "iam.entra_identity"
HYBRID_NO_BASELINE_WARNING = (
    "A domain is synchronized to Entra ID (the Entra Connect file has rows) and the Entra identity baseline "
    "has not been uploaded: the hybrid identity checks are not assessed."
)
HYGIENE_FLAG = "account_hygiene"
HYGIENE_TYPED_KEY = "hygiene_typed"
POLICY_TYPED_KEY = "password_policy_typed"
HYGIENE_RISKS: Tuple[str, ...] = ("High", "Medium", "Low")
_TABLE_ROWS_MAX = 50
_TABLE_TEXT_MAX = 200


def _table_text(value: Any) -> str:
    return " ".join(str(value).split())[:_TABLE_TEXT_MAX] if value not in (None, "") else ""


def _typed_tables(area: Mapping[str, Any], context: Mapping[str, Any]) -> Dict[str, Any]:
    """Return the account hygiene and password policy tables the report prints for a tenant.

    Both are typed on the card, and both are handed to the report only for a
    project with no Active Directory audit in scope: with one, the same
    figures are reported from the domain and are not printed twice. What was
    typed stays stored either way.
    """

    tables: Dict[str, Any] = {"hygiene": [], "password_policy": []}
    if not option_flag(context, OPTION_ID, HYGIENE_FLAG):
        return tables
    rows = area.get(HYGIENE_TYPED_KEY) if isinstance(area, Mapping) else None
    for row in (rows if isinstance(rows, list) else [])[:_TABLE_ROWS_MAX]:
        if not isinstance(row, Mapping) or not _table_text(row.get("metric")):
            continue
        risk = _table_text(row.get("risk"))
        tables["hygiene"].append(
            {
                "metric": _table_text(row.get("metric")),
                "count": whole_number(row.get("count")),
                "risk": risk if risk in HYGIENE_RISKS else None,
            }
        )
    rows = area.get(POLICY_TYPED_KEY) if isinstance(area, Mapping) else None
    for row in (rows if isinstance(rows, list) else [])[:_TABLE_ROWS_MAX]:
        if not isinstance(row, Mapping) or not _table_text(row.get("setting")):
            continue
        tables["password_policy"].append(
            {
                "setting": _table_text(row.get("setting")),
                "best_practice": _table_text(row.get("best_practice")),
                "current": _table_text(row.get("current")),
            }
        )
    return tables


def derive(area: Dict[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]) -> Dict[str, Any]:
    """Return the counts, the table of checks and the warnings the card and the report read."""

    result = evaluate_baseline(artifacts)
    if result is None:
        values: Dict[str, Any] = {key: None for key in _COUNT_KEYS}
        values.update(_typed_tables(area, context))
        values[_RETIRED_UNKNOWN_COUNT] = None
        # Empty, not blank: a report loops over the checks and reads a status by key.
        values["checks"] = []
        values["check_status"] = {}
        details = [spec for spec in UPLOADS if spec is not BASELINE and upload_present(artifacts, spec)]
        values["warnings"] = (
            ["A detail file is uploaded but the baseline file is not: nothing is scored until it is."]
            if details
            else []
        )
        facts = context.get("facts") if isinstance(context, Mapping) else None
        if isinstance(facts, Mapping) and facts.get("entra_connect_found"):
            values["warnings"].append(HYBRID_NO_BASELINE_WARNING)
        return values

    values = dict(result["counts"])
    values.update(_typed_tables(area, context))
    values[_RETIRED_UNKNOWN_COUNT] = None
    # The file's own Check and Detail cells stay out: Detail can name accounts and policies.
    values["checks"] = [
        {
            "id": check_id,
            "key": key,
            "check": label,
            "status": result["statuses"][key],
            "cis_ref": result["cis_refs"][key],
        }
        for check_id, key, label in _CHECKS
    ]
    values["check_status"] = dict(result["statuses"])
    values["warnings"] = list(result["warnings"])
    return values


def score(area: Mapping[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]) -> OptionScore:
    """Score the thirteen checks. With no baseline file nothing is scored."""

    result = evaluate_baseline(artifacts)
    if result is None:
        return finalize({key: None for key in ENTRA_IDENTITY_CHECK_KEYS}, area)
    return finalize(
        result["scores"],
        area,
        result["explanations"],
        extra={
            "unknown": [key for key, value in result["statuses"].items() if value == STATUS_UNKNOWN],
            "fallback_used": list(result["fallback_used"]),
        },
    )


# ---------------------------------------------------------------------------
# CAP
# ---------------------------------------------------------------------------

_SHORT_ACTION_MAX = 140


def _short_action(text: str) -> str:
    """Return the first sentence of ``text``, cut at a word to 140 characters."""

    first = re.split(r"(?<=[.!?])\s", " ".join(text.split()), maxsplit=1)[0].strip()
    if len(first) <= _SHORT_ACTION_MAX:
        return first
    cut = first[: _SHORT_ACTION_MAX - 3]
    if " " in cut:
        cut = cut.rsplit(" ", 1)[0]
    return cut.rstrip(" ,;:-") + "..."


# (metric key, issue, recommendation, CAP score), in the order the entries are raised.
_CAP_ENTRIES: Tuple[Tuple[str, str, str, int], ...] = (
    (
        "mfa_admins",
        "Multifactor Authentication Is Not Enforced for Administrative Roles",
        "Require MFA, preferably phishing-resistant, for every directory role through an enforced Conditional "
        "Access policy that covers all applications.",
        10,
    ),
    (
        "privileged_synced",
        "Privileged Entra Roles Are Held by Accounts Synchronized from On-Premises Active Directory",
        "Assign privileged Entra roles only to cloud-only accounts so that compromise of on-premises Active "
        "Directory does not yield cloud administration.",
        9,
    ),
    (
        "mfa_all_users",
        "Multifactor Authentication Is Not Enforced for All Users",
        "Enforce MFA for all users and all applications through Conditional Access, and move report-only "
        "policies to enforced.",
        9,
    ),
    (
        "legacy_auth_blocked",
        "Legacy Authentication Protocols Are Not Blocked",
        "Block legacy authentication for all users with a Conditional Access policy covering Exchange "
        "ActiveSync and other legacy clients.",
        8,
    ),
    (
        "sync_role_members",
        "Unexpected Accounts Hold the Directory Synchronization Accounts Role",
        "Remove every account other than the Entra Connect service account from the Directory Synchronization "
        "Accounts role.",
        8,
    ),
    (
        "high_priv_apps",
        "Applications Hold High-Privilege Microsoft Graph Application Permissions",
        "Review each application holding a high-privilege application permission, remove grants without a "
        "documented need, and replace tenant-wide permissions with scoped alternatives.",
        8,
    ),
    (
        "privileged_guests",
        "Guest Accounts Hold the Global Administrator Role",
        "Remove guest accounts from Global Administrator and grant external administrators access through "
        "governed, time-bound assignments.",
        8,
    ),
    (
        "mfa_capable",
        "Member Accounts Are Not Registered for Multifactor Authentication",
        "Require registration of MFA methods for all member accounts, starting with administrators.",
        7,
    ),
    (
        "user_consent",
        "Users Can Consent to Applications Accessing Organization Data",
        "Disable user consent to applications, or limit it to verified publishers and low-impact permissions, "
        "and route requests through the admin consent workflow.",
        6,
    ),
    (
        "global_admin_count",
        "Global Administrator Role Membership Is Outside the Recommended Range",
        "Maintain between two and four Global Administrators and assign narrower roles for day-to-day "
        "administration.",
        5,
    ),
    (
        "directory_sync",
        "Directory Synchronization Is Unhealthy or Password Hash Synchronization Is Disabled",
        "Restore directory synchronization and enable password hash synchronization so leaked-credential "
        "detection and cloud authentication fallback are available.",
        5,
    ),
    (
        "device_code_blocked",
        "Device Code Authentication Flow Is Not Blocked",
        "Block the device code flow with Conditional Access for all users except documented exceptions.",
        5,
    ),
)

# Short actions the specs word themselves (the report template's action plan), and the four whose
# recommendation is one sentence longer than 140 characters; the rest are the recommendation's first
# sentence.
_SHORT_ACTIONS: Dict[str, str] = {
    "mfa_admins": "Require multi-factor authentication for every administrator in Microsoft Entra.",
    "privileged_synced": "Assign privileged Entra roles only to cloud-only accounts, not accounts synced from Active Directory.",
    "user_consent": "Disable user consent to applications, or limit it to verified publishers and low-impact permissions.",
    "high_priv_apps": "Review applications holding high-privilege Graph permissions and remove grants without a documented need.",
    "directory_sync": "Restore directory synchronization and enable password hash synchronization.",
}

# Metric key -> issue text, in the order the entries are raised.
ENTRA_IDENTITY_CAP_ISSUES: Dict[str, str] = {key: issue for key, issue, _, _ in _CAP_ENTRIES}
# Issue text -> recommendation, CAP score and short action, used when the general CAP mappings hold no row.
ENTRA_IDENTITY_CAP_DEFAULTS: Dict[str, Dict[str, Any]] = {
    issue: {
        "recommendation": recommendation,
        "score": cap_score,
        "short_action": _SHORT_ACTIONS.get(key) or _short_action(recommendation),
    }
    for key, issue, recommendation, cap_score in _CAP_ENTRIES
}


def cap(
    area: Mapping[str, Any],
    option_score: Optional[OptionScore],
    artifacts: Mapping[str, Any],
    context: Mapping[str, Any],
) -> List[str]:
    """Return the issue of every Not-Compliant check, less those the M365 benchmark already reports."""

    result = evaluate_baseline(artifacts)
    if result is None:
        return []
    facts = context.get("facts") if isinstance(context, Mapping) else None
    refs = facts.get("m365_failed_cis_refs") if isinstance(facts, Mapping) else None
    reported = {norm(ref) for ref in refs if norm(ref)} if isinstance(refs, (list, tuple, set)) else set()
    issues: List[str] = []
    for key, issue in ENTRA_IDENTITY_CAP_ISSUES.items():
        if result["statuses"][key] != STATUS_NOT_COMPLIANT:
            continue
        cis_ref = result["cis_refs"][key]
        if cis_ref != "-" and norm(cis_ref) in reported:
            continue
        issues.append(issue)
    return issues


# ---------------------------------------------------------------------------
# The card and the definition
# ---------------------------------------------------------------------------

CARD: Dict[str, Any] = {
    "intro": (
        "The Microsoft Entra identity baseline of the tenant, from IAM_Audit.ps1: thirteen checks and three "
        "detail files. It needs no Active Directory domain."
    ),
    "sections": [
        {
            "type": "uploads",
            "title": "Files",
            "help": (
                "The baseline file is required. The detail files settle the scores of EB-06, EB-07, EB-08 and "
                "EB-11; without one, that check's fallback score is used."
            ),
        },
        {"type": "warnings", "title": "Check before relying on the score", "path": "warnings"},
        {
            "type": "metrics",
            "title": "Counts",
            "items": [
                {"path": "baseline_not_compliant", "label": "Baseline checks not compliant"},
                {
                    "path": "privileged_synced_accounts",
                    "label": "Synchronized accounts holding a privileged role",
                },
                {
                    "path": "high_priv_apps",
                    "label": "Applications outside Microsoft's own holding a high-privilege permission",
                },
                {"path": "not_mfa_capable", "label": "Member accounts not capable of MFA"},
            ],
        },
        {
            "type": "table",
            "title": "Baseline checks",
            "path": "checks",
            "limit": len(_CHECKS),
            "empty": "Upload the baseline file to see the thirteen checks.",
            "columns": [
                {"key": "id", "label": "ID"},
                {"key": "check", "label": "Check"},
                {"key": "status", "label": "Status"},
                {"key": "cis_ref", "label": "CIS reference"},
            ],
        },
        {
            "type": "list",
            "title": "Account hygiene (no Active Directory audit)",
            "path": HYGIENE_TYPED_KEY,
            "flag": HYGIENE_FLAG,
            "add_label": "Add measure",
            "max": _TABLE_ROWS_MAX,
            "help": (
                "The tenant's account hygiene results, one measure a row, for example inactive accounts. "
                "Printed in the report in place of the Active Directory figures."
            ),
            "fields": [
                {"path": "metric", "label": "Measure", "type": "text"},
                {"path": "count", "label": "Count", "type": "number"},
                {"path": "risk", "label": "Risk", "type": "select", "choices": list(HYGIENE_RISKS)},
            ],
        },
        {
            "type": "list",
            "title": "Password policy (no Active Directory audit)",
            "path": POLICY_TYPED_KEY,
            "flag": HYGIENE_FLAG,
            "add_label": "Add setting",
            "max": _TABLE_ROWS_MAX,
            "help": "The tenant's password policy, one setting a row.",
            "fields": [
                {"path": "setting", "label": "Setting", "type": "text"},
                {"path": "best_practice", "label": "Best practice", "type": "text"},
                {"path": "current", "label": "Current setting", "type": "text"},
            ],
        },
        {"type": "scores", "title": "Scores"},
    ],
}

DEFINITIONS: Tuple[OptionDefinition, ...] = (
    OptionDefinition(
        area="iam",
        option="entra_identity",
        workbook_key="entra_identity",
        label="Entra identity baseline",
        uploads=UPLOADS,
        card=CARD,
        metric_keys=ENTRA_IDENTITY_CHECK_KEYS,
        metric_labels=ENTRA_IDENTITY_CHECK_LABELS,
        derive=derive,
        score=score,
        cap=cap,
        cap_section="entra_identity",
        cap_defaults=ENTRA_IDENTITY_CAP_DEFAULTS,
    ),
)
