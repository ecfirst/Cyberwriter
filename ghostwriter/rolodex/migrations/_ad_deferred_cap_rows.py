"""The general CAP mappings added with the deferred Active Directory checks (``Docs/AD_Deferred_Checks_Spec.md``).

Data for ``0119_ad_deferred_checks_cap_mappings``, written out so the migration
does not depend on application code that may change later. Django does not
treat a module whose name starts with an underscore as a migration.

One row per issue: Pre-Windows 2000 Compatible Access, dSHeuristics, operator
group members, orphaned adminCount and the ACL principal members.
``short_action`` is the line the Express report prints (140 characters or fewer).
"""

ROWS = [{'issue_text': 'Anonymous Users Can Read the Directory Through Pre-Windows 2000 Compatible Access',
  'recommendation_text': 'Remove Anonymous Logon and Everyone from the Pre-Windows 2000 Compatible Access '
                         'group, and remove Authenticated Users as well where no legacy system depends on '
                         'it.',
  'score': 8,
  'short_action': 'Remove Anonymous Logon and Everyone (and Authenticated Users where nothing needs it) from '
                  'Pre-Windows 2000 Compatible Access.'},
 {'issue_text': 'The Active Directory Forest Permits Anonymous LDAP Operations',
  'recommendation_text': "Reset the seventh character of the forest's `dSHeuristics` attribute to 0 (or "
                         'clear the attribute) so that anonymous LDAP access is limited to the rootDSE.',
  'score': 8,
  'short_action': "Reset the seventh character of the forest's dSHeuristics attribute so anonymous LDAP "
                  'access stops at the rootDSE.'},
 {'issue_text': 'Built-In Operator Groups, DnsAdmins or Schema Admins Hold Active Members',
  'recommendation_text': 'Empty Account Operators, Server Operators, Print Operators, Backup Operators, '
                         'DnsAdmins and Schema Admins, and delegate only the specific rights each '
                         'administrative task needs.',
  'score': 7,
  'short_action': 'Empty the operator groups, DnsAdmins and Schema Admins, and delegate only the specific '
                  'rights each task needs.'},
 {'issue_text': 'Accounts Keep Protected-Account Permissions After Leaving Privileged Groups',
  'recommendation_text': 'Clear `adminCount` and re-enable permission inheritance on the accounts and groups '
                         'that are no longer members of a protected group.',
  'score': 5,
  'short_action': 'Clear adminCount and re-enable permission inheritance on accounts that have left every '
                  'protected group.'},
 {'issue_text': 'Non-Administrative Accounts Hold Tier-0 Rights Through Group Membership',
  'recommendation_text': 'Remove the accounts that are not administrators from the groups that hold '
                         'directory replication (DCSync) or tier-0 control rights, or remove the right from '
                         'the group.',
  'score': 9,
  'short_action': 'Remove non-administrative accounts from groups that hold DCSync or tier-0 rights, or '
                  'remove the right from the group.'}]
