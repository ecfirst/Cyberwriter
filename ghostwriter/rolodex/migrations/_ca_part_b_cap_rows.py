"""The general CAP mappings added with the new metrics of the Profile, Depth and Size model.

Data for ``0107_ca_part_b_cap_mappings``, written out so the migration does
not depend on application code that may change later. Django does not treat a
module whose name starts with an underscore as a migration.

One row per issue the new scorers raise: the eight Active Directory attack-path
metrics, the Entra identity baseline, File Shares and Virtualization & Backup.
``short_action`` is the line the Express report prints (140 characters or fewer).
"""

ROWS = [{'issue_text': 'Non-Administrative Principals Hold Directory Replication (DCSync) Rights',
  'recommendation_text': 'Remove `Replicating Directory Changes` and `Replicating Directory Changes All` '
                         'from every principal that is not a domain controller or a documented '
                         'synchronization account, and reset the krbtgt password twice if misuse cannot be '
                         'ruled out.',
  'score': 10,
  'short_action': 'Remove directory replication (DCSync) rights from every principal that is not a domain '
                  'controller or a documented synchronization account.'},
 {'issue_text': 'Non-Privileged Principals Hold Control Rights over Tier-0 Active Directory Objects',
  'recommendation_text': 'Remove write, ownership and delegation rights held by non-tier-0 principals on the '
                         'domain root, AdminSDHolder, the Domain Controllers OU, privileged groups and '
                         'accounts, and the Group Policy Objects linked to them.',
  'score': 9,
  'short_action': 'Remove write, ownership and delegation rights held by non-tier-0 principals on tier-0 '
                  'Active Directory objects and the GPOs linked to them.'},
 {'issue_text': 'Domain Settings Permit Machine Account Creation or Retain Aged Privileged Credentials',
  'recommendation_text': 'Set `ms-DS-MachineAccountQuota` to 0, rotate the krbtgt password twice and then on '
                         'a 180-day schedule, and rotate the built-in Administrator password at least '
                         'annually.',
  'score': 6,
  'short_action': 'Set ms-DS-MachineAccountQuota to 0, rotate the krbtgt password twice, and rotate the '
                  'built-in Administrator password at least annually.'},
 {'issue_text': 'Domain Trusts Are Configured Without SID Filtering or With Delegation Enabled',
  'recommendation_text': 'Enable SID filtering (quarantine) on external trusts, remove the treat-as-external '
                         'flag from forest trusts, disable TGT delegation across trust boundaries, and '
                         'require AES on every trust.',
  'score': 8,
  'short_action': 'Enable SID filtering on external trusts, remove treat-as-external from forest trusts, '
                  'disable TGT delegation and require AES on every trust.'},
 {'issue_text': 'Domain Controllers Permit Legacy Authentication and Name-Resolution Protocols',
  'recommendation_text': 'Set `LmCompatibilityLevel` to 5 and `NoLMHash` to 1, enforce LDAP channel binding, '
                         'stop and disable the Print Spooler, and disable LLMNR and NetBIOS over TCP/IP on '
                         'all domain controllers.',
  'score': 7,
  'short_action': 'Set LmCompatibilityLevel to 5 and NoLMHash to 1, enforce LDAP channel binding, and '
                  'disable the Print Spooler, LLMNR and NetBIOS on all DCs.'},
 {'issue_text': 'Entra Seamless SSO Kerberos Key Has Not Been Rotated',
  'recommendation_text': 'Roll over the `AZUREADSSOACC` Kerberos decryption key at least every 30 days and '
                         'remove sync accounts left behind by retired Entra Connect servers.',
  'score': 5,
  'short_action': 'Roll over the AZUREADSSOACC Kerberos decryption key at least every 30 days and remove '
                  'sync accounts left by retired Entra Connect servers.'},
 {'issue_text': 'Active Directory Group Membership Grants Administrative Control of VMware ESXi Hosts',
  'recommendation_text': 'Remove non-administrative accounts from the ESX Admins group, or stop using Active '
                         'Directory for ESXi host administration. Update ESXi to 8.0 U3 or later and set the '
                         'host options that control the admin group so that a group cannot be created to '
                         'gain host access.',
  'score': 9,
  'short_action': 'Remove non-administrative accounts from the ESX Admins group, or stop using Active '
                  'Directory for ESXi host administration.'},
 {'issue_text': 'Backup Service Accounts and Backup Operators Members Hold Excessive or Weakly Protected '
                'Privileges',
  'recommendation_text': 'Remove backup service accounts from Domain Admins and grant only the rights the '
                         'backup product documents. Empty the Backup Operators group or limit it to '
                         'dedicated accounts. Remove service principal names that are not needed, require '
                         'Kerberos pre-authentication, and rotate these passwords at least annually.',
  'score': 8,
  'short_action': 'Remove backup service accounts from Domain Admins and grant only the rights the backup '
                  'product documents.'},
 {'issue_text': 'Virtualization or Backup Systems Have Vulnerabilities That Are Being Actively Exploited',
  'recommendation_text': 'Apply the vendor updates for the listed vulnerabilities on the hypervisor, '
                         'management, backup and storage systems immediately, and restrict network access to '
                         'those systems until they are updated.',
  'score': 10,
  'short_action': 'Apply the vendor updates on the affected systems now and restrict network access to them '
                  'until updated.'},
 {'issue_text': 'Backups Are Not Protected Against Deletion or Loss of the Primary Site',
  'recommendation_text': 'Keep at least one copy of every critical backup immutable or offline for longer '
                         'than the time an intrusion could go undetected, and keep a copy off the primary '
                         'site that production administrators cannot delete.',
  'score': 10,
  'short_action': 'Keep one immutable or offline copy of critical backups, and one off site that production '
                  'administrators cannot delete.'},
 {'issue_text': 'Broad Groups Hold Administrative Control of Hyper-V Hosts',
  'recommendation_text': 'Remove Domain Users, Authenticated Users, Everyone and Domain Computers from the '
                         'Hyper-V Administrators and local Administrators groups on every Hyper-V host, and '
                         'limit both to named administrative accounts.',
  'score': 10,
  'short_action': 'Remove broad groups from the Hyper-V Administrators and local Administrators groups on '
                  'every Hyper-V host.'},
 {'issue_text': 'Critical Workloads Do Not Have Recent Successful Backups',
  'recommendation_text': 'Correct the failing backup jobs, confirm every critical workload is included in a '
                         'job, and review job results daily.',
  'score': 9,
  'short_action': 'Correct the failing backup jobs, confirm every critical workload is included in a job, '
                  'and review job results daily.'},
 {'issue_text': 'Virtualization or Backup Systems Run Unsupported Software',
  'recommendation_text': 'Upgrade or replace the systems running software the vendor no longer supports.',
  'score': 9,
  'short_action': 'Upgrade or replace the systems running software the vendor no longer supports.'},
 {'issue_text': 'ESXi Hosts Grant Administration to an Active Directory Group by Default',
  'recommendation_text': 'On every ESXi host, set esxAdminsGroupAutoAdd to false, clear or rename '
                         'esxAdminsGroup, and set authValidateInterval to 90 or lower, as described in '
                         'Broadcom KB 369707.',
  'score': 9,
  'short_action': 'Set esxAdminsGroupAutoAdd to false and clear or rename esxAdminsGroup on every ESXi host '
                  '(Broadcom KB 369707).'},
 {'issue_text': 'Virtualization or Backup Systems Have Critical or Exploitable Vulnerabilities',
  'recommendation_text': 'Apply the outstanding vendor updates on the hypervisor, management, backup and '
                         'storage systems, and place them on a defined patch schedule.',
  'score': 8,
  'short_action': 'Apply the outstanding vendor updates on the hypervisor, management, backup and storage '
                  'systems, and place them on a defined patch schedule.'},
 {'issue_text': 'Backup Accounts Hold Excessive Privileges',
  'recommendation_text': 'Remove backup service accounts and stored backup credentials from Domain Admins '
                         'and grant only the rights the backup product documents.',
  'score': 8,
  'short_action': 'Remove backup service accounts and stored backup credentials from Domain Admins and grant '
                  'only the rights the backup product documents.'},
 {'issue_text': 'vCenter Administration Is Delegated to Broad or Domain-Wide Active Directory Groups',
  'recommendation_text': 'Assign the vCenter Administrator role to a dedicated group of named '
                         'administrators, remove broad groups, and consider administering vCenter from the '
                         'SSO domain so that it does not depend on Active Directory.',
  'score': 8,
  'short_action': 'Assign the vCenter Administrator role to a dedicated group of named administrators and '
                  'remove broad groups.'},
 {'issue_text': 'Backup or Virtualization Management Systems Are Joined to the Production Domain',
  'recommendation_text': 'Remove backup servers and repositories from the production domain or place them in '
                         'a separate management domain, and use local or dedicated accounts with multifactor '
                         'authentication to administer them.',
  'score': 7,
  'short_action': 'Take backup servers and repositories out of the production domain and administer them '
                  'with dedicated accounts and MFA.'},
 {'issue_text': 'Backup Restores Are Not Tested Against Defined Recovery Objectives',
  'recommendation_text': 'Define recovery time and recovery point objectives, test a restore of critical '
                         'workloads at least annually, and record whether the test met the objectives.',
  'score': 7,
  'short_action': 'Define recovery time and recovery point objectives and test a restore of critical '
                  'workloads at least annually.'},
 {'issue_text': 'Recovery Depends on Active Directory Being Available',
  'recommendation_text': 'Back up Active Directory system state, document and rehearse a forest recovery, '
                         'and hold hypervisor and backup administrator credentials in a store that does not '
                         'rely on Active Directory.',
  'score': 7,
  'short_action': 'Back up Active Directory, rehearse a forest recovery, and keep recovery credentials '
                  'outside Active Directory.'},
 {'issue_text': 'The Backup Console Is Not Protected by Multifactor Authentication',
  'recommendation_text': 'Require multifactor authentication for backup console users, enable approval by a '
                         'second administrator for destructive operations where the product supports it, and '
                         'remove broad groups from backup administrator roles.',
  'score': 7,
  'short_action': 'Require MFA for backup console users and remove broad groups from backup administrator '
                  'roles.'},
 {'issue_text': 'The Backup Product Is Not a Supported Release',
  'recommendation_text': 'Upgrade the backup product to a supported release and apply current patches.',
  'score': 7,
  'short_action': 'Upgrade the backup product to a supported release and apply current patches.'},
 {'issue_text': 'ESXi Hosts Run a Release Without the CVE-2024-37085 Fix',
  'recommendation_text': 'Update ESXi to 8.0 Update 3 or later; until then apply the manual settings in '
                         'Broadcom KB 369707.',
  'score': 7,
  'short_action': 'Update ESXi to 8.0 Update 3 or later; until then apply the manual settings in Broadcom KB '
                  '369707.'},
 {'issue_text': 'vCenter Server Is Not Backed Up on a Schedule',
  'recommendation_text': 'Configure a scheduled file-based backup of the vCenter Server appliance to a '
                         'location outside the virtual environment, and test a restore.',
  'score': 7,
  'short_action': 'Configure a scheduled file-based backup of the vCenter Server appliance to a location '
                  'outside the virtual environment, and test a restore.'},
 {'issue_text': 'Management Interfaces of Virtualization, Backup and Storage Systems Are Reachable from '
                'General Network Segments',
  'recommendation_text': 'Move management interfaces, out-of-band controllers and storage data paths to a '
                         'dedicated management network, limit access to administrative workstations, and '
                         'disable cleartext management protocols.',
  'score': 6,
  'short_action': 'Move management interfaces to a dedicated management network and limit access to '
                  'administrative workstations.'},
 {'issue_text': 'Hyper-V Hosts Run Additional Server Roles',
  'recommendation_text': 'Move the other roles to virtual machines or separate servers so the host runs only '
                         'the Hyper-V role and what its storage and clustering need.',
  'score': 6,
  'short_action': 'Move the other roles to virtual machines or separate servers so the host runs only the '
                  'Hyper-V role.'},
 {'issue_text': 'Hyper-V Migration, Replica or Cluster Traffic Is Not Protected',
  'recommendation_text': 'Restrict live migration to a dedicated network, use certificate-based '
                         'authentication for Hyper-V Replica and limit it to named servers, and set the '
                         'cluster security level to signed or encrypted.',
  'score': 6,
  'short_action': 'Restrict live migration to a dedicated network, authenticate Hyper-V Replica by '
                  'certificate, and sign cluster traffic.'},
 {'issue_text': 'Backup Encryption, Configuration Backup or Alerting Is Incomplete',
  'recommendation_text': 'Encrypt backups that leave the site and hold the keys away from the backup server, '
                         "back up the backup product's own configuration off the server, and alert a named "
                         'team when a job fails or a backup is deleted.',
  'score': 5,
  'short_action': "Encrypt off-site backups, back up the backup product's own configuration, and alert on "
                  'failed jobs and deletions.'},
 {'issue_text': 'Microsoft 365 Data Is Not Backed Up',
  'recommendation_text': 'Back up Exchange Online, SharePoint and OneDrive data with a service that keeps '
                         'point-in-time copies beyond the retention Microsoft 365 provides by itself, and '
                         'test a restore from it.',
  'score': 7,
  'short_action': 'Back up Exchange Online, SharePoint and OneDrive data with a point-in-time backup service '
                  'and test a restore.'},
 {'issue_text': "The Backup Product's Security Analyzer Reports Unresolved Items",
  'recommendation_text': "Review each item the vendor's security and compliance analyzer reports and "
                         'implement or formally accept it.',
  'score': 5,
  'short_action': "Review each item the vendor's security and compliance analyzer reports and implement or "
                  'formally accept it.'},
 {'issue_text': 'Shell Access to the vCenter Appliance Is Enabled',
  'recommendation_text': 'Disable SSH and bash shell access on the vCenter Server appliance and enable them '
                         'only for the duration of a maintenance task.',
  'score': 5,
  'short_action': 'Disable SSH and bash shell access on the vCenter Server appliance and enable them only '
                  'for the duration of a maintenance task.'},
 {'issue_text': 'vCenter Logs Are Not Forwarded',
  'recommendation_text': 'Forward vCenter Server appliance logs to a central log server.',
  'score': 5,
  'short_action': 'Forward vCenter Server appliance logs to a central log server.'},
 {'issue_text': 'Hyper-V Management and Guest Traffic Share a Virtual Switch',
  'recommendation_text': 'Give the management operating system a dedicated network adapter or virtual switch '
                         'that virtual machines do not use.',
  'score': 5,
  'short_action': 'Give the management operating system a dedicated network adapter or virtual switch that '
                  'virtual machines do not use.'},
 {'issue_text': 'Virtual Machine Security Features Are Not Applied Consistently',
  'recommendation_text': 'Enable Secure Boot on generation 2 virtual machines, and remove nested '
                         'virtualization and device assignment from virtual machines that do not need them.',
  'score': 5,
  'short_action': 'Enable Secure Boot on generation 2 virtual machines and remove nested virtualization '
                  'where it is not needed.'},
 {'issue_text': 'Hyper-V Host Hardening Is Incomplete',
  'recommendation_text': 'Move virtual machine files to a path that only administrators and the Hyper-V '
                         'service can read, encrypt the volumes that hold them, and enable '
                         'hypervisor-enforced code integrity.',
  'score': 4,
  'short_action': 'Restrict and encrypt the storage that holds virtual machine files and enable '
                  'hypervisor-enforced code integrity.'},
 {'issue_text': 'vCenter Appliance Time and Account Settings Are Not Hardened',
  'recommendation_text': 'Configure NTP time synchronisation and enable password expiry for the appliance '
                         'root account.',
  'score': 3,
  'short_action': 'Configure NTP time synchronisation and enable password expiry for the appliance root '
                  'account.'},
 {'issue_text': 'Domain users can modify SYSVOL or NETLOGON',
  'recommendation_text': 'Restrict write access on SYSVOL and NETLOGON to Domain Admins and review existing '
                         'scripts and policies for unauthorized changes.',
  'score': 10,
  'short_action': 'Restrict write access on SYSVOL and NETLOGON to Domain Admins and review existing scripts '
                  'and policies for unauthorized changes.'},
 {'issue_text': 'Domain users have administrative share access',
  'recommendation_text': 'Remove Domain Users and other broad groups from the local Administrators group on '
                         'the affected systems.',
  'score': 9,
  'short_action': 'Remove Domain Users and other broad groups from the local Administrators group on the '
                  'affected systems.'},
 {'issue_text': 'Credentials stored in files readable by all domain users',
  'recommendation_text': 'Remove the files or restrict access to them, and change every credential they '
                         'contain.',
  'score': 9,
  'short_action': 'Remove the files or restrict access to them, and change every credential they contain.'},
 {'issue_text': 'Sensitive data stored in file shares readable by all domain users',
  'recommendation_text': 'Restrict the affected shares to the workforce members who need the data and move '
                         'regulated data to a managed repository.',
  'score': 8,
  'short_action': 'Restrict the affected shares to the workforce members who need the data and move '
                  'regulated data to a managed repository.'},
 {'issue_text': 'File shares writable by all domain users',
  'recommendation_text': 'Limit write access to the groups that need it and remove Everyone, Authenticated '
                         'Users and Domain Users from share and NTFS write permissions.',
  'score': 6,
  'short_action': 'Limit write access to the groups that need it and remove broad groups from share and NTFS '
                  'write permissions.'},
 {'issue_text': 'Potentially sensitive files stored in broadly accessible file shares',
  'recommendation_text': 'Review the identified password stores, key files, backups and archives, and remove '
                         'or restrict them.',
  'score': 5,
  'short_action': 'Review the identified password stores, key files, backups and archives, and remove or '
                  'restrict them.'},
 {'issue_text': 'File shares readable by all domain users',
  'recommendation_text': 'Review each share that any domain user can read and restrict access according to '
                         'least privilege.',
  'score': 4,
  'short_action': 'Review each share that any domain user can read and restrict access according to least '
                  'privilege.'},
 {'issue_text': 'Multifactor Authentication Is Not Enforced for Administrative Roles',
  'recommendation_text': 'Require MFA, preferably phishing-resistant, for every directory role through an '
                         'enforced Conditional Access policy that covers all applications.',
  'score': 10,
  'short_action': 'Require multi-factor authentication for every administrator in Microsoft Entra.'},
 {'issue_text': 'Privileged Entra Roles Are Held by Accounts Synchronized from On-Premises Active Directory',
  'recommendation_text': 'Assign privileged Entra roles only to cloud-only accounts so that compromise of '
                         'on-premises Active Directory does not yield cloud administration.',
  'score': 9,
  'short_action': 'Assign privileged Entra roles only to cloud-only accounts, not accounts synced from '
                  'Active Directory.'},
 {'issue_text': 'Multifactor Authentication Is Not Enforced for All Users',
  'recommendation_text': 'Enforce MFA for all users and all applications through Conditional Access, and '
                         'move report-only policies to enforced.',
  'score': 9,
  'short_action': 'Enforce MFA for all users and all applications through Conditional Access, and move '
                  'report-only policies to enforced.'},
 {'issue_text': 'Legacy Authentication Protocols Are Not Blocked',
  'recommendation_text': 'Block legacy authentication for all users with a Conditional Access policy '
                         'covering Exchange ActiveSync and other legacy clients.',
  'score': 8,
  'short_action': 'Block legacy authentication for all users with a Conditional Access policy covering '
                  'Exchange ActiveSync and other legacy clients.'},
 {'issue_text': 'Unexpected Accounts Hold the Directory Synchronization Accounts Role',
  'recommendation_text': 'Remove every account other than the Entra Connect service account from the '
                         'Directory Synchronization Accounts role.',
  'score': 8,
  'short_action': 'Remove every account other than the Entra Connect service account from the Directory '
                  'Synchronization Accounts role.'},
 {'issue_text': 'Applications Hold High-Privilege Microsoft Graph Application Permissions',
  'recommendation_text': 'Review each application holding a high-privilege application permission, remove '
                         'grants without a documented need, and replace tenant-wide permissions with scoped '
                         'alternatives.',
  'score': 8,
  'short_action': 'Review applications holding high-privilege Graph permissions and remove grants without a '
                  'documented need.'},
 {'issue_text': 'Guest Accounts Hold the Global Administrator Role',
  'recommendation_text': 'Remove guest accounts from Global Administrator and grant external administrators '
                         'access through governed, time-bound assignments.',
  'score': 8,
  'short_action': 'Remove guest accounts from Global Administrator and grant external administrators access '
                  'through governed, time-bound assignments.'},
 {'issue_text': 'Member Accounts Are Not Registered for Multifactor Authentication',
  'recommendation_text': 'Require registration of MFA methods for all member accounts, starting with '
                         'administrators.',
  'score': 7,
  'short_action': 'Require registration of MFA methods for all member accounts, starting with '
                  'administrators.'},
 {'issue_text': 'Users Can Consent to Applications Accessing Organization Data',
  'recommendation_text': 'Disable user consent to applications, or limit it to verified publishers and '
                         'low-impact permissions, and route requests through the admin consent workflow.',
  'score': 6,
  'short_action': 'Disable user consent to applications, or limit it to verified publishers and low-impact '
                  'permissions.'},
 {'issue_text': 'Global Administrator Role Membership Is Outside the Recommended Range',
  'recommendation_text': 'Maintain between two and four Global Administrators and assign narrower roles for '
                         'day-to-day administration.',
  'score': 5,
  'short_action': 'Maintain between two and four Global Administrators and assign narrower roles for '
                  'day-to-day administration.'},
 {'issue_text': 'Directory Synchronization Is Unhealthy or Password Hash Synchronization Is Disabled',
  'recommendation_text': 'Restore directory synchronization and enable password hash synchronization so '
                         'leaked-credential detection and cloud authentication fallback are available.',
  'score': 5,
  'short_action': 'Restore directory synchronization and enable password hash synchronization.'},
 {'issue_text': 'Device Code Authentication Flow Is Not Blocked',
  'recommendation_text': 'Block the device code flow with Conditional Access for all users except documented '
                         'exceptions.',
  'score': 5,
  'short_action': 'Block the device code flow with Conditional Access for all users except documented '
                  'exceptions.'}]
