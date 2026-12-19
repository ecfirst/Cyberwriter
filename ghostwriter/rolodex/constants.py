"""Shared constants for the Rolodex application."""

WIRELESS_DATA_FILE_NAME_KEY = "wireless_data_file_name"
SQL_DATA_FILE_NAME_KEY = "sql_file_name"
CLOUD_MANAGEMENT_FILE_NAME_KEY = "cloud_management_benchmark_file_name"
IAM_MANAGEMENT_FILE_NAME_KEY = "iam_management_benchmark_file_name"
SYSTEM_CONFIGURATION_FILE_NAME_KEY = "system_configuration_benchmark_file_name"
FIREWALL_XML_FILE_NAME_KEY = "firewall_xml_file_name"
# The Nipper audits the stored firewall results were read under, on a project
# scoped by Profile, Depth and Size. Compared with what the scope allows now.
FIREWALL_AUDITS_KEY = "firewall_audits"
# The Nipper audits the report itself was found to hold when it was read: a
# section for the audit, or a finding of it. An audit that was read but is
# not here was asked for and is not in the report, so "no findings" from it
# cannot be claimed. Results stored before this was recorded do not have it.
FIREWALL_AUDITS_FOUND_KEY = "firewall_audits_found"
# Which uploaded report the firewall results came from, and under which policy.
FIREWALL_SOURCE_KEY = "firewall_source"
# Set when the uploaded firewall report could not be read. Never set beside
# results that were read successfully from the same report.
FIREWALL_PARSE_ERROR_KEY = "firewall_parse_error"
# Set when a project's type changes while it holds firewall results from before the
# audits were recorded: what they were read under is then unknown for the new type.
FIREWALL_POLICY_CHANGED_KEY = "firewall_policy_changed"
BURP_XML_FILE_NAME_KEY = "burp_xml_file_name"
