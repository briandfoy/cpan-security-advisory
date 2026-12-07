# CPAN Security Advisory database

Advisory data lives in `cpansa/CPANSA-<Distribution>.yml`, with one file per distribution.

## Advisory entries

* `id` is `CPANSA-<Distribution>-<year>-<CVE number>`, and the CVE part must match `cves`.
* Every version must fall in either `affected_versions` or `fixed_versions`, with no gaps.
* If an advisory names fixes on more than one branch, list each one in `fixed_versions`.
* Write versions the way the distribution does. For example, Cpanel::JSON::XS `4.33` is not `4.033`.
* List every GHSA ID that appears in `references` under `github_security_advisory`.
* Don't repeat URLs in `references`.
* Quote numeric-looking `latest_version` values. Unquoted, `0.10` can read as `0.1`.
* An `affected_versions` value of `'<0'` means the report was rejected. The advisory stays in the file for completeness.
* JSON-SIMD shares some vulnerabilities with Cpanel::JSON::XS, according to its Changes file, so those advisories keep the Cpanel::JSON::XS descriptions.

## Reviewing and staging generated changes

* Bulk updates touch many files, so classify the diffs before staging.
* Stage files with only `last_checked` or `latest_version` changes separately from advisory changes.
* A version format change, such as `'2.023004'` to `v2.23.4`, is not a version update.

## Working files

* Put temporary files, test scripts, and other working files in `scratch/` in this repository. It is in `.gitignore`. Don't use the session scratchpad or `/tmp`.
* Modify files in place, so the person can look at them in their editor.
* Before modifying a file in any directory that is not tracked in git or has uncommitted changes, ask the person to commit it first. Files in `scratch/` are exempt.
* Never put a secret in a file. That includes passwords, API keys, tokens, and private keys.

## Git

* Claude may commit changes when a person asks. The person is the author. End each commit message with a `Co-Authored-By:` line for Claude and the current model, such as `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
* Never push to any remote.
* End every GitHub comment Claude writes with a line naming Claude and the current model, such as `_Written by Claude Opus 5.5._`
