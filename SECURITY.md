# Cnuas Security Policy

## Supported versions

Security fixes are developed for the `main` branch and the latest supported
release. Older snapshots may receive a fix when maintainers determine that a
backport is practical.

## Private reporting

Do not report a suspected vulnerability in a public issue, discussion, pull
request, or email patch.

Use the repository's **Security** tab and select **Report a vulnerability**.
The resulting GitHub Security Advisory provides a private discussion and a
temporary private fork for coordinated fixes.

Include:

- the affected repository, revision, configuration, and component;
- the expected and observed behavior;
- reproduction steps or a minimal reproducer;
- the likely impact and attack prerequisites;
- any proposed fix or mitigation;
- whether the report or proposed fix used AI assistance.

Do not include credentials, production data, or data belonging to another
person.

## Coordinated handling

Maintainers will confirm receipt, assess the report, coordinate a fix, and
agree on disclosure timing with the reporter. Public disclosure should include
affected versions, impact, remediation, and credit requested by the reporter.

Cnuas is an emulation and research platform. A behavior that could affect
physical power, thermal, management, or network infrastructure must be
reported even when it is reachable only in a laboratory configuration.
