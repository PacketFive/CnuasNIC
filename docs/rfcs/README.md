# Cnuas RFC process

An RFC records the motivation, constraints, design, alternatives, and review
outcome for a significant Cnuas change.

An RFC is required for:

- new subsystems, emulated devices, services, or major components;
- public API, ABI, register-interface, or wire-protocol changes;
- incompatible behavior or data-format changes;
- cross-repository architecture changes;
- dependencies or licensing changes with project-wide effects.

## Opening an RFC

1. Fork the affected repository and create a topic branch.
2. Copy `0000-template.md` to `0000-short-title.md`.
3. Complete every applicable section.
4. Commit it with an `rfc:` subject.
5. Open a draft pull request whose description serves as the cover letter.
6. Identify affected maintainers from `MAINTAINERS`.

The RFC pull request should be documentation-only. Small prototypes, traces,
or measurements may be included when they are needed to evaluate feasibility.
Production implementation belongs in later pull requests.

## Review states

| State | Meaning |
|---|---|
| Draft | The author is collecting early feedback |
| Proposed | The design is complete enough for a decision |
| Accepted | Maintainers approved the design and assigned an RFC number |
| Rejected | Maintainers decided not to adopt the proposal |
| Withdrawn | The author stopped pursuing the proposal |
| Superseded | A later RFC replaced the decision |

Acceptance records a design decision, not an implementation approval.
Implementation pull requests must reference the accepted RFC and still pass
normal review and validation.

## Numbering and updates

Contributors use `0000` while proposing an RFC. A maintainer assigns the next
four-digit number before merge. Accepted RFCs are historical decision records.
Material design changes require a new RFC that marks the earlier one as
superseded.
