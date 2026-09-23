# Contributing to Cnuas

Thank you for contributing to Cnuas. This policy applies to the Cnuas
superproject and the CnuasGPU, CnuasNIC, CnuasSwitch, and CnuasLink
repositories.

Read the repository's developer documentation and `MAINTAINERS` file before
starting work.

## Contribution model

Cnuas accepts contributions through GitHub pull requests. It does not accept
patch submissions by email.

External contributors use the fork and pull model:

1. Fork the repository into your GitHub account.
2. Create a topic branch in your fork.
3. Make and validate a focused series of commits.
4. Push the topic branch to your fork.
5. Open a pull request against the upstream `main` branch.

Do not request a branch in a PacketFive repository. Repository write access is
reserved for maintainers.

Maintainers may create short-lived branches in the upstream repository when
coordinating shared work, release preparation, or integration testing. Use the
name `maint/<github-name>/<topic>` and delete the branch after merge. A
maintainer branch does not bypass review: it must still enter `main` through a
pull request.

The `main` branch must be protected against direct pushes, force pushes, and
deletion. Security fixes use a private GitHub Security Advisory and its
temporary private fork rather than a public branch.

## RFCs

Open a Request for Comments before implementing any of the following:

- a new subsystem, emulated device, service, or major component;
- a new public API, ABI, register interface, or wire protocol;
- an incompatible behavior or data-format change;
- a cross-repository architecture change;
- a dependency or licensing change with project-wide effects.

Copy `docs/rfcs/0000-template.md` to `docs/rfcs/0000-short-title.md`, complete
it, and open a draft pull request with an `rfc:` subject. The RFC pull request
must contain the design document and may contain small prototypes or measured
evidence, but it must not contain the production implementation.

The RFC pull request description is its cover letter. It must explain the
problem, constraints, alternatives, compatibility effects, validation plan,
and affected repositories. Maintainers assign a permanent RFC number when the
design is accepted.

RFC acceptance records design agreement. It does not guarantee that a later
implementation will be merged. Implementation pull requests must reference
the accepted RFC.

Small bug fixes, tests, documentation corrections, and internal refactoring
that preserve published interfaces do not need an RFC.

## Pull request cover letters

Every pull request needs a cover letter in its description. State:

- what problem is being solved and why it matters;
- what changed and why this approach was chosen;
- which RFC or issue it resolves;
- compatibility, security, migration, and operational effects;
- exactly which checks were run and their results;
- which checks were not run and why;
- whether AI assistance materially influenced the contribution.

Open incomplete work as a draft pull request. Keep unrelated changes in
separate pull requests. Split large work into reviewable, independently useful
stages instead of submitting one broad change.

## Commit structure

Each commit must represent one logical change and leave the affected build and
tests usable when practical. Separate framework, implementation, tests,
documentation, and integration work when they can be reviewed independently.
Do not combine formatting cleanup with functional changes.

Use a short imperative subject in this form:

```text
area: describe the change
```

Aim to keep the subject within 72 characters. Wrap commit-message body text at
72 columns. Explain the reason and user-visible effect rather than repeating
the diff.

Use the narrowest established area prefix:

| Prefix | Scope |
|---|---|
| `docs:` | Documentation, diagrams, specifications, and RFCs |
| `build:` | Build definitions and dependency integration |
| `ci:` | Continuous-integration configuration |
| `tests:` | Tests and validation infrastructure |
| `project:` | Repository-wide metadata and governance |
| `bmc:` | Board management controller integration |
| `rmc:` | Rack management controller |
| `openbmc:` | OpenBMC metadata and services |
| `renode:` | Renode platforms, models, and integration |
| `facility:` | OpenUSD and facility-twin implementation |
| `webui:` | Web interfaces |
| `rackui:` | Rack user interface |
| `control:` | Cnuas control plane |
| `tools:` | Developer and operational tools |
| `packaging:` | Packages and release assembly |
| `gpu:` | CnuasGPU integration |
| `nic:` | CnuasNIC integration |
| `switch:` | CnuasSwitch integration |
| `link:` | CnuasLink integration |

Component repositories also use their established narrower prefixes, such as
`driver:`, `runtime:`, `compute:`, `rdma:`, `cli:`, and `telemetry:`.

Generated files belong in the same commit as their source only when reviewers
need both to validate the change. State the regeneration command in the
commit message or pull-request cover letter. Do not commit build directories,
downloaded dependencies, credentials, or local editor state.

## Developer Certificate of Origin

Every contribution must certify the Developer Certificate of Origin. Read
<https://developercertificate.org/> and add your own sign-off:

```text
Signed-off-by: Your Name <your.email@example.com>
```

Use `git commit -s` to add it. A sign-off is a legal certification by the
human contributor. An automated tool or AI assistant must never add or supply
a `Signed-off-by` trailer on a human's behalf.

## AI-assisted contributions

Cnuas follows the responsibility and disclosure principles in the
[Linux kernel coding-assistant policy](https://docs.kernel.org/process/coding-assistants.html).
The human contributor remains responsible for provenance, licensing,
correctness, security, testing, and every statement in the submission.

Disclose material AI assistance with a trailer naming the tool:

```text
Assisted-by: GitHub Copilot
```

Use the product name only. Do not include model names or model versions.
Do not identify an AI tool as a co-author.

A human reviewer may grant a review trailer after completing a substantive
review:

```text
Reviewed-by: Reviewer Name <reviewer.email@example.com>
```

Contributors must not add their own `Reviewed-by` trailer or claim a review
that did not occur. Maintainers may remove unsupported trailers.

AI-assisted contributions receive the same review as other contributions.
The cover letter must identify material limitations, checks that were not
run, and any generated content whose provenance needs special attention.

## Validation

Run the smallest checks that fully cover the change. The common entry points
are:

| Repository or area | Baseline validation |
|---|---|
| Cnuas documentation | `python scripts/check-doc-format.py` and `mkdocs build --strict` |
| Cnuas control plane | `pytest tests` |
| CnuasGPU | `make check` |
| CnuasNIC kernel modules | `make -C kernel KDIR=/lib/modules/$(uname -r)/build` |
| CnuasNIC userspace | `make -C userspace` |
| CnuasSwitch | `make` |
| CnuasLink | `make` |

Hardware, KVM, guest-image, or laboratory gates must be reported as gates.
Never convert an unavailable test into a passing result. Record the exact
commands and outcomes in the pull-request cover letter.

## Review and merge

Maintainers route review according to `MAINTAINERS`. A pull request is ready
to merge when:

- its commits follow this policy;
- required RFC review is complete;
- required checks pass;
- review comments are resolved;
- documentation and tests cover changed behavior;
- every commit has a human DCO sign-off;
- AI assistance and completed human reviews are attributed correctly.

Maintainers choose the merge method that preserves a useful history.
Meaningful commit series should normally remain a series rather than being
collapsed into one oversized commit.

## Reporting concerns

Use the issue templates for bugs, feature requests, and usage questions. Read
`SECURITY.md` and report suspected vulnerabilities privately. Community
behavior is governed by `CODE_OF_CONDUCT.md`.
