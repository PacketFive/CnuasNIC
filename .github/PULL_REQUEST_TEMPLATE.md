# Cover letter

## Problem

Describe the problem and why it matters.

## Change

Describe the approach, major decisions, and user-visible effects.

## RFC and issues

Link the accepted RFC and related issues. Write `Not required` and explain why
when the change does not need an RFC.

## Compatibility and risk

Describe API, ABI, protocol, migration, security, operational, and
cross-repository effects.

## Validation

List every command run and its result. Identify unavailable or skipped checks
as gates rather than passing results.

```text
command
result
```

## AI assistance

State whether AI assistance materially influenced the change. Confirm that a
human reviewed the output and accepts responsibility for provenance,
licensing, correctness, security, and testing.

## Checklist

- [ ] I used a fork unless I am a maintainer using a short-lived topic branch.
- [ ] Each commit is one logical, reviewable change.
- [ ] Commit subjects use an established area prefix.
- [ ] Every commit has my human `Signed-off-by` trailer.
- [ ] Material AI assistance has an `Assisted-by` trailer.
- [ ] I did not add an AI tool as a co-author.
- [ ] I added tests and documentation where behavior changed.
- [ ] I recorded all validation results and unresolved gates.
- [ ] I opened and referenced an RFC when this change requires one.
