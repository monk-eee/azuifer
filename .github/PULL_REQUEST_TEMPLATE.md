> Before merging, every checkbox below must be checked ([x]) or removed/replaced with N/A — <reason> or Deferred to #<number>. Unticked - [ ] items fail CI.

Sign-off and the no-credentials check are always required: do not remove them or
mark them N/A. Check only work actually completed; explain inapplicable or deferred
scope-conditional items instead of ticking them.

## Problem

<!-- What is wrong or missing, and how do you know? Link the issue, spec section or ADR. -->

## Change

<!-- What changed and why this approach. Name behavior you left unverified. -->

## Linked decisions

- Spec section or ADR (`docs/adr.d/`), or "none needed":

## Always-required safety

- [ ] No credentials, SAS tokens, raw Azure traffic or private references are included

## Validation

<!-- Paste what you ran and what you saw. Delete lines that do not apply. -->

### Behavior and tooling tests (when applicable)

- [ ] A regression or behavior test that fails without this change
- [ ] `python -m unittest discover -s scripts -p "test_*.py"` for Python tooling or docs/evidence checks

### Rust checks (when Rust or its build is affected)

Docs/tooling-only authors: remove these Rust boxes or replace each with
N/A — <reason> when Rust and its build are unaffected. Do not claim unrun checks passed.

- [ ] `cargo fmt --check`
- [ ] `cargo clippy --workspace --all-targets --all-features -- -D warnings`
- [ ] `cargo test --workspace --all-features`

## Conformance and docs

### Conformance (when supported behavior or its evidence changes)

- [ ] The matching `specs/conformance/*.json` manifest is updated, or this change does not alter supported behavior
- [ ] No operation is marked `exact` without Azure differential evidence

### Docs and evidence (when applicable)

- [ ] Docs, counts and links I touched still agree with the manifests (`python scripts/audit-docs.py`)
- [ ] `python scripts/audit-azure-recording-plan.py` and `python scripts/audit-wire-discrepancies.py`, when recording or discrepancy evidence changes

## Sign-off

Always required.

- [ ] Every commit has a `Signed-off-by` line (`git commit --signoff`) certifying the [Developer Certificate of Origin](https://developercertificate.org/)
