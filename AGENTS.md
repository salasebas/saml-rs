# saml-rs agent guide

This crate implements SAML 2.0 for service providers and identity providers.
This file holds what Clippy, rustdoc, the tests, and CI cannot check.

## Read before you change

- [Contributing](CONTRIBUTING.md): the checks to run, how to change SAML
  behaviour, dependencies, and migration guides.
- [Coding standards](CODING_STANDARDS.md): API, naming, error, and test design.
- [Standards conformance](docs/standards-conformance.md) and the
  [conformance index](docs/conformance/README.md): before you review or change
  SAML behaviour or a conformance record, or leave a requirement of SAML or an
  underlying standard unmet.
- [Module map](docs/module-map.md): behaviour that a file name does not give
  away.

## Working rules

- Write every repository text, issue, pull request, and review in English.
- Before you implement an issue, check its claims against the code and tests
  on the latest `main`. If the problem is already solved, report the evidence.
- Preserve existing behaviour, defaults, and public APIs unless the task
  authorizes the change. When one conflicts with a SAML rule or a caller's
  need, report the normative evidence and the compatibility and security
  impact, and ask for direction.
- Report a rule or design choice that has no stated reason as an open question
  instead of following or defending it.
- Code, rustdoc, and tests describe current behaviour. In the same change,
  `rg` each name and behaviour that you change and update every dependent:
  rustdoc, `README.md`, `docs/`, `examples/`, and the crates in `crates/`.
  Migration guides describe past releases.
- When callers must change code, handle a new error or refusal, or extend an
  exhaustive `match`, mark the pull request title breaking with `!` and add a
  migration guide in the same change, as
  [Contributing](CONTRIBUTING.md#how-to-add-a-migration-guide) describes.
- While you iterate on `saml-rs` tests, name the target: `--lib` for a test
  under `src/`, or `--test <file>` for one under `tests/`. A name or `-E`
  filter alone still links every test binary.
- When `bergshamra` lacks an XML-DSig, XML-Enc, or C14N behaviour, file a
  saml-rs issue with the `upstream:bergshamra` label instead of implementing
  it here.
- Before you change how the crate handles received messages or metadata, or
  how it escapes a value that it writes, read the scope of
  [the security policy](SECURITY.md#scope). Work conservatively on the
  behaviour that it lists. A security fix includes a regression test.
- Name no future release version in prose. release-plz picks the next version
  from Conventional Commits. Only the migration directory name states it.
- Put no issue or pull request number or link in repository content. State
  the fact it stands for instead. `CHANGELOG.md` keeps the links that
  release-plz writes.

## Features and behaviour changes

These rules apply to a feature, a fix, or an assessment of either. Skip the
independent challenge for documentation and trivial fixes.

- For an assessment, stop after the recommendation.
- Search open and closed issues and pull requests by domain terms. Report any
  prior decision on the same proposal and what evidence has changed.
- Run a focused test or command for each claim about current behaviour.
  Separate what you confirmed, disproved, and could not verify.
- For each relevant reference implementation, trace the default path and any
  setting that changes it. Cite the version, file, and line.
- Name the requirement, documented conflict, or deployment evidence that
  justifies the change. Before adding a check, show how the input reaches it.
- Consider alternatives, including existing dependency APIs, and state the
  strongest objection to your recommendation. Prefer a small opt-in that
  preserves defaults. If you defer or reject the request, say what rules out
  the smallest useful change.
- Before you implement a SAML change, state the decision in a progress update
  with the governing section, the default and configured behaviour, any prior
  decision, and unverified claims.
- Then ask an independent agent, on a different model when one is available,
  to challenge the decision. Send the problem, proposal, evidence, and
  alternatives. Wait for the response before you edit the implementation.
  Resolve each substantive objection with evidence or revise the decision.
- Show that a focused test fails before the change and passes afterwards.
- When you change an existing public API, compile the same small caller
  against the base and the change.
- When a flow consumes state or calls another service, test that a failed
  local prerequisite prevents any forbidden effect.
- Give a reviewer of the diff the final decision and its evidence.

## Findings and issues

Issues live in `salasebas/saml-rs`. Report confirmed pre-existing bugs and
conformance gaps found during a task. Follow [the security policy](SECURITY.md)
for a suspected vulnerability. For other findings, search open and closed
issues, then link the match or file one with the observed behaviour, the
expected behaviour, the evidence, and the recommended fix with its reason.
The issue skills read
`docs/agents/issue-tracker.md`, `docs/agents/triage-labels.md`, and
`docs/agents/domain.md`. Domain terms are in `GLOSSARY.md`.
