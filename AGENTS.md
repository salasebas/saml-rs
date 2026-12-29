# saml-rs agent guide

This crate implements SAML 2.0 for service providers and identity providers.
This file holds what Clippy, rustdoc, the tests, and CI cannot check.

## Read before you change

- [Contributing](CONTRIBUTING.md): before you run tests, change SAML behaviour
  or a dependency, break a caller, or open a pull request.
- [Coding standards](CODING_STANDARDS.md): before you add or change a public
  API, and when you review a change.
- [Standards conformance](docs/standards-conformance.md) and the
  [conformance index](docs/conformance/README.md): before you review or change
  SAML behaviour or a conformance record, or leave a requirement of SAML or an
  underlying standard unmet.
- [Security policy](SECURITY.md#scope): before you change how the crate handles
  received messages or metadata, or how it escapes a value that it writes. Work
  conservatively on the behaviour that it lists.
- [Module map](docs/module-map.md): behaviour that a file name does not give
  away.

## Working rules

- Write every repository text, issue, pull request, and review in English.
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
- When `bergshamra` lacks an XML-DSig, XML-Enc, or C14N behaviour, file a
  saml-rs issue with the `upstream:bergshamra` label instead of implementing
  it here.

## Features and behaviour changes

1. Search open and closed issues and pull requests for a prior decision on the
   same proposal. Report it and what evidence has changed.
2. Check each claim about current behaviour, including those in the issue, with
   a focused test or command on the latest `main`. If the problem is already
   solved, report the evidence and stop.
3. Before you implement a SAML change, state the decision, its evidence, and
   the strongest objection to it.
4. Ask an independent agent, on a different model when one is available, to
   challenge that decision. Wait for the response before you edit the
   implementation, and resolve each objection with evidence or revise the
   decision. Skip this step for documentation and trivial fixes.
5. Show that a focused test fails before the change and passes afterwards.

## Which bugs to fix or file

Fix or file a bug in the library's behaviour only when normal use reaches it:
a message that a real peer sends, or an application that uses an API for its
documented purpose. This applies to a bug that you find and to one in a
request or an issue. It does not apply to defects in tests, scripts, CI, or
documentation.

1. Reproduce it through the public API. Vary the input until you know exactly
   what triggers it.
2. Look for a realistic path to that trigger. Check whether a guide, a
   reference implementation, or a deployed product produces the input, even
   when the schema forbids it. If none does, check whether the schema allows
   it and a peer could plausibly send it.
3. Act on what you found:
   - Normal use reaches it: fix it when the task covers it. Otherwise, report
     it as [Findings and issues](#findings-and-issues) describes.
   - Only contrived input reaches it: leave the code and the tracker alone.
     Tell the user what triggers it and why normal use does not.
   - You cannot tell: tell the user what evidence is missing.

A security flaw always counts, because an attacker chooses the input. So does a
mandatory SAML requirement that the crate breaks, whether it refuses valid
input or accepts input that a rule tells it to reject.

## Findings and issues

Issues live in `salasebas/saml-rs`. Report the pre-existing bugs and
conformance gaps that you find during a task and that
[count](#which-bugs-to-fix-or-file). Follow
[the security policy](SECURITY.md) for a suspected vulnerability. For other
findings, search open and closed issues, then link the match or file one with
the observed behaviour, the expected behaviour, the evidence, and the
recommended fix with its reason.
The issue skills read
`docs/agents/issue-tracker.md`, `docs/agents/triage-labels.md`, and
`docs/agents/domain.md`. Domain terms are in `GLOSSARY.md`.
