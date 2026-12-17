---
name: resolve
description: Resolve a saml-rs issue or assess whether to add a feature or change behaviour, with or without an issue.
---

# Resolve

If the user asks for an assessment, stop after the recommendation.
For a fix, work locally unless the user asks you to publish it.
Create or update GitHub issues only on request.

Keep suspected vulnerabilities private. Follow [SECURITY.md](../../../SECURITY.md)
even if a public issue describes the symptom.

## Verify the problem

Read the request and any relevant issue comments. Search open and closed
issues and pull requests by domain terms. If an open pull request covers
the request, link it and work only on any remaining gap.

Check each claim against the latest `main`. For claims about current
behaviour, run a focused test or command and keep the result. Distinguish
what you confirmed, what you disproved, and what you could not verify.

For SAML behaviour, read the affected conformance records and follow
[Standards conformance](../../../docs/standards-conformance.md) to identify
the rule and resolve ambiguity. For each relevant reference implementation,
trace the default path and any setting that changes it for this case.
Cite the version, file, and line for each path.

## Decide what to change

Identify the problem the change would solve. Use a requirement, a conflict
with the crate's documented behaviour, or direct evidence from a deployment,
product, or reproduction. For maintenance work, show the gap in the build,
tests, or code.

Check whether the crate or a dependency already handles the case. Before
adding a check, show how the input reaches it. If `bergshamra` lacks the
required XML-DSig, XML-Enc, or C14N behaviour, report the upstream gap.

Consider alternatives to the proposed fix, including existing dependency
APIs. Explain the strongest objection to your recommendation. Check prior
decisions on the same proposal and identify what evidence has changed.

For a feature, show what a caller cannot do with the current API. Check
whether the use case is still valid. A search that finds no deployment
leaves demand uncertain. That alone does not justify rejection or delay.

Evaluate the smallest useful change. If the proposal requires a redesign
or breaks compatibility, check whether an opt-in feature can preserve
defaults and meet the need. Weigh implementation complexity, public API
changes, maintenance cost, and security risks against the benefit to callers.
For implementation requests, proceed by default when the change fills a
confirmed gap, is small and compatible, and poses little risk.

Before implementing a SAML behaviour change, briefly state the decision
and its basis in a progress update. Cite the governing section or explain
where the standard leaves a choice. Summarize the default and configured
behaviour with those citations. Include any prior decision and new evidence.
Flag unverified claims.

If you reject or defer the request, explain what rules out even the
smallest useful change. If a missing fact blocks the decision, state
what evidence would settle it.

## Challenge the decision

For changes to SAML behaviour, features, and architecture, ask an
independent agent to challenge the decision to proceed, defer, or reject.
Skip this step for documentation alone and for trivial fixes that involve
none of these decisions.

Send the problem, proposal, evidence, and alternatives. Ask the agent to
look for misread requirements, faulty assumptions about implementations,
existing functionality, simpler alternatives, compatibility risks, and
evidence against your recommendation.

Wait for the response. Resolve each substantive objection with evidence
or revise the decision before you implement or report it. This step
requires no human approval.

## Implement and verify

Proceed only when the evidence supports a change within the requested scope.
For implementation requests, this skill authorizes breaking changes and
changes to defaults within that scope, as required by `AGENTS.md`.
Fix the root cause across the flows that share the rule. For a behaviour
change, show that a focused test fails before the change and
passes afterwards.

When requesting a review of the diff, send the final decision and its
evidence. Ask the reviewer to verify the sources and check the implementation
against that decision.

Check the final diff against the request. Run the relevant checks from
[Contributing](../../../CONTRIBUTING.md) and rerun affected checks after fixes.
Report what changed for callers, what you verified, and any remaining risks.
