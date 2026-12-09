---
name: resolve-issue
description: Use when asked to resolve an issue of this repository. Decides from the sources whether the issue deserves a change, then delivers a reviewed pull request ready to merge, or closes the issue with the evidence.
---

# Resolve issue

Take one issue to one of two ends: a reviewed pull request that is ready to
merge, or a closed issue with the evidence for changing nothing. Either is a
full result. The user merges.

**Reviewer:** the model the user names, else `claude-mythos-5-2` at `high`
effort, as a fresh read-only subagent. One at a time.

To resolve several issues or pull requests at once, read
[orchestrating.md](orchestrating.md) first.

## Steps

1. **Check the issue from zero.** Read the issue and its comments, and the
   conformance record of each flow it touches. Check each claim against the
   code and tests on the latest `main`, and against the sources in the order
   that `docs/standards-conformance.md` gives. A rule, a count, or a reason
   from an earlier release, a conformance record, or a pull request is a claim
   to check, not evidence. Where the text leaves the point open and the
   compared libraries decide it, follow each one's code to the line that
   decides the behaviour: how the object is built, and which handler the
   default configuration runs. Cite file, line, and version. Done when every
   claim is confirmed, refuted, or listed as not verified.
2. **Decide.** Choose one:
   - **Change:** the smallest change that serves a case real deployments
     meet. Compare the fix the issue proposes with at least one alternative.
   - **No change:** the case does not occur, is not severe, or `bergshamra`
     or another dependency already handles it.

   Done when the decision names the real case, the clause that governs it or
   the lack of one, and what the primary reference does. A change that makes
   the crate refuse, or turn off by default, a feature that a Mandatory or
   Recommended requirement tells it to support must also meet both
   conditions of **Depart from a requirement** in
   `docs/standards-conformance.md`.
3. **Have the reviewer try to refute the decision** before you write code.
   Send the decision, the evidence, and the alternatives. Done when the
   reviewer confirms the decision or you adopt a better one.
4. **Act on it.**
   - **No change:** close the issue with one comment that states the
     evidence, then go to step 6.
   - **Change:** implement it. Apply it to each sibling flow that shares the
     rule: the other role, the other bindings, the other message types. Each
     new check, option, or helper names the real case it serves. A check also
     says why no earlier check in this crate or in a dependency already stops
     that case. Show each new test red without the change.
5. **Review and open the pull request.** Run the checks that `CONTRIBUTING.md`
   lists for the change. Run a review loop with the reviewer, checking each
   finding yourself, until it approves the final diff. Rebase onto the latest
   `main`, push, and open the pull request. Write its body last, from the
   final diff, with the evidence in the order of step 1. Leave the pull
   request open.

   When the `full-stop` skill is installed, run this step as that skill. In
   either case, read the remote checks once and hand off: this skill does not
   wait for remote CI or babysit the pull request, and that overrides
   `full-stop`.
6. **Report.** See [Report](#report).

## While you work

- **End a turn only on a tracked wait.** Before a turn ends with work still
  owed, name what will wake you: a background command the harness tracks, or
  a subagent's completion notice. With neither, run the check in the
  foreground and stay in the turn.
- **A silent reviewer has approved nothing.** A subagent can fail, or finish,
  without its notice reaching you, for example when the disk fills. Before
  you say you are waiting on one, read its status once. Start a new one after
  fixing the cause of a failure.
- **Disk.** A cold build writes about 10 GB to `target/`. Run `df -h` before
  the full check, and `cargo clean` after the final push.
- **Follow-ups.** File a separate issue only for a confirmed finding where you
  recommend a change. What you recommend leaving as it is goes in the report,
  as a decision for the user.

## Report

- The decision, the evidence for it, and what you could not verify.
- For each change a caller can see (an API, a parameter, an error, a
  behaviour): before and after as a code example of real use, compared with
  the latest release, and whether it is breaking.
- For each new API or method: its name, and why that name and that shape.
- The review: the verdict of each round, each finding with its outcome, and
  what changed after the last round.
- Issues you filed or linked, and each decision left to the user with your
  recommendation.
- The pull request link and head, or the closed issue.
