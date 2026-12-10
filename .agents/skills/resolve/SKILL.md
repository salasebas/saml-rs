---
name: resolve
description: Use when asked to resolve an issue of this repository, or to decide whether to build a feature or change a behaviour. Decides from the sources whether to change anything, then delivers a reviewed pull request, closes the issue with the evidence, or labels it upstream:bergshamra.
---

# Resolve

Take one issue to one of three ends: a reviewed pull request that is ready to
merge, a closed issue with the evidence for changing nothing, or an issue
labelled `upstream:bergshamra`. Each is a full result. The user merges.

For a request that has no issue, such as a feature to consider, search for
one as step 1 says. Step 4 says when to file one.

**Reviewer:** the model the user names, else the most capable model you can
start other than your own, or your own when you can start no other, at
`high` effort, as a fresh read-only subagent. When you can start no
subagent, stop after step 2 and report the decision.

## Steps

1. **Check the issue from zero.** Read the issue and its comments, and the
   conformance record of each flow it touches. Search open and closed issues
   and pull requests for the same behaviour, by its domain terms and not by
   the issue's words. When an open pull request already addresses the issue,
   stop and report it.

   Check each claim against the code and tests on the latest `main`, and
   against the sources in the order that `docs/standards-conformance.md`
   gives. Show each claim about current behaviour with a test or a command
   that you run on `main`, and keep its output. A rule, a count, or a reason
   from an earlier release, a conformance record, or a pull request is a
   claim to check, not evidence. Where the text leaves the point open and the
   compared libraries decide it, follow each one's code to the line that
   decides the behaviour: how the object is built, and which handler the
   default configuration runs. Cite file, line, and version. Done when every
   claim is confirmed, refuted, or listed as not verified.
2. **Decide.** Choose one:
   - **Change:** the smallest change that fixes the root cause of a verified
     real case, in each flow that shares the rule: the other role, the other
     bindings, the other message types. First look for fixes the issue does
     not name: the dependency's API around the flaw, and how the compared
     libraries solve it. Compare at least two fixes, including any that the
     issue proposes. A change that makes the crate refuse, or turn off by
     default, a feature that a Mandatory or Recommended requirement tells it
     to support must also meet both conditions of **Depart from a
     requirement** in `docs/standards-conformance.md`.
   - **No change:** no real case is verified; a closed issue or pull request
     declined the same change and you have no evidence that it did not weigh;
     this crate, `bergshamra`, or another dependency already handles it; or
     `docs/standards-conformance.md` rules out every fix, as it rules out
     relaxing a Mandatory rule or a departure that fails a condition.
   - **Upstream:** the fix of a verified real case needs an XML-DSig,
     XML-Enc, or C14N behaviour that `bergshamra` lacks.

   A real case is one of these:
   - a Mandatory or Recommended rule of a feature that the crate implements,
     which the crate does not meet;
   - behaviour, a build, or a document of the crate that contradicts the
     crate's own rustdoc, records, or guides, as step 1 shows;
   - a deployment or product that sends the input or needs the behaviour,
     shown by its own code, documentation, or a captured message;
   - a deployment profile whose text requires the behaviour;
   - an interoperability failure that a reproduction or a captured message
     shows;
   - an attack that a party other than the application can mount.

   A text about a product, rather than the product's own code,
   documentation, or messages, leaves the case not verified.

   An issue that asks for no change to the crate's behaviour or public API,
   such as tests, CI, or a refactor, needs no real case: the gap that step 1
   confirms takes its place. The other **Change** and **No change** rules
   still apply.

   A run of this skill authorizes a change that breaks callers or changes a
   default. That is the direction `AGENTS.md` asks for. The level and the
   default of the change still come from `docs/standards-conformance.md`.

   Keep the decision in your own notes, out of the repository, and post it
   nowhere before step 4. It has these parts:
   - the current behaviour, with the run from step 1;
   - the decision, and the behaviour after it;
   - the clause that governs it, the actor and direction it obligates, and
     its level, or the lack of a clause;
   - the real case and its source, and for a new check, why no earlier check
     in this crate or in a dependency already stops that case;
   - what the primary reference does, and the count of designs where the
     text leaves the point open;
   - the fixes you weighed, and the strongest case against your choice;
   - what the change leaves out.

   Done when each part rests on evidence or is marked not verified.
3. **Get the reviewer's own decision** before you act. Send it the issue
   (or the request, when no issue holds it), the code it touches, the runs
   and facts from step 1, and step 2 of this skill. Leave out your decision
   and the fixes you weighed. Ask it to check the facts that its decision
   rests on, and to give its decision in the same parts. Check each fact it
   adds or refutes yourself, and correct your decision before you compare.
   Where its choice, the behaviour after it, the level, or the real case
   differs from yours, send both with their evidence to a new reviewer and
   ask it to refute each. Check each fact a refutation rests on: one whose
   facts fail refutes nothing. Done when the reviewer's decision matches
   yours, or you adopt the one that survives. When the new reviewer refutes
   both or neither, stop, and go to step 6 with both decisions and their
   evidence in the report. This review does not replace the council that
   `docs/standards-conformance.md` asks for when the designs split evenly.
4. **Act on it.** When no open issue holds the request: if the decision is
   No change because a closed issue or pull request declined the same
   change, go to step 6; otherwise first file an issue that states the
   request, so that a later run finds the decision.
   - **No change:** close the issue with the decision as its comment, then go
     to step 6. When no real case is verified, the comment names the
     evidence that would reopen it.
   - **Upstream:** label the issue `upstream:bergshamra`, comment the
     decision, then go to step 6.
   - **Change:** implement it. Show that each test of the changed behaviour
     fails without the change, or does not compile for a new API.

   Without the rights to file, close, or label an issue, comment the
   decision where you can, and name in the report what the maintainer must
   do.
5. **Review and open the pull request.** Rebase onto the latest `main` and
   run the checks that `CONTRIBUTING.md` lists for the change. Have a
   reviewer review the diff against the issue, the decision, and the review
   checklist of `docs/standards-conformance.md`. Check each finding
   yourself. After each fix, rerun the checks, and repeat with a fresh
   reviewer until one approves the final diff. Send each fresh reviewer the
   findings you rejected, with your reasons.

   Search again for open or merged pull requests on the issue, and when one
   addresses it, stop and report it. When `main` moved, rebase again and
   rerun the checks. A rebase that changed your diff needs a fresh approval.
   Write the pull request body last, from the final diff and the decision,
   with the evidence in the source order of `docs/standards-conformance.md`.
   The body closes the issue by its number when there is one, and names the
   real case that each new check, option, or helper serves. Push, open the
   pull request, read the remote checks once, report their state, and leave
   the pull request open.
6. **Report.** See [Report](#report).

## While you work

- **A suspected vulnerability stays private.** When the request, the issue,
  or your own work shows one whose attack no public issue already states,
  stop, also when a public issue describes the behaviour without the
  attack. File or publish no issue, comment, test, decision, or pull
  request for it, and tell the user, who reports it as `SECURITY.md` says.
  When the request or the issue states the attack, run step 1 first, which
  publishes nothing, and tell the user which claims hold.
- **With work still owed, end a turn only on a tracked wait:** one where
  your harness wakes you when a check or a subagent finishes. Otherwise wait
  for it in the foreground and stay in the turn.
- **A silent reviewer has approved nothing.** A reviewer can fail, or
  finish, without its reply reaching you. When a reviewer from an earlier
  turn has not replied, read its status before you end another turn on it.
  Start a new one after you fix the cause of a failure.
- **A dispute goes to the user.** When two reviewers in a row raise the same
  point and you reject it, stop, and put both sides in the report.
- **Follow-ups.** File a separate issue only for a confirmed finding where you
  recommend a change. What you recommend leaving as it is goes in the
  report, as a decision for the user.

## Report

- The pull request link and head, the issue you closed or labelled, or the
  closed issue or pull request that already declined the request. When you
  stopped before any of these, the branch and commit that hold the work, if
  any.
- Each decision left to the user, with your recommendation, and the issues
  you filed or linked.
- The decision in a few lines, and what you could not verify. When it is the
  fix the issue proposes, say so, and name what you weighed against it. When
  you opened a pull request or commented on the issue, the evidence stays
  there. Otherwise it goes in the report.
- For each change a caller can see (an API, a parameter, an error, a
  behaviour): before and after as a code example of real use, compared with
  the latest release, and whether it is breaking.
- For each new API or method: its name, and why that name and that shape.
- The review: the verdict of each round, each finding with its outcome, and
  what changed after the last round.
