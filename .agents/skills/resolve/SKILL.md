---
name: resolve
description: Use when asked to resolve an issue of this repository, or to decide whether to build a feature or change a behaviour. Decides from the sources whether to change anything, then delivers a reviewed pull request or closes the issue with the evidence.
---

# Resolve

Take one issue to one of three ends: a reviewed pull request that is ready to
merge, a closed issue with the evidence for changing nothing, or an issue
labelled `upstream:bergshamra`. Each is a full result. The user merges.

For a request that has no issue, such as a feature to consider, search for
one as step 1 says. When none holds the request, file one that states it. The
next run finds the decision in that issue or in its pull request.

**Reviewer:** the model the user names, else the most capable model you can
start other than your own, or your own when you can start no other, at
`high` effort, as a fresh read-only subagent.

## Steps

1. **Check the issue from zero.** Read the issue and its comments, and the
   conformance record of each flow it touches. Search open and closed issues
   and pull requests for the same behaviour, by its domain terms and not by
   the issue's words. When an open pull request already addresses the issue,
   stop and report it. A closed issue that declined the same change is a
   decision. Reopen the question only with evidence that it did not weigh.

   Check each claim against the code and tests on the latest `main`, and
   against the sources in the order that `docs/standards-conformance.md`
   gives. Show each claim about current behaviour with a test or a command
   that you run on `main`, and keep its output. You may write this test
   before step 3. It is not the implementation, and it can become the
   regression test. A rule, a count, or a reason from an earlier release, a
   conformance record, or a pull request is a claim to check, not evidence.
   Where the text leaves the point open and the compared libraries decide it,
   follow each one's code to the line that decides the behaviour: how the
   object is built, and which handler the default configuration runs. Cite
   file, line, and version. Done when every claim is confirmed, refuted, or
   listed as not verified.
2. **Decide.** Choose one:
   - **Change:** the smallest change that fixes the root cause of a verified
     real case, in each flow that shares the rule: the other role, the other
     bindings, the other message types. First look for fixes the issue does
     not name: the dependency's API around the flaw, and how the compared
     libraries solve it. Compare the fix the issue proposes with at least
     one of them. A change that makes the crate refuse, or turn off by
     default, a feature that a Mandatory or Recommended requirement tells it
     to support must also meet both conditions of **Depart from a
     requirement** in `docs/standards-conformance.md`.
   - **No change:** no real case is verified, the case is not severe, or
     `bergshamra` or another dependency already handles it.
   - **Upstream:** the fix needs an XML-DSig, XML-Enc, or C14N behaviour
     that `bergshamra` lacks.

   A real case is one of these:
   - a Mandatory rule of a feature that the crate implements, which the
     crate does not meet;
   - a deployment or product that sends the input or needs the behaviour,
     shown by its own code, documentation, or a captured message;
   - a deployment profile whose text requires the behaviour;
   - an interoperability failure that a reproduction or a captured message
     shows;
   - an attack that a party other than the application can mount.

   A text about a product, rather than the product's own code,
   documentation, or messages, leaves the case not verified.

   This skill gives the direction that `AGENTS.md` asks for before a change
   breaks callers or changes a default. The level and the default of the
   change still come from `docs/standards-conformance.md`.

   Write the decision down outside the repository, and post it nowhere
   before step 4. It has these parts:
   - the current behaviour, with the run from step 1;
   - the decision, and the behaviour after it;
   - the clause that governs it and its level, or the lack of one;
   - the real case and its source;
   - what the primary reference does, and the count of designs where the
     text leaves the point open;
   - the fixes you weighed, and the strongest case against your choice;
   - what the change leaves out.

   Done when each part rests on evidence or is marked not verified.
3. **Get the reviewer's own decision** before you implement. Send it the
   issue, the code it touches, the runs and facts from step 1, and step 2 of
   this skill. Leave out your decision and the fixes you weighed. Ask for its
   decision in the same parts. Where its decision or fix differs from yours,
   send both with their evidence to a new reviewer and ask it to refute
   each. Done when the reviewer's decision matches yours, or you adopt the
   one that survives. When the new reviewer refutes both or neither, the
   user decides.
4. **Act on it.**
   - **No change:** close the issue with the decision as its comment, then go
     to step 6. When no real case is verified, the comment names the
     evidence that would reopen it.
   - **Upstream:** label the issue `upstream:bergshamra`, comment the
     decision, then go to step 6.
   - **Change:** implement it. Each new check, option, or helper names the
     real case it serves. A check also says why no earlier check in this
     crate or in a dependency already stops that case. Show each new test
     red without the change.

   Without the rights to close or label an issue, comment the decision and
   name in the report what the maintainer must do.
5. **Review and open the pull request.** Run the checks that
   `CONTRIBUTING.md` lists for the change. Have a reviewer review the diff,
   check each finding yourself, and repeat with a fresh reviewer until one
   approves the final diff. Search again for pull requests on the issue, and
   when one addresses it, stop and report it. Otherwise rebase onto the
   latest `main`, push, and open the pull request.
   Write its body last, from the final diff and the decision, with the
   evidence in the source order of `docs/standards-conformance.md`. Read the
   remote checks once, report their state, and leave the pull request open.
6. **Report.** See [Report](#report).

## While you work

- **A suspected vulnerability stays private.** When you find one that no
  public issue already describes, stop. Report it as `SECURITY.md` says,
  publish no issue, comment, test, decision, or pull request for it, and
  tell the user.
- **End a turn only on a tracked wait.** Before a turn ends with work still
  owed, name what will wake you: a background command the harness tracks, or
  a subagent's completion notice. With neither, run the check in the
  foreground and stay in the turn.
- **A silent reviewer has approved nothing.** A subagent can fail, or finish,
  without its notice reaching you. Before you say you are waiting on one,
  read its status once. Start a new one after fixing the cause of a failure.
- **A dispute goes to the user.** When two reviewers in a row raise the same
  point and you reject it, stop, and put both sides in the report.
- **Follow-ups.** File a separate issue only for a confirmed finding where you
  recommend a change. What you recommend leaving as it is goes in the
  report, as a decision for the user.

## Report

- The pull request link and head, or the issue you closed or labelled.
- Each decision left to the user, with your recommendation, and the issues
  you filed or linked.
- The decision in a few lines, and what you could not verify. When it is the
  fix the issue proposes, say so, and name what you weighed against it. The
  evidence stays in the pull request body or the closing comment.
- For each change a caller can see (an API, a parameter, an error, a
  behaviour): before and after as a code example of real use, compared with
  the latest release, and whether it is breaking.
- For each new API or method: its name, and why that name and that shape.
- The review: the verdict of each round, each finding with its outcome, and
  what changed after the last round.
