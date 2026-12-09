---
name: resolve
description: Use when asked to resolve an issue of this repository, or to decide whether to build a feature or change a behaviour. Decides from the sources whether to change anything, then delivers a reviewed pull request or closes the issue with the evidence.
---

# Resolve

Take one issue to one of three ends: a reviewed pull request that is ready to
merge, a closed issue with the evidence for changing nothing, or an issue
labelled `upstream:bergshamra`. Each is a full result. The user merges.

For a request that has no issue, such as a feature to consider, first file an
issue that states the request. The next run finds the decision in that issue
or in its pull request.

**Reviewer:** the model the user names, else the most capable model you can
start other than your own, at `high` effort, as a fresh read-only subagent.
One at a time.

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
   that fails on `main`. That run is evidence, not the change, and its test
   can become the regression test. A rule, a count, or a reason from an
   earlier release, a conformance record, or a pull request is a claim to
   check, not evidence. Where the text leaves the point open and the compared
   libraries decide it, follow each one's code to the line that decides the
   behaviour: how the object is built, and which handler the default
   configuration runs. Cite file, line, and version. Done when every claim is
   confirmed, refuted, or listed as not verified.
2. **Decide.** Choose one:
   - **Change:** the smallest change that fixes the root cause of a real
     case, in each flow that shares the rule: the other role, the other
     bindings, the other message types. First look for fixes the issue does
     not name: the dependency's API around the flaw, and how the compared
     libraries solve it. Compare the fix the issue proposes with at least
     one of them. This skill authorizes a change that breaks callers or
     changes a default.
   - **No change:** the case does not occur, is not severe, or `bergshamra`
     or another dependency already handles it.
   - **Upstream:** the fix needs an XML-DSig, XML-Enc, or C14N behaviour
     that `bergshamra` lacks.

   A real case is a deployment or product that you can name, a deployment
   profile whose text requires the behaviour, an interoperability failure
   that the issue reports, or an attack that an untrusted sender can mount.
   A case that only secondary sources describe is not verified.

   Write the decision down with these parts:
   - the current behaviour, with the failing run from step 1;
   - the decision, and the behaviour after it;
   - the clause that governs it and its level, or the lack of one;
   - the real case and its source;
   - what the primary reference does, and the count of designs where the
     text leaves the point open;
   - the fixes you weighed, and the strongest case for the other choice;
   - what the change leaves out.

   Done when each part rests on evidence or is marked not verified.
3. **Get the reviewer's own decision** before you implement. Send it the
   issue, the code it touches, and step 2 of this skill, without your
   decision, and ask for its decision in the same parts. Where its decision
   or fix differs from yours, send both with their evidence to a new
   reviewer and ask it to refute each. Done when the reviewer's decision
   matches yours, or you adopt the one that survives.
4. **Act on it.**
   - **No change:** close the issue with the decision as its comment, then go
     to step 6.
   - **Upstream:** label the issue `upstream:bergshamra`, comment the
     decision, then go to step 6.
   - **Change:** implement it. Each new check, option, or helper names the
     real case it serves. A check also says why no earlier check in this
     crate or in a dependency already stops that case. Show each new test
     red without the change.
5. **Review and open the pull request.** Run the checks that
   `CONTRIBUTING.md` lists for the change. Have a reviewer review the diff,
   check each finding yourself, and repeat with a fresh reviewer until one
   approves the final diff. Search again for a pull request on the issue,
   rebase onto the latest `main`, push, and open the pull request. Write its
   body last, from the final diff and the decision, with the evidence in the
   order of step 1. Read the remote checks once, and leave the pull request
   open.
6. **Report.** See [Report](#report).

## While you work

- **End a turn only on a tracked wait.** Before a turn ends with work still
  owed, name what will wake you: a background command the harness tracks, or
  a subagent's completion notice. With neither, run the check in the
  foreground and stay in the turn.
- **A silent reviewer has approved nothing.** A subagent can fail, or finish,
  without its notice reaching you. Before you say you are waiting on one,
  read its status once. Start a new one after fixing the cause of a failure.
- **A dispute goes to the user.** When you and a reviewer still disagree on a
  point after two replies, stop, and put both sides in the report.
- **Follow-ups.** File a separate issue only for a confirmed finding where you
  recommend a change. Report a suspected vulnerability as `SECURITY.md` says,
  never in a public issue. What you recommend leaving as it is goes in the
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
