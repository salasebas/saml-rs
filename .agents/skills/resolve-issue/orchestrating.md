# Resolving several at once

For an orchestrator that hands each issue or pull request to its own
subagent. Each subagent follows [SKILL.md](SKILL.md). This file is the
orchestrator's part.

## Before the first subagent

- **Fix the set.** List the issues or pull requests you take. Leave alone any
  that appear later, and any that another session is working on.
- **Size the wave.** Each subagent that builds writes about 10 GB to its own
  `target/`. Run `df -h` and start only as many as fit. Tell the user when
  the set does not fit.
- **Map the overlap.** List the files each one will touch
  (`gh pr view <number> --json files`). Subagents that share files can run
  together, because each works on its own branch. The overlap decides the
  merge order and who rebases.
- **Brief each subagent with:** its one issue or pull request; the path of
  this skill; what it may do (push its branch, close its own pull request or
  issue) and what it may not (merge, touch another branch); the reviewer; and
  the last line of its report,
  `PR <URL>, head <SHA>, checks and reviews <state>`.

## While they run

- **Keep a ledger:** each subagent, what it still owes, and the last evidence
  you saw (the pull request's head and state).
- **Account for all of them at every wake-up**, and not only for the one that
  woke you. For each subagent still open, compare the ledger with GitHub and
  with the status of its thread. Three states need you:
  - It stopped mid-task: its last message describes work still to do.
  - It failed.
  - It finished, and its notice never reached you.

  Resume a stopped or failed subagent in its own thread, with what changed
  since it stopped: where `main` is, and which siblings merged into files it
  touches.
- **Confirm that a resume will notify you.** When the harness returns no
  handle for the resumed run, nothing wakes you for it. Check that subagent
  yourself at each later wake-up, and before you tell the user you are
  waiting.
- **Check before you relay.** A subagent's report is a claim. Confirm the
  pull request's state and head yourself before you tell the user or merge.
- **Tell the user of each issue a subagent files**, with its recommendation.

## Merging, when the user asked you to merge

- Merge at the head the subagent reported:
  `gh pr merge <number> --squash --match-head-commit <sha>`, with the pull
  request title as the subject. Leave `--auto` out: this repository has no
  required checks, so it merges at once.
- After each merge, the open pull requests that share files with it conflict
  again. Send each one back to its subagent to rebase, and name the sentences
  that merge cleanly but go stale.
- Run one full `scripts/check` on `main` after the last merge.
