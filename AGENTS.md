<!--
SPDX-FileCopyrightText: (C) 2026 Gavin John
SPDX-License-Identifier: GPL-3.0-or-later
-->

# Working on Spicule

Read [CONTRIBUTING.md](CONTRIBUTING.md) for the platform, build, and CI rules.
The [regression and safety rules](CONTRIBUTING.md#regressions-and-safety-controls)
apply to fixes and diagnostic work throughout the repository.

- Delegate independent work units to separate subagents. Give each one a bounded
  scope, a clear deliverable, and a checkpoint with evidence and remaining work.
  Use isolated worktrees when agents edit in parallel.
- Use PandapipBot for authorized PR submissions and auto-merges. Verify the exact
  revision and relevant checks before advancing a PR.
