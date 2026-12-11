# RepoConnect architecture

RepoConnect (published as CodexPro) is a local MCP server: it gives a ChatGPT session coding tools for repos the owner explicitly allows, and nothing outside those roots. This page says which parts exist, what each one does and which may use which. It is the target; "Today" at the end says how far the code is from it. README.md says what the product is for.

## Parts

A part may use the parts below it in this table, never one above it. Use goes down only, with no circles: when a lower part must tell a higher one something, it returns the value.

| Part | Does | Only this part writes |
|---|---|---|
| **Doors** | The `codexpro` command, the MCP entry points (`stdio`, HTTP, the tool registry in `server.ts`), tunnel/deploy/release scripts and the docs site. Takes a request, calls one part below, shows the answer. No rules of its own. | nothing |
| **Delegation** | Hands a task to an external agent engine (Codex and other sessions), tracks and steers it, and closes out the disposable copies it made. | the delegation store (`~/.codexpro/delegation` by default) |
| **Running** | Runs commands and verification jobs in an allowed repo and owns the PTY sessions behind them. | the output of the runs and sessions it starts |
| **Git** | Reads history and diffs and, when called, commits, pushes, promotes and retires branches in an allowed repo. | the allowed repo's Git state, when a Git tool is called |
| **Files** | Reads, searches and analyses an allowed repo (text, symbols, references, impact), and builds its workspace/pro context and capability lists. | file contents in the allowed repo, when a write/apply tool is called |
| **Base** | Allowed roots, config and profiles, the path guard, redaction and the push/promote policies, shared analysis types, logging and diagnostics, the build stamp. Knows no repo work of its own. | profile/settings files under `~/.codexpro`, and the tool-call log when one is configured |

Two placements keep the order honest: `src/analysis/types.ts` (shared types, no behaviour) and the two policy shims `src/gitPushPolicy.ts` / `src/gitPromotePolicy.ts` (each re-exporting one plain policy script) sit in Base, because Base configures and the files above consume them. Everything else sits with the job its name says.

One real action walks down only: a ChatGPT tool call arrives over the tunnel at Doors (`http.ts`/`server.ts`), which asks Files to search, Files asks Base whether the path is inside an allowed root and redacts what comes back, and the answer returns up as a value. A delegated hand-off walks the same way: Doors → Delegation → Base, and Delegation alone writes its store.

## Rules

1. **Use goes down only.** A new import (or started program) from a part to one above it is refused by `aw structure check`; the remedy is to return the value, let the lower part write its own data, or move the function to the part that owns it.
2. **One writer.** Each kind of saved data has the one writing part named above. Others ask that part; they do not open its files.
3. **Small pieces.** At most 600 lines per product file and 80 per function; tests at most 1,000 lines per file, no function limit. Code over a limit may stay or shrink, never grow; new code gets the normal limit.
4. **A new part, a new file's part, or a new allowed use changes this page and `STRUCTURE.txt` together.** The reviewer sees that change as STRUCTURE CHANGED.

## What is left out

No hosted or multi-user mode, and no database: saved state is files under `~/.codexpro`. No transport beyond stdio/HTTP (and the tunnel that exposes HTTP), and no seventh part — a new job joins the part that owns the data it touches, and a new agent engine enters through Delegation's engine list, not a new part.

## Today (2026-12-11, integration 81d52c6)

Measured with `aw structure check` against the empty tree, so every line below is already over its limit or already upward; each may stay or shrink, and the guard refuses growth.

- About 129,000 lines of TypeScript/JavaScript/Python in 212 files (59 TypeScript files in `src/`, the rest mostly verification scripts under `scripts/`).
- 26 product files over 600 lines: `src/server.ts` 6,271; `scripts/codexpro.mjs` 5,808; `src/delegationTools.ts` 5,539; `src/delegationEngines.ts` 3,443; `src/http.ts` 2,843; `src/delegationStore.ts` 2,380; `src/gitCommit.ts` 2,288; `src/verificationOps.ts` 2,188; `src/gitDiffRange.ts` 1,488; `src/searchOps.ts` 1,384; `src/fsOps.ts` 1,177; `src/gitRetireRemoteBranch.ts` 1,161; `src/gitPushPreflight.ts` 1,158; `src/ptyRunManager.ts` 1,154; `src/delegationEvents.ts` 1,131; `src/sourceProjection.ts` 1,130; `src/disposableCloseout.ts` 1,047; `src/gitOps.ts` 872; `src/gitPromote.ts` 722; `src/gitHistoricalBlob.ts` 701; `src/ptyValidator.ts` 672; `src/analysis/index.ts` 672; `src/gitHistoryOps.ts` 666; `src/ptyTerminalSanitizer.ts` 655; `src/codexSessions.ts` 647; `scripts/git-push-policy.mjs` 629.
- 110 functions over 80 lines; the largest are `createCodexProServer` (`src/server.ts`) 2,983, `delegationToolDefs` (`src/delegationTools.ts`) 2,884, `createCodexProHttpApp` (`src/http.ts`) 1,068, `onboardingPage` (`src/http.ts`) 1,002, `main` (`scripts/codexpro.mjs`) 568, `PtyRunManager.execute` (`src/ptyRunManager.ts`) 473, `runRipgrep` (`src/searchOps.ts`) 428 and `searchWorkspaceStructured` (`src/analysis/index.ts`) 419. They may stay or shrink, never grow. · 17 test scripts over 1,000 lines, largest `scripts/smoke.mjs` 2,173.
- Existing upward uses (the only ones): `src/workspaceOps.ts` (Files) imports `src/gitOps.ts` (Git), and `src/proContext.ts` (Files) imports `src/gitOps.ts` (Git) — both to summarise Git status/diff for context. They may stay or shrink; they may not gain a second target.

## What goes

Nothing is deleted by the change that introduced this page. The oversized files and functions above and the two upward uses shrink when next touched — the guard refuses any growth, so touching one means splitting out one whole job to a new file (in its part, the same day) or removing lines. No behaviour changes with this page.
