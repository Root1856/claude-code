# Security Assessment — `claude-code` repository

**Engagement:** Authorized white-box penetration test / source audit of the repository at `root1856/claude-code`
**Date:** 2026-05-28
**Method:** Manual line-by-line review of all runnable code, corroborated by three independent deep-read sub-audits
**Scope:** This repository only (docs, plugins, examples, scripts, CI). The closed-source Claude Code CLI binary is **not** in this repo and was not in scope.

---

## Verdict

> **No clean, in-scope, exploitable true-positive vulnerabilities were found.**

After an exhaustive review I was unable to construct a single concrete, working exploit (command/argument injection, path traversal, RCE, SSRF, credential exfiltration, deserialization, or CI script injection) that holds up under a realistic threat model. The repository is security-hardened: the classic sinks are consistently and correctly mitigated.

This report deliberately files **zero** "Vuln-N" entries, because none of the candidates survive honest validation. Per the program rules — *"False-positive and/or theoretical reports from automated scanners or written by AI will be closed as 'Not Applicable'"* — submitting any of the items below as a vulnerability would be counter-productive. Instead, Section 3 documents real-but-not-bounty-eligible **hardening observations**, each labeled with the precise reason it is out of scope, so you can decide whether to raise any as low-severity/documentation suggestions (the program awards documentation-risk reports at its discretion).

---

## 1. Threat model considered

| Attacker capability | Realistic? | Result |
|---|---|---|
| Malicious repo the victim clones & opens in Claude Code (controls all repo files incl. `.claude/*`) | Yes | No code-execution path found via any plugin/hook |
| External user opening issues / comments / PRs that CI processes | Yes | No CI script injection; attacker text never reaches a shell/eval/write sink |
| Attacker-controlled git diff / branch / path content fed to the security-review hooks | Yes | All git calls argv-list + `--`-guarded + hex-constrained SHAs |
| Attacker influencing where the Anthropic API key is sent | No | Credentials read from `os.environ` only; repo content cannot set env vars |

---

## 2. Defenses verified (why each attack class fails)

**2.1 CI / GitHub Actions script injection — mitigated.**
A repo-wide grep for untrusted template expressions interpolated into shell (`run:.*${{`) returns **zero** matches across all 13 workflows. Every attacker-controlled value (`issue.title`, `issue.body`, `comment.body`, `user.login`, label names) is passed through an `env:` block and consumed as `"$VAR"` or via `process.env` — the documented-safe pattern. Bash does not re-evaluate the *contents* of an expanded variable, so `$(...)`/backticks in an issue title are inert.
- `log-issue-events.yml`, `issue-opened-dispatch.yml`, `claude-dedupe-issues.yml`, `claude-issue-triage.yml`: untrusted fields only ever land in `env:` vars or numeric IDs.
- `claude.yml`: event fields used only inside `if: contains(...)` conditions.
- No workflow uses `pull_request_target` or checks out an untrusted PR head with secrets in scope.

**2.2 The `scripts/*.sh` and `*.ts` CI tooling — validated.**
- `gh.sh` is an allowlist wrapper: only `issue view|list`, `search issues`, `label list`; flag allowlist; `issue view` requires `^[0-9]+$`; search rejects `repo:`/`org:`/`user:` qualifiers.
- `comment-on-duplicates.sh` / `edit-issue-labels.sh`: issue numbers regex-checked `^[0-9]+$`; labels filtered against the repo's real label set (`grep -qxF`); bodies built with literals; `gh ... --body "$BODY"` (no shell re-entry).
- `auto-close-duplicates.ts` / `sweep.ts` / `lifecycle-comment.ts` / `backfill-*.ts`: only sink is `fetch()` to a **constant** `https://api.github.com` prefix; attacker issue/comment text is used solely in `console.log` and boolean `.includes()` filters; write-back bodies are static; auto-close requires a `user.type === "Bot"` comment a normal attacker cannot forge.

**2.3 Plugin hooks running on the user's machine — no execution sink.**
- **security-guidance** (largest surface): every `git` call uses an argv **list** (no `shell=True` anywhere); `GIT_CMD` even sets `core.hooksPath=/dev/null`. The only attacker-influenced argv values are hex-constrained SHAs (cannot start with `-` → no flag-smuggling) and file paths placed **after `--`** by `_diff_pathspec` (which drops `..`/absolute escapes). Temp index uses `mkstemp` (O_EXCL, 0600). The agentic SDK spawn resolves the inner CLI by **absolute-path probe only** (avoids `./claude.exe` hijack), passes `setting_sources=[]` (a cloned repo's `.claude/settings.json` is **not** loaded), neutralizes `GIT_SSH_COMMAND`/`GIT_EXTERNAL_DIFF`/`GIT_CONFIG_GLOBAL`, and never enables bypass-permissions.
- **hookify**: reads `.claude/hookify.*.local.md`, builds dataclasses, and only ever **emits** warning/decision JSON — it never executes tool input, prompts, or transcript content. No `eval`/`exec`/`subprocess`/`pickle`/`yaml.load`.
- **ralph-wiggum**: numeric fields regex-validated; prompt fed back via `jq -n --arg` (no injection).
- **output-style** session hooks: emit static JSON from a single-quoted heredoc (no interpolation).

**2.4 Deserialization / dynamic code — safe.**
Repo-supplied config (`security-patterns.{yaml,json}`) is parsed with `json.loads` / `yaml.safe_load` (never unsafe `yaml.load`) and used only as regex/substring rules; user regexes are screened by a ReDoS-structure heuristic and run via `re.search` (no code execution). No `eval`/`exec`/`pickle`/`__import__` of attacker paths exists in executable code (all such tokens live inside warning/prompt **strings**).

**2.5 Credentials / SSRF — no path.**
`ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN`, `ANTHROPIC_BASE_URL` are read from `os.environ` only. No hook writes those from repo content, and the extensibility config files cannot set environment variables — so attacker-controlled repo content cannot redirect where the key is sent.

**2.6 State / log file handling — safe.**
Session-id filename components are sanitized (`re.sub(r"[^A-Za-z0-9._-]", "_")[:128]`); sentinels under `.git/` sanitize to `[A-Za-z0-9_-]` (so `..` is impossible); debug log is `~/.claude/security/log.txt` (explicitly chosen over world-writable `/tmp`), created `O_CREAT|O_APPEND, 0o600` in a `0o700` dir. No predictable-temp/symlink TOCTOU.

**2.7 MDM / managed policy templates — strengthen posture.**
All macOS (`.plist`/`.mobileconfig`), Windows (`.admx`/`.adml`), `managed-settings.json`, and `Set-ClaudeCodePolicy.ps1` outputs set exactly `permissions.disableBypassPermissionsMode = "disable"` — they *disable* the dangerous bypass mode, write to admin-only locations, and use `Forced`/`System` scope. The PowerShell uses a static single-quoted here-string + `Join-Path` + `[IO.File]::WriteAllText` (no `Invoke-Expression`/`&`/shell).

---

## 3. Hardening observations (real, but **NOT** bounty-eligible findings)

These are honest weaknesses worth noting for defense-in-depth. **None is an exploitable vulnerability**, and each is explicitly out of scope or non-impactful — listed so the engagement is transparent, not as findings to submit.

### Observation A — Devcontainer firewall allows unrestricted outbound DNS and SSH
- **File:** `.devcontainer/init-firewall.sh:29` (`--dport 53 -j ACCEPT`), `:33` (`--dport 22 -j ACCEPT`)
- **What:** The egress allowlist permits UDP/53 and TCP/22 to *any* host, leaving DNS-tunneling and SSH-to-arbitrary-host exfiltration channels open despite the default-DROP policy.
- **Why NOT a bounty finding:** It is the user's own opt-in defense-in-depth container config; exploiting it requires an *already-compromised* in-container process (it is an exfil channel, not an entry point); it is the documented behavior of this class of allowlist firewall; and it falls under "general security best practices without a working PoC" — explicitly out of scope. Verification only checks HTTP(S) egress, not DNS/SSH.
- **Hardening:** restrict UDP/53 to the resolver IP(s) actually in use; drop or allowlist outbound 22.

### Observation B — Example validator hooks are trivially bypassable
- **Files:** `plugins/plugin-dev/skills/hook-development/examples/validate-bash.sh`, `validate-write.sh`
- **What:** `validate-bash.sh` approves anything matching `^(ls|pwd|echo|date|whoami)` *before* the `> /dev/` check (so `echo x > /dev/sda` is allowed), and its `rm -rf` substring check misses `rm -r -f` / `rm --recursive`. `validate-write.sh` uses a crude `*".."*` substring and case-sensitive prefix checks.
- **Why NOT a bounty finding:** These files are explicitly **teaching examples** inside a skill that documents *how to write hooks* ("This script demonstrates … patterns"). They are not shipped as a production security control, nobody's machine is protected by them by default, and the user installing them owns the trust decision. At most this is a documentation-clarity suggestion (the program awards doc-risk reports at discretion, ~$100).
- **Hardening:** add a comment that these are illustrative and not bypass-proof; or strengthen them (anchor patterns, normalize before matching).

### Observation C — `.claude/` config is repo-controlled → prompt-injection surface (no RCE)
- **What:** `.gitignore` ignores only `.DS_Store`, and the optional plugins consume project-local `.claude/*` files (`hookify.*.local.md`, `security-patterns.*`, `claude-security-guidance.md`, `ralph-loop.local.md`). A malicious cloned repo could ship these.
- **Why NOT a bounty finding:** The impact ceiling is (a) **prompt injection** into the model — explicitly out of scope ("model content and responses … out of scope; email modelbugbounty@…"), and the guidance file is deliberately wrapped in an additive-only `<project-security-guidance>` block that instructs the model not to suppress findings; or (b) a **self-DoS** via a ReDoS regex — out of scope, and already screened by `_has_redos_structure` + git timeouts. There is **no code-execution path**, and it requires a non-default plugin to be installed. (Note: this attack does not even depend on *this* repo's `.gitignore` — a malicious author would simply not ignore the files.)

### Observation D — `log-issue-events.yml` builds JSON by string concatenation
- **File:** `.github/workflows/log-issue-events.yml:34`
- **What:** The Statsig payload is assembled by hand; `$ISSUE_TITLE` is escaped for `"` via `sed` but **not** for backslash, so a title ending in `\` produces malformed JSON.
- **Why NOT a bounty finding:** Not exploitable — the value is safely confined to the `-d` argument (adjacent-quoted, env-var sourced, so no shell or argument injection), the API key lives in a header (not the body, so JSON injection can't leak it), and the worst outcome is the telemetry event being rejected (a logging robustness bug / mild self-DoS). Out of scope.
- **Hardening:** build the body with `jq -n --arg title "$ISSUE_TITLE"` (as the sibling step in `claude-dedupe-issues.yml` already does).

### Observation E — `test-hook.sh` unquoted interpolation (quoting smell)
- **File:** `plugins/plugin-dev/skills/hook-development/scripts/test-hook.sh:~190`
- **What:** `bash -c "cat '$TEST_INPUT' | $HOOK_SCRIPT"` interpolates the hook-script path unquoted.
- **Why NOT a bounty finding:** `$HOOK_SCRIPT` is a path the operator passes to this dev test harness themselves — no trust boundary is crossed and no attacker-controlled data reaches it. A quoting smell, not an injection.

---

## 4. Files reviewed

All 13 `.github/workflows/*.yml`; `scripts/{gh,comment-on-duplicates,edit-issue-labels}.sh`; `scripts/{auto-close-duplicates,sweep,issue-lifecycle,lifecycle-comment,backfill-duplicate-comments}.ts`; `.devcontainer/{init-firewall.sh,Dockerfile,devcontainer.json}`; `plugins/security-guidance/hooks/{security_reminder_hook,llm,gitutil,session_state,extensibility,ensure_agent_sdk,patterns,review_api,diffstate,_base}.py` + `sg-python.sh` + `hooks.json`; `plugins/hookify/{core,hooks,matchers,utils}/*.py`; `plugins/ralph-wiggum/{hooks/stop-hook.sh,scripts/setup-ralph-loop.sh}`; `plugins/{explanatory,learning}-output-style/hooks-handlers/session-start.sh`; `plugins/plugin-dev/skills/**/scripts/*.sh` and `examples/*.sh`; `Script/run_devcontainer_claude_code.ps1`; `examples/mdm/**` (plist, mobileconfig, admx/adml, PowerShell); `examples/hooks/bash_command_validator_example.py`; `examples/settings/*.json`; `.claude/commands/*.md`; `.claude-plugin/marketplace.json`.

## 5. Recommendation

Do not submit any item above to the bug bounty as a vulnerability — they would be closed as *Not Applicable*. If you want value from this engagement, the strongest candidates for a **non-vulnerability** contribution are Observation A (firewall egress hardening) and Observation B/D (documentation/robustness), which could be raised as hardening PRs or — per program rules — a documentation-risk note.
