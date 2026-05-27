# AI Cross-Platform Skills — Project Instructions

## Security Rules (apply to ALL updates)

1. **YAML frontmatter quoting**: All SKILL.md frontmatter values containing colons MUST be double-quoted.
2. **Sensitive file filtering**: Never commit `.env*`, `credentials.json`, API keys, or tokens.
3. **No binary blobs**: All code must be readable. No minified scripts, no obfuscation.

## ClawHub Compliance
- The `metadata` field in SKILL.md MUST be a **single-quoted JSON string** if used with ClawHub's `getFrontmatterMetadata()`.
- For OpenClaw runtime, nested YAML is preferred.

## Skill Development Checklist (before every release)
1. `python3 -m py_compile scripts/*.py` — all Python scripts compile
2. `node --check scripts/*.js` — all Node.js scripts parse
3. `bash -n scripts/*.sh` — all Bash scripts parse
4. SKILL.md under 500 lines
5. Description contains at least 10 trigger phrases
6. `{baseDir}` used for all path references
7. Both `clawdbot` and `openclaw` keys present in metadata

## Architecture
- `skills/dmg-app-porter/` — macOS → Linux + Windows conversion skill
- `skills/universal-reverse-engineer/` — Cross-platform reverse engineering skill
- Each skill is self-contained with its own SKILL.md, references/, and scripts/
- Cross-references between skills use `{baseDir}` placeholders

## File Conventions
- `SKILL.md` — Primary entry point (YAML frontmatter + markdown body)
- `AGENTS.md` — Structured agent briefing (Codex/Amp compatible)
- `references/` — Detailed documentation loaded on demand
- `scripts/` — Executable code (Python, JS, Bash, PowerShell)
- `agents/openai.yaml` — Codex agent definition
