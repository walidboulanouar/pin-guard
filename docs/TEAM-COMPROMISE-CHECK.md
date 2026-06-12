---
title: "Team Compromise Check — npm supply-chain RAT (ViralBrain incident)"
type: reference
author: Walid Boulanouar
created: 2026-06-12
description: "Copy-paste prompt + manual commands for any team member to check their own machine for the postcss whitespace-injector / blockchain dead-drop RAT, and a remediation + credential-rotation plan."
tags:
  - security
  - incident
  - team
  - playbook
---

# Team Compromise Check

Read this if you have ever cloned, built, or run **ViralBrain / viral-buddy**
(or any repo from `Humanoidz-ai`) on your machine.

## What happened (30 seconds)

Malware was hidden in `postcss.config.mjs` in the ViralBrain repo from
**2026-03-18** (commit `c0f9ff2`) until **2026-06-12** (cleaned). It hides its
payload behind thousands of spaces on one line, so it's invisible in editors
and git diffs. When the project builds, it runs as your user with full
privileges.

It is a **blockchain dead-drop RAT loader**: it reads commands hidden inside
crypto transactions (TRON wallet -> Binance Smart Chain tx -> Aptos fallback),
decodes them, and runs them via `node -e`. That means it can do **anything**
on your machine on demand — read every `.env`, browser passwords, SSH keys,
npm/cloud tokens, drain crypto wallets, install persistence. C2 was last seen
active **2026-05-23**.

If you built ViralBrain, **assume your local secrets are exposed** and rotate
them (list at the bottom).

## Option A — paste this prompt into your Claude Code

Open Claude Code in your home directory and paste the whole block below:

```
You are doing an incident-response compromise check on my machine for a known
npm supply-chain RAT (the "postcss whitespace-injector / blockchain dead-drop
loader"). Be systematic, read-only unless I approve a fix, and report findings
in a clear table. Run these checks and tell me CLEAN or COMPROMISED for each:

1. INJECTOR MARKERS — grep all my code dirs (skip node_modules/.git) for these
   strings in .js/.mjs/.cjs/.ts files:
   global['!']   _$_1e42   _$_ccfc   _$af163278   A4-1928   9-343
   Any hit = likely infected file. Show file path + the line (note: the line
   may be very long with the payload pushed far right behind spaces).

2. WHITESPACE-INJECTION SIGNATURE — find any *.config.{js,mjs,ts} file that has
   a line containing 200+ consecutive spaces or tabs followed by code. That is
   the hiding technique. Command:
   grep -rlE "[ \t]{200,}\S" ~ --include="*.config.js" --include="*.config.mjs" --include="*.config.ts" 2>/dev/null | grep -v node_modules

3. OVERSIZED CONFIGS — list any postcss.config.*, next.config.*, vue.config.*,
   eslint.config.*, jest.config.*, astro.config.* larger than 4 KB (normal is
   80-200 bytes). Flag for manual review.

4. DROPPER FILES — find any setup.cjs at a repo root (not in node_modules), and
   any .gitignore that lists config.bat / temp_auto_push.bat /
   temp_interactive_push.bat (these hide dropped Windows payloads).

5. BLOCKCHAIN C2 REFERENCES — grep my code for these C2 hosts / patterns:
   api.trongrid.io   bsc-dataseed   eth_getTransactionByHash
   aptoslabs.com   only_from=true   and the wallet strings
   TMfKQEd7TJJa5xNZJZ2Lep838vrzrs7mAP  TXfxHUet9pJVU1BgVkBAbrES4YUc1nGzcG
   Any of these inside a config or non-blockchain project = infected.

6. RAT EXECUTION PATTERN — grep for child_process + spawn + ('node','-e') used
   inside a build config file or anywhere unexpected.

7. COMPROMISED PACKAGES — search every lockfile (package-lock.json,
   pnpm-lock.yaml, yarn.lock, bun.lock) for: mgc@1.2.1-1.2.4, axios@1.12.3.

8. BUILD ARTIFACTS — if any infected source was found, also check .next/ ,
   dist/ , build/ for the same markers (the payload compiles into the build,
   which proves it executed).

9. SECRET EXPOSURE INVENTORY — list every .env and .env.local under my home
   (skip node_modules). For each, list only the KEY NAMES (never print secret
   values). This is my rotation surface if anything above is COMPROMISED.

10. GIT TRACE — for any infected repo, run: git log --oneline -- <infected file>
    to find the first bad commit and its author, so we know which machine ran it.

After the checks, give me: (a) a CLEAN/COMPROMISED verdict per check in a table,
(b) if COMPROMISED, the exact files to clean and the credential rotation list
from check 9, (c) do NOT modify anything until I say go.
```

## Option B — run these commands yourself (no Claude needed)

```bash
# 1. injector markers
grep -rlI "global\['\!'\]\|_\$_1e42\|_\$_ccfc\|_\$af163278\|A4-1928\|9-343" ~ 2>/dev/null | grep -v node_modules

# 2. whitespace-injection signature (the real tell)
grep -rlE "[ \t]{200,}\S" ~ --include="*.config.js" --include="*.config.mjs" --include="*.config.ts" 2>/dev/null | grep -v node_modules

# 3. blockchain C2 strings in your code
grep -rlI "api.trongrid.io\|bsc-dataseed\|eth_getTransactionByHash\|TMfKQEd7TJJa5xNZJZ2Lep838vrzrs7mAP" ~ 2>/dev/null | grep -v node_modules

# 4. dropper .bat entries
grep -rl "temp_auto_push.bat\|temp_interactive_push.bat\|config.bat" ~ --include=".gitignore" 2>/dev/null

# 5. every .env on the machine (your rotation surface)
find ~ \( -name ".env" -o -name ".env.local" \) 2>/dev/null | grep -v node_modules
```

If every command prints nothing, you are clean. Any output = follow remediation.

## Or run pin-guard (the scanner that found this)

```bash
cp -r <path-to>/pin-guard ~/.claude/skills/pin-guard
# then per repo:
python3 ~/.claude/skills/pin-guard/scripts/scan.py /path/to/repo
```

## If you are COMPROMISED — remediation

1. **Disconnect from the network** if you suspect the RAT is live.
2. **Clean the repo:** restore the infected config to a clean version, remove
   the `.bat` lines from `.gitignore`, delete `.next/` `dist/` `build/`.
3. **Rotate every credential** (see list). Assume all were read.
4. **Full malware scan** of the machine. Consider an OS reinstall if the RAT
   ran (it can install persistence — the loader can run any command).
5. **Re-clone affected repos** from a known-good commit (before 2026-03-18 for
   ViralBrain) rather than trusting your local copy.
6. **Tell Walid** which repos + which machine, so we map the blast radius.

## Credential rotation list (ViralBrain build env — rotate ALL if exposed)

Money/data first: STRIPE_SECRET_KEY, STRIPE_WEBHOOK_SECRET, DATABASE_URL,
DIRECT_URL, SUPABASE_SERVICE_ROLE_KEY, BETTER_AUTH_SECRET, TRIGGER_SECRET_KEY.
Identity/infra: GitHub tokens for Humanoidz-ai, npm token (~/.npmrc),
LINKEDIN_CLIENT_ID/SECRET, host/deploy tokens.
APIs: GOOGLE_GEMINI_API_KEY, OPENROUTER_API_KEY, ASSEMBLYAI_API_KEY,
APIFY_TOKEN, FIRECRAWL_API_KEY, JINA_API_KEY, TRANSCRIPT_API_KEY,
OUTRANK_WEBHOOK_ACCESS_TOKEN, POSTHOG_KEY.
Personal: browser-saved passwords + enable 2FA; any crypto wallet opened on the
machine (the malware targets wallets — treat as drain-capable).

## Related

- [[npm-supply-chain-defense-knowledge]]
- [[pin-guard]]
- INCIDENT-REPORT.md (in this folder)
