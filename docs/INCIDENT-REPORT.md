---
title: "ViralBrain npm supply-chain infection — incident report"
type: reference
author: Walid Boulanouar
created: 2026-06-12
description: "Postcss whitespace-injector malware found in ViralBrain production code, traced, cleaned, credential rotation pending."
tags:
  - security
  - incident
  - viralbrain
  - supply-chain
---

# ViralBrain Supply-Chain Infection — Incident Report

**Date found:** 2026-06-12
**Found by:** pin-guard scanner stress test (run against real repos)
**Severity:** HIGH — credential-stealing malware executed in production build
**Status:** Source cleaned. Credential rotation + team notification PENDING.

## What it was

A whitespace-injector + credential stealer hidden in `postcss.config.mjs`. The
visible line `export default config;` was padded with ~10,000 spaces, then
obfuscated payload. Same campaign Roald Larsen (Untaylored) warned about over
WhatsApp on 2026-06-11.

- Campaign marker: `global['!']='9-343'`
- Mechanism: rebuilds `require` + `Function` constructor from scrambled strings,
  so it executes with full Node privileges and evades static `require()` scans.
- Capability: NOT limited to `.env`. Runs as the user — can read any file the
  user account can (`.env`, `~/.aws`, `~/.npmrc`, `~/.ssh`, git credential store,
  browser profile files: saved passwords/cookies/sessions, crypto wallet vaults),
  make outbound network calls, and drop files (the `.bat` droppers).

## Timeline / attribution

- **First infected commit:** `c0f9ff2` "additional updates" — Mike
  <michael@humanoidz.ai>, 2026-03-18. Payload present in `postcss.config.mjs`
  from this commit onward.
- **Last clean commit:** `ec79516` — Mike, 2026-03-06.
- **Merge that carried it to main:** `a9499e1` "Merge pull request #14 from
  Humanoidz-ai/onboarding" — Binyamin Tamirat, 2026-05-15 (bundled with
  legitimate onboarding code: tone routes, components).
- **Confirmed executed:** compiled payload was present in `.next/build/chunks/`,
  meaning a build ran the malicious config.

Likely entry point: an unpinned `npx <pkg>@latest` / compromised npm package on
Mike's machine (matches the documented mgc / postcss-injector campaigns).

## Payload reverse-engineered (2026-06-12, static, no execution)

Decoded all obfuscation layers in Python (shuffle decoder + LZ decompressor +
nested string table). The stage-2 payload is NOT a simple `.env` stealer — it
is a **blockchain dead-drop RAT loader**:

1. Queries TRON wallet `TMfKQEd7TJJa5xNZJZ2Lep838vrzrs7mAP` for its latest
   outbound tx, reads the `data` field, **reverses the string** to obtain a
   Binance Smart Chain transaction hash.
2. Calls `eth_getTransactionByHash` on BSC (`bsc-dataseed.binance.org` /
   `bsc-rpc.publicnode.com`) for that tx, reads its `input`. Aptos
   (`fullnode.mainnet.aptoslabs.com`) is a fallback channel.
3. Hex-decodes the result into a command and executes it via
   `child_process.spawn('node', ['-e', cmd])` with stdio ignored (silent).

Implication: full remote code execution as the user, on demand, controlled via
crypto transactions that cannot be taken down. The exact commands lived in two
BSC txs (`0xbe0374...0811e`, `0x3f0e57...5dce3`) now pruned from public nodes.
The C2 wallet's last activity was **2026-05-23** (inside the infection window).
You cannot bound the damage from the code — assume full compromise of any
machine that built ViralBrain.

Forensic artifacts in this folder: `deobfuscated-layer2.js`,
`deobfuscated-readable.js`.

## What was cleaned (2026-06-12)

- `postcss.config.mjs` → restored to clean 81-byte version (no createRequire).
- `.gitignore` → removed `config.bat`, `temp_auto_push.bat`,
  `temp_interactive_push.bat`.
- `.next/` build output deleted.
- Forensic copies kept here: `postcss.config.mjs.INFECTED`, `gitignore.INFECTED`.
- pin-guard rescan: 0 IOC findings. Repo clean of markers.
- Blast radius check: grepped all of `~/Apps` — only ViralBrain affected.

## STILL TO DO (owner: Walid)

1. **Rotate every credential** ViralBrain's build/dev environments touched —
   assume exposed. See checklist below.
2. **Identify every machine** that built/deployed ViralBrain since 2026-03-18
   (esp. Mike's). Those machines need full AV scan + OS-level credential reset.
3. **Pause Mike's + Binyamin's git/npm access** until their machines are cleared.
4. **Check production**: is the live viralbrain.ai deployment built from an
   infected commit? If yes, redeploy from the cleaned tree.
5. Commit the cleanup via GitButler.

## Credential rotation checklist

- [ ] Stripe (rotate secret keys `sk_live_*`, restricted keys, webhook secrets)
- [ ] Supabase (service_role key, anon key, DB password, JWT secret)
- [ ] All LLM API keys (OpenAI, Anthropic, Google) used by ViralBrain
- [ ] GitHub tokens / deploy keys / OAuth apps for the Humanoidz-ai org
- [ ] npm tokens (`~/.npmrc`)
- [ ] Vercel/host deployment tokens + any env vars stored there
- [ ] Unipile / LinkedIn API keys (ViralBrain posts to LinkedIn)
- [ ] Any OAuth client secrets in `.env`
- [ ] Browser-stored passwords on affected machines (change + enable 2FA)
- [ ] Crypto wallet keys IF any wallet was ever opened on an affected machine

## Prevention going forward

- Install `pin-guard` skill in ViralBrain + all repos (`.claude/skills/pin-guard`).
- Pin every dependency to exact versions; never `npx pkg@latest`.
- Install Sage (runtime tool-call interception) in every Claude Code env.
- Pre-install gate: `verify.py <pkg>` before adding any new dependency.

## Related

- [[project_viralbrain_antislop]]
- [[reference_outreach_system]]
