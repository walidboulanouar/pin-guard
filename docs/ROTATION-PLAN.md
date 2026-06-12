---
title: "Credential Rotation Plan — ViralBrain incident"
type: reference
author: Walid Boulanouar
created: 2026-06-12
description: "Tiered credential rotation plan after the ViralBrain RAT. Exact keys, grouped by exposure confidence and priority."
tags:
  - security
  - incident
  - rotation
---

# Credential Rotation Plan

The RAT ran on any machine that built ViralBrain (a `.next` build existed on
Walid's Mac -> it ran here). A RAT loader has unbounded access, so the correct
scope is "everything readable on the affected machine." That is **296 unique
secret keys across 65 .env files**. You do not rotate all 296 in one sitting —
work the tiers below by blast radius.

## TIER 0 — ViralBrain's own keys (CERTAIN exposure, rotate first)

These were loaded directly into the build environment the malware ran in.

| Key | Where to rotate |
|---|---|
| STRIPE_SECRET_KEY, STRIPE_WEBHOOK_SECRET | Stripe dashboard -> API keys + webhooks |
| DATABASE_URL, DIRECT_URL | Postgres/Supabase -> reset DB password |
| SUPABASE_SERVICE_ROLE_KEY | Supabase -> rotate (bypasses all RLS — top value) |
| BETTER_AUTH_SECRET | regenerate (signs user sessions; leak = forged logins) |
| TRIGGER_SECRET_KEY | Trigger.dev |
| LINKEDIN_CLIENT_ID, LINKEDIN_CLIENT_SECRET | LinkedIn developer app |
| GOOGLE_GEMINI_API_KEY, OPENROUTER_API_KEY, ASSEMBLYAI_API_KEY | each provider |
| APIFY_TOKEN, FIRECRAWL_API_KEY, JINA_API_KEY, TRANSCRIPT_API_KEY | each provider |
| OUTRANK_WEBHOOK_ACCESS_TOKEN, POSTHOG_KEY | each |
| npm `_authToken` in ~/.npmrc | `npm token revoke` + re-login |
| GitHub tokens / deploy keys for `Humanoidz-ai` | GitHub settings |

## TIER 1 — highest-value keys anywhere on the machine (rotate next)

Money, database, and auth secrets across ALL projects — these cause the most
damage if used. Rotate even if the project is unrelated to ViralBrain.

**Payments (Stripe — multiple projects):**
STRIPE_SECRET_KEY, STRIPE_SECRET_KEY_TEST, STRIPE_TEST_MODE_SECRET_KEY,
STRIPE_WEBHOOK_SECRET, STRIPE_WEBHOOK_ACCOUNT_KEY, STRIPE_WEBHOOK_CONNECT_KEY,
STRIPE_WEBHOOK_ACCOUNT_TEST_MODE_KEY

**Database / cache:**
DATABASE_URL, DATABASE_URL_SSL, DIRECT_DATABASE_URL, DIRECT_DATABASE_URL_SSL,
DIRECT_URL, DB_URL, DB_SERVICE_KEY, REDIS_URL, UPSTASH_REDIS_REST_TOKEN

**Supabase (all instances):**
SUPABASE_SERVICE_ROLE_KEY, SUPABASE_KEY, SUPABASE_ACCESS_TOKEN,
SUPABASE_AUTH_EXTERNAL_GITHUB_SECRET, SUPABASE_ANON_KEY,
VITE_SUPABASE_PUBLISHABLE_KEY

**Auth / sessions / webhooks:**
BETTER_AUTH_SECRET, NEXTAUTH_SECRET, ADMIN_SESSION_SECRET, API_SECRET_KEY,
CLERK_SECRET_KEY, CLERK_WEBHOOK_SECRET (+ all CLERK_WEBHOOK_*_API_KEY),
CRON_SECRET, FLAGS_SECRET, GOOGLE_CLIENT_SECRET, KNOCK_SECRET_API_KEY,
LIVEBLOCKS_SECRET, METABASE_SECRET_KEY, SHOPIFY_API_SECRET, STREAM_API_SECRET,
SVIX_SECRET_KEY, TRIGGER_SECRET_KEY, TWILIO_AUTH_TOKEN, UPLOADTHING_SECRET

## TIER 2 — AI / data API keys (cheap to rotate, do in a batch)

ANTHROPIC_API_KEY, OPENAI_API_KEY, GEMINI_API_KEY, GOOGLE_AI_API_KEY,
GOOGLE_GEMINI_API_KEY, OPENROUTER_API_KEY, PERPLEXITY_API_KEY,
REPLICATE_API_TOKEN, ASSEMBLYAI_API_KEY, GOOGLE_STORAGE_PRIVATE_KEY,
EXA_API_KEY, FIRECRAWL_API_KEY, JINA_API_KEY, SERPER_API_KEY, APIFY_TOKEN,
TRANSCRIPT_API_KEY

## TIER 3 — personal / machine-level

- Browser-saved passwords (Chrome/Brave/Arc) -> change + enable 2FA everywhere
- SSH keys in ~/.ssh -> regenerate, update on GitHub/servers
- ~/.aws/credentials if present
- Any crypto wallet ever opened on the machine -> move funds to a fresh wallet
  from a clean device (the malware targets wallets)

## How to rotate efficiently

1. Do Tier 0 today (ViralBrain is live + has paying customers via Stripe).
2. Tier 1 over the next 24-48h — money, DB, auth first.
3. Tier 2 in a batch (revoke + regenerate, update each project's env + host).
4. After rotating, update the env vars in your hosting provider too (Vercel etc.
   keeps its own copy) and redeploy.
5. Going forward: move secrets to a manager (Doppler / Vault / Vercel env) and
   stop committing .env to disk where a build can read them all at once.

## People involved (ViralBrain / Humanoidz-ai)

| Person | Email | Role in incident |
|---|---|---|
| **Mike** | michael@humanoidz.ai | **Patient zero** — first introduced the payload in commit `c0f9ff2` (2026-03-18). His machine likely ran the compromised npm package. Priority forensic target. |
| **Binyamin Tamirat** | biny01amin@gmail.com / biny001 | Merged the infection to main via PR #14 (`a9499e1`, 2026-05-15). |
| nathanim1919 | nathanim2tadele@gmail.com | Top contributor (427); authored the ORIGINAL clean postcss config. Not the source, but built the repo — check his machine. |
| Walid | walide726@gmail.com | Repo owner; built locally (this machine) -> exposed. |
| Freab Mesfin | freab@humanoidz.ai | Contributor — check machine if built. |
| adel dahani / ayautomate-adel | dahani9091@gmail.com / adel@ayautomate.com | Contributor — check machine. |
| bm-197 | bisratmaru111@gmail.com | Minor contributor. |

Everyone who cloned + built ViralBrain after 2026-03-18 must run the team
compromise check ([[TEAM-COMPROMISE-CHECK]]). Mike's machine first.

## Related

- [[npm-supply-chain-defense-knowledge]]
- INCIDENT-REPORT.md
- TEAM-COMPROMISE-CHECK.md
