# Bulk Domain Fix Checker

Check a list of domains for the three things agencies now audit together —
**email authentication (SPF / DKIM / DMARC)**, **AI-crawler policy
(robots.txt)**, and **llms.txt** — and get prioritized problems (P1 first)
with **ready-to-paste fixes**, not just a score.

Public DNS and two public files (`/robots.txt`, `/llms.txt`) only. No mail
sent, no crawling, no DNS changed, no account, no dependencies.

## Quick start

Requires Node.js 20+.

```bash
git clone <this-repo>
cd bulk-domain-fix-checker
node src/cli.js example.com client.ca
node src/cli.js --json example.com > report.json
npm test
```

Free CLI cap: **25 domains per run**. That covers a client, a prospect list
sample, or your own portfolio.

## Need the whole client list in one run?

The hosted version runs **up to 1,000 domains per run** with no install,
paste-a-list input, and dataset export (JSON/CSV) for spreadsheets and
automation:

**[Bulk Domain Fix Checker on Apify](https://apify.com/the_420_professor/bulk-domain-fix-checker) — US$5.00 per 1,000 domains**

Same checks, same fixes. You are paying for scale and hosting, not for a
different answer.

## What it checks

- **SPF** — missing/multiple records (merged fix), `+all`/`?all`, deprecated
  `ptr`, invalid terms, recursive DNS-lookup count vs the RFC 7208 limit of
  10, void lookups, include loops.
- **DMARC** — missing/multiple, policy, explicit subdomain policy `sp=`
  (including weak `sp=none` under an enforcing `p=`), `pct`, `rua`, external
  report-address authorization, staged monitor → quarantine → reject records.
- **DKIM** — 42 common selectors plus yours; revoked keys, `t=y`, estimated
  key size, wildcard-DNS detection. DNS cannot list selectors: "not found"
  means not found on checked selectors, never proof DKIM is off.
- **AI crawlers (robots.txt)** — 15 named crawlers split into AI-search
  (OAI-SearchBot, ChatGPT-User, Claude-SearchBot, Claude-User, PerplexityBot,
  Perplexity-User: blocking = P1, it removes the site from AI answers) and
  training (GPTBot, ClaudeBot, CCBot, Google-Extended, Applebot-Extended,
  meta-externalagent, Bytespider, cohere-ai, Amazonbot: blocking is a
  legitimate choice, flagged, not scored). RFC 9309 longest-match parsing.
- **llms.txt** — presence, H1, summary blockquote, link count, sections.
  Honest note in every row: llms.txt is a community proposal, not a standard.

## Output

One row per domain: `domain, combinedScore, score/grade (email), provider,
mx, spf, dkim, dmarc, ai{aiScore, crawlers[15], blockedSearch,
blockedTraining, llms, aiFixes}, problems[{priority,code,detail,fix}],
correctedRecords{spf,dmarc,dmarcStages,dkim,subdomainPolicy}` — fixes marked
`readyToPaste` only when safe as written.

Emails and URLs are reduced to domains, duplicates removed, invalid entries
counted and skipped.

## Limits, honestly

Scores are our published rubric, not official standards. This reads
DNS/robots posture only: no inbox-placement, reputation, or ranking
measurement. Confirm your real senders in DMARC aggregate reports before
tightening policy.

## License

MIT. Use it, fork it, ship it in your own tooling. If it saves you a client
call, a star helps other people find it.
