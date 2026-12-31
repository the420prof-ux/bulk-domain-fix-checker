// Free open-source core: email-auth + AI-crawler/llms checks, capped at 25 domains/run.
// Hosted bulk version (1,000/run) is the paid Apify Actor.
import { checkDomain, normalizeDomain } from './checker.js';
import { checkAi } from './ai.js';

export function parseBulkText(text) {
  return String(text ?? '').split(/[\s,;]+/).map(s => s.trim()).filter(Boolean);
}

export function clampInput(input = {}) {
  const raw = [
    ...(Array.isArray(input.domains) ? input.domains : []),
    ...parseBulkText(input.domainsText),
    ...(input.domain ? [input.domain] : []),
  ];
  const normalized = raw.map(normalizeDomain);
  const domains = [...new Set(normalized.filter(Boolean))];
  const maxDomains = Math.min(Math.max(Number(input.maxDomains) || 25, 1), 25);
  return {
    domains: domains.slice(0, maxDomains), maxDomains,
    dkimSelectors: Array.isArray(input.dkimSelectors) ? input.dkimSelectors.slice(0, 20) : [],
    checkAi: input.checkAi !== false,
    invalidCount: normalized.filter(d => !d).length,
    duplicateCount: normalized.filter(Boolean).length - domains.length,
    truncatedCount: Math.max(0, domains.length - maxDomains),
  };
}

export async function checkOne(domain, { resolver, fetchFn, dkimSelectors = [], checkAi: doAi = true } = {}) {
  const email = await checkDomain(domain, { resolver, dkimSelectors });
  const ai = doAi ? await checkAi(domain, fetchFn ? { fetchFn } : {}) : null;
  const problems = [...email.problems, ...(ai?.problems ?? [])].sort((a, b) => a.priority - b.priority);
  return { ...email, ai, problems,
    combinedScore: ai ? Math.round((email.score + ai.aiScore) / 2) : email.score,
    combinedNote: 'Average of email-auth score and AI-crawler/llms score. Both are our rubric, not official standards.' };
}

export async function run({ input = {}, resolver, fetchFn, pushData, onRow } = {}) {
  const clean = clampInput(input);
  const rows = new Array(clean.domains.length);
  let i = 0;
  async function worker() {
    while (i < clean.domains.length) {
      const idx = i++;
      const row = await checkOne(clean.domains[idx], { resolver, fetchFn, dkimSelectors: clean.dkimSelectors, checkAi: clean.checkAi });
      rows[idx] = row;
      if (pushData) await pushData(row);
      if (onRow) await onRow(row);
    }
  }
  await Promise.all(Array.from({ length: Math.min(5, clean.domains.length) }, worker));
  return { input: clean, delivered: rows.length, rows };
}

