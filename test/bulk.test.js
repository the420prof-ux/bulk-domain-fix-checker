import test from 'node:test';
import assert from 'node:assert/strict';
import { parseRobots, robotsVerdict, parseLlms, checkAi } from '../src/ai.js';
import { clampInput, parseBulkText, run } from '../src/core.js';

test('robots: specific group beats *, longest match wins, Allow wins ties', () => {
  const r = parseRobots('User-agent: *\nDisallow: /\n\nUser-agent: OAI-SearchBot\nAllow: /\nDisallow: /private/\n\nSitemap: https://x.ca/sitemap.xml\n');
  assert.equal(robotsVerdict(r, 'OAI-SearchBot').allowed, true);
  assert.equal(robotsVerdict(r, 'OAI-SearchBot', '/private/page').allowed, false);
  assert.equal(robotsVerdict(r, 'GPTBot').allowed, false);
  assert.deepEqual(r.sitemaps, ['https://x.ca/sitemap.xml']);
});

test('llms parse: h1, summary, links, sections', () => {
  const l = parseLlms('# Acme\n\n> Plumbers in Regina.\n\n## Key pages\n- [Home](https://acme.ca/): home\n');
  assert.equal(l.h1, 'Acme'); assert.equal(l.hasSummaryBlockquote, true);
  assert.equal(l.linkCount, 1); assert.deepEqual(l.sections, ['Key pages']);
});

test('checkAi: blocked search = P1, blocked training flagged not scored, missing llms = P2', async () => {
  const fetchFn = async (url) => url.endsWith('/robots.txt')
    ? { status: 200, contentType: 'text/plain', text: 'User-agent: PerplexityBot\nDisallow: /\nUser-agent: GPTBot\nDisallow: /\nSitemap: https://x.ca/sitemap.xml\n' }
    : { status: 404, contentType: 'text/plain', text: 'not found' };
  const ai = await checkAi('x.ca', { fetchFn });
  assert.deepEqual(ai.blockedSearch, ['PerplexityBot']);
  assert.deepEqual(ai.blockedTraining, ['GPTBot']);
  assert.ok(ai.problems.some(p => p.code === 'AI_SEARCH_CRAWLERS_BLOCKED' && p.priority === 1));
  assert.ok(ai.problems.some(p => p.code === 'LLMS_TXT_MISSING'));
  assert.equal(ai.aiScore, 100 - 35 - 15);
  assert.match(ai.aiFixes.robotsAllowSearchBlock, /User-agent: OAI-SearchBot/);
});

test('checkAi: HTML soft-404 robots/llms treated as missing', async () => {
  const fetchFn = async () => ({ status: 200, contentType: 'text/html', text: '<!doctype html><html></html>' });
  const ai = await checkAi('x.ca', { fetchFn });
  assert.equal(ai.hasRobots, false); assert.equal(ai.llms.present, false);
});

test('bulk input: text parsing, dedupe, invalid + truncation counted, cap enforced', () => {
  assert.deepEqual(parseBulkText('a.ca, b.ca\nc.ca;d.ca'), ['a.ca', 'b.ca', 'c.ca', 'd.ca']);
  const c = clampInput({ domainsText: 'a.ca a.ca not-a-domain https://b.ca/x', domains: ['c.ca'], maxDomains: 2 });
  assert.deepEqual(c.domains, ['c.ca', 'a.ca']);
  assert.equal(c.invalidCount, 1); assert.equal(c.duplicateCount, 1); assert.equal(c.truncatedCount, 1);
});

test('run: delivers valid rows only, merges email+AI problems', async () => {
  const resolver = { txt: async () => [], mx: async () => [], cname: async () => [] };
  const fetchFn = async () => ({ status: 404, contentType: 'text/plain', text: '' });
  const pushed = [], charged = [];
  const out = await run({ input: { domains: ['a.ca', 'bad'] }, resolver, fetchFn,
    pushData: async r => pushed.push(r), onRow: async r => charged.push(r.domain) });
  assert.equal(out.delivered, 1); assert.equal(pushed.length, 1);
  assert.deepEqual(charged, ['a.ca']);
  assert.ok(out.rows[0].problems.some(p => p.code === 'DMARC_MISSING'));
  assert.ok(out.rows[0].problems.some(p => p.code === 'LLMS_TXT_MISSING'));
  assert.equal(typeof out.rows[0].combinedScore, 'number');
});
