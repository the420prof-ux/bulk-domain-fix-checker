// llms.txt + AI-crawler robots.txt check. Public files only: GET /robots.txt
// and /llms.txt on the domain itself. No crawling beyond those two files.
// fetch is injected for offline tests: fetchFn(url) -> {status, contentType, text}
export const AI_CRAWLERS = [
  // kind: training = model training / bulk collection. Blocking is a legitimate
  // choice: flagged, never scored as a problem by itself.
  { name: 'GPTBot', kind: 'training', owner: 'OpenAI' },
  { name: 'ClaudeBot', kind: 'training', owner: 'Anthropic' },
  { name: 'CCBot', kind: 'training', owner: 'Common Crawl' },
  { name: 'Google-Extended', kind: 'training', owner: 'Google (Gemini training)' },
  { name: 'Applebot-Extended', kind: 'training', owner: 'Apple Intelligence' },
  { name: 'meta-externalagent', kind: 'training', owner: 'Meta AI' },
  { name: 'Bytespider', kind: 'training', owner: 'ByteDance' },
  { name: 'cohere-ai', kind: 'training', owner: 'Cohere' },
  { name: 'Amazonbot', kind: 'training', owner: 'Amazon' },
  // kind: search = AI search / user-triggered fetch. Blocking these removes the
  // site from AI answers: scored as a problem.
  { name: 'OAI-SearchBot', kind: 'search', owner: 'OpenAI ChatGPT search' },
  { name: 'ChatGPT-User', kind: 'search', owner: 'OpenAI user fetch' },
  { name: 'Claude-SearchBot', kind: 'search', owner: 'Anthropic Claude search' },
  { name: 'Claude-User', kind: 'search', owner: 'Anthropic user fetch' },
  { name: 'PerplexityBot', kind: 'search', owner: 'Perplexity search' },
  { name: 'Perplexity-User', kind: 'search', owner: 'Perplexity user fetch' },
];

export function parseRobots(text) {
  // RFC 9309 subset: groups of User-agent lines + Allow/Disallow rules.
  const groups = []; let current = null;
  for (const raw of String(text ?? '').split(/\r?\n/)) {
    const line = raw.replace(/#.*$/, '').trim();
    if (!line) continue;
    const i = line.indexOf(':'); if (i < 0) continue;
    const field = line.slice(0, i).trim().toLowerCase(), value = line.slice(i + 1).trim();
    if (field === 'user-agent') {
      if (!current || current.rules.length) { current = { agents: [], rules: [] }; groups.push(current); }
      current.agents.push(value.toLowerCase());
    } else if ((field === 'allow' || field === 'disallow') && current) {
      current.rules.push({ type: field, path: value });
    } else if (field === 'sitemap') {
      (groups.sitemaps ??= []).push(value);
    }
  }
  return { groups, sitemaps: groups.sitemaps ?? [] };
}

function ruleMatches(pattern, path) {
  if (!pattern) return false;
  const anchored = pattern.endsWith('$');
  const core = anchored ? pattern.slice(0, -1) : pattern;
  const re = new RegExp('^' + core.split('*').map(s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('.*') + (anchored ? '$' : ''));
  return re.test(path);
}

export function robotsVerdict(parsed, agent, path = '/') {
  const a = agent.toLowerCase();
  const specific = parsed.groups.filter(g => g.agents.includes(a));
  const groups = specific.length ? specific : parsed.groups.filter(g => g.agents.includes('*'));
  let best = null;
  for (const g of groups) for (const r of g.rules) {
    if (!ruleMatches(r.path, path)) continue;
    const len = r.path.length;
    if (!best || len > best.len || (len === best.len && r.type === 'allow')) best = { ...r, len };
  }
  return { allowed: !best || best.type === 'allow', matchedRule: best ? `${best.type}: ${best.path}` : null,
    viaGroup: specific.length ? agent : groups.length ? '*' : 'no group (default allow)' };
}

export function parseLlms(text) {
  const t = String(text ?? '');
  const lines = t.split(/\r?\n/);
  const h1 = lines.find(l => /^#\s+\S/.test(l))?.replace(/^#\s+/, '').trim() ?? null;
  const blockquote = lines.some(l => /^>\s+\S/.test(l));
  const links = [...t.matchAll(/\[([^\]]+)\]\((https?:\/\/[^)\s]+)\)/g)].map(m => ({ label: m[1], url: m[2] }));
  const sections = lines.filter(l => /^##\s+\S/.test(l)).map(l => l.replace(/^##\s+/, '').trim());
  return { present: t.trim().length > 0, h1, hasSummaryBlockquote: blockquote, linkCount: links.length,
    links: links.slice(0, 50), sections, bytes: Buffer.byteLength(t) };
}

export async function defaultFetch(url) {
  const res = await fetch(url, { redirect: 'follow', signal: AbortSignal.timeout(10000),
    headers: { 'user-agent': 'BulkDomainChecker/1.0 (+public robots/llms check)' } });
  const text = (await res.text()).slice(0, 512_000);
  return { status: res.status, contentType: res.headers.get('content-type') ?? '', text, finalUrl: res.url };
}

export async function checkAi(domain, { fetchFn = defaultFetch } = {}) {
  const problems = [];
  const add = (priority, code, detail, fix) => problems.push({ priority, code, detail, fix });
  let robots = null, llms = null, robotsStatus = null, llmsStatus = null, fetchError = null;
  try {
    const r = await fetchFn(`https://${domain}/robots.txt`);
    robotsStatus = r.status;
    if (r.status === 200 && !/text\/html/i.test(r.contentType) && !/^\s*<!doctype html/i.test(r.text)) robots = parseRobots(r.text);
  } catch (e) { fetchError = String(e?.message ?? e); }
  try {
    const l = await fetchFn(`https://${domain}/llms.txt`);
    llmsStatus = l.status;
    if (l.status === 200 && !/^\s*<!doctype html/i.test(l.text)) llms = parseLlms(l.text);
  } catch (e) { fetchError ??= String(e?.message ?? e); }

  const crawlers = AI_CRAWLERS.map(c => {
    const v = robots ? robotsVerdict(robots, c.name) : { allowed: true, matchedRule: null, viaGroup: 'no robots.txt (default allow)' };
    return { ...c, ...v };
  });
  const blockedSearch = crawlers.filter(c => c.kind === 'search' && !c.allowed);
  const blockedTraining = crawlers.filter(c => c.kind === 'training' && !c.allowed);
  if (blockedSearch.length) add(1, 'AI_SEARCH_CRAWLERS_BLOCKED',
    `robots.txt blocks AI-search crawlers: ${blockedSearch.map(c => c.name).join(', ')}. These power AI answers (ChatGPT/Claude/Perplexity search); blocking them removes the site from those answers.`,
    'Add explicit Allow groups for the search crawlers (ready-to-paste block in aiFixes) while keeping any training blocks you intend.');
  if (!robots) add(3, 'ROBOTS_MISSING_OR_UNREADABLE',
    `No usable robots.txt at https://${domain}/robots.txt (status ${robotsStatus ?? 'fetch error'}). Everything is allowed by default, including training crawlers.`,
    'Publish a robots.txt that states your policy on purpose: allow search crawlers, decide training crawlers explicitly, add a Sitemap line.');
  else if (!robots.sitemaps.length) add(3, 'ROBOTS_NO_SITEMAP', 'robots.txt has no Sitemap: line.',
    `Add: Sitemap: https://${domain}/sitemap.xml (only if that URL exists).`);
  if (!llms?.present) add(2, 'LLMS_TXT_MISSING',
    `No llms.txt at https://${domain}/llms.txt (status ${llmsStatus ?? 'fetch error'}). AI tools get no curated map of your key pages. Note: llms.txt is a community proposal, not a standard, and no major AI provider guarantees it is read.`,
    'Publish /llms.txt using the generated starter in aiFixes: H1 name, one-line summary, links to key pages. Low cost, no downside; do not expect ranking magic.');
  else {
    if (!llms.h1) add(2, 'LLMS_NO_H1', 'llms.txt has no "# Name" H1 line; parsers expect it first.', 'Start the file with: # Your Business Name');
    if (!llms.hasSummaryBlockquote) add(3, 'LLMS_NO_SUMMARY', 'llms.txt has no "> summary" blockquote after the H1.', 'Add one plain sentence: > What you do, where, for whom.');
    if (llms.linkCount === 0) add(2, 'LLMS_NO_LINKS', 'llms.txt contains no markdown links to pages.', 'Add a ## Key pages section with [Label](https://…) links.');
  }
  let score = 100;
  for (const p of problems) score -= p.priority === 1 ? 35 : p.priority === 2 ? 15 : 5;
  score = Math.max(0, score);
  const aiFixes = {
    robotsAllowSearchBlock: [
      '# Allow AI search / user-fetch crawlers (answers), decide training separately',
      ...AI_CRAWLERS.filter(c => c.kind === 'search').flatMap(c => [`User-agent: ${c.name}`, 'Allow: /', '']),
      '# Optional: block training crawlers (uncomment only if that is your policy)',
      ...AI_CRAWLERS.filter(c => c.kind === 'training').flatMap(c => [`# User-agent: ${c.name}`, '# Disallow: /', '']),
    ].join('\n').trim(),
    llmsStarter: `# ${domain}\n\n> REPLACE: one sentence — what this business does, where, and for whom.\n\n## Key pages\n- [Home](https://${domain}/): REPLACE with a one-line description\n- [Services](https://${domain}/services): REPLACE\n- [Contact](https://${domain}/contact): REPLACE\n`,
    note: 'Review before publishing. The robots block changes crawler policy; the llms starter contains REPLACE placeholders and is not ready to paste unchanged.',
  };
  return { robotsStatus, llmsStatus, fetchError, hasRobots: !!robots, sitemaps: robots?.sitemaps ?? [],
    crawlers, blockedSearch: blockedSearch.map(c => c.name), blockedTraining: blockedTraining.map(c => c.name),
    trainingNote: blockedTraining.length ? 'Training crawlers blocked: legitimate choice, flagged for awareness, not scored.' : 'No training crawlers blocked.',
    llms: llms ?? { present: false }, problems, aiScore: score, aiFixes };
}
