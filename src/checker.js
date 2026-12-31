// SPF / DKIM / DMARC checker — public DNS only. No mail sent, no DNS writes.
// Resolver is injected for offline tests: { txt(name)->string[], mx(name)->[{exchange,priority}], cname(name)->string[] }
import { Resolver } from 'node:dns/promises';

export const COMMON_SELECTORS = ['google','selector1','selector2','k1','k2','k3','s1','s2','default','dkim','mail','smtp','mandrill','protonmail','protonmail2','protonmail3','zoho','zmail','fm1','fm2','fm3','sig1','mxvault','sendgrid','ses','amazonses','mailgun','postmark','sparkpost','hubspot','m1','m2','everlytickey1','everlytickey2','dkim1','dkim2','key1','key2','titan','hostinger','brevo','mailjet'];

export function normalizeDomain(input) {
  if (!input || typeof input !== 'string') return null;
  let s = input.trim().toLowerCase();
  if (s.includes('@')) s = s.split('@').pop();
  s = s.replace(/^https?:\/\//, '').split('/')[0].split(':')[0].replace(/\.$/, '');
  if (s.startsWith('www.')) s = s.slice(4);
  if (!/^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/.test(s)) return null;
  return s;
}

// Native DNS first (fast, free on Apify); DNS-over-HTTPS fallback when UDP
// DNS is refused/filtered (observed on the build VM 2026-12-27: EREFUSED).
// DoH endpoints are public resolvers; only the queried name is sent.
async function doh(name, type) {
  for (const base of ['https://cloudflare-dns.com/dns-query', 'https://dns.google/resolve']) {
    try {
      const res = await fetch(`${base}?name=${encodeURIComponent(name)}&type=${type}`,
        { headers: { accept: 'application/dns-json' }, signal: AbortSignal.timeout(8000) });
      if (!res.ok) continue;
      const j = await res.json();
      const ans = (j.Answer ?? []).filter(a => a.type === ({ TXT: 16, MX: 15, CNAME: 5 })[type]);
      if (type === 'TXT') return ans.map(a => a.data.replace(/"\s+"/g, '').replace(/^"|"$/g, ''));
      if (type === 'MX') return ans.map(a => { const [p, ...h] = a.data.split(/\s+/); return { priority: Number(p), exchange: h.join(' ').replace(/\.$/, '') }; });
      return ans.map(a => a.data.replace(/\.$/, ''));
    } catch { /* try next resolver */ }
  }
  return [];
}

export function realResolver() {
  const r = new Resolver({ timeout: 2500, tries: 1 });
  let nativeBroken = false;
  const attempt = async (type, name, nativeFn) => {
    if (!nativeBroken) {
      try { return await nativeFn(); } catch (e) {
        if (['ENOTFOUND', 'ENODATA'].includes(e.code)) return [];
        nativeBroken = true; // EREFUSED/ETIMEOUT/etc: stop paying the timeout per query
      }
    }
    return doh(name, type);
  };
  return {
    txt: (n) => attempt('TXT', n, async () => (await r.resolveTxt(n)).map(chunks => chunks.join(''))),
    mx: (n) => attempt('MX', n, () => r.resolveMx(n)),
    cname: (n) => attempt('CNAME', n, () => r.resolveCname(n)),
  };
}

const LOOKUP_MECHS = new Set(['include','a','mx','ptr','exists','redirect']);

export function parseSpf(record) {
  const terms = record.trim().split(/\s+/).slice(1);
  const mechs = [], modifiers = {};
  for (const t of terms) {
    const m = t.match(/^([+\-~?]?)([a-z][a-z0-9]*)(?::([^\s/]+))?(\/\d+)?(\/\/\d+)?$/i);
    const mod = t.match(/^([a-z][a-z0-9]*)=(.+)$/i);
    if (mod && !m) { modifiers[mod[1].toLowerCase()] = mod[2]; continue; }
    if (m) mechs.push({ raw: t, qualifier: m[1] || '+', name: m[2].toLowerCase(), value: m[3] || null });
    else mechs.push({ raw: t, qualifier: '+', name: 'invalid', value: t });
  }
  return { terms, mechs, modifiers };
}

async function spfTree(domain, resolver, seen = new Set(), depth = 0) {
  // Returns {records, lookups, voids, includes[], loop}
  const txts = await resolver.txt(domain);
  const records = txts.filter(t => /^v=spf1(\s|$)/i.test(t.trim()));
  if (records.length !== 1 || depth > 10) return { records, lookups: 0, voids: 0, includes: [], loop: depth > 10 };
  const { mechs, modifiers } = parseSpf(records[0]);
  let lookups = 0, voids = 0; const includes = []; let loop = false;
  const targets = [];
  for (const m of mechs) {
    if (LOOKUP_MECHS.has(m.name)) lookups++;
    if (m.name === 'include' && m.value) targets.push(m.value.toLowerCase());
  }
  if (modifiers.redirect) { lookups++; targets.push(modifiers.redirect.toLowerCase()); }
  for (const t of targets) {
    includes.push(t);
    if (seen.has(t)) { loop = true; continue; }
    const sub = await spfTree(t, resolver, new Set([...seen, domain]), depth + 1);
    lookups += sub.lookups; voids += sub.voids; includes.push(...sub.includes); loop ||= sub.loop;
    if (sub.records.length === 0) voids++;
  }
  return { records, lookups, voids, includes, loop };
}

export function parseTags(record) {
  const tags = {};
  for (const part of record.split(';')) {
    const i = part.indexOf('='); if (i < 0) continue;
    tags[part.slice(0, i).trim().toLowerCase()] = part.slice(i + 1).trim();
  }
  return tags;
}

function rsaBits(pB64) {
  try {
    const buf = Buffer.from(pB64.replace(/\s/g, ''), 'base64');
    // SPKI RSA-2048 ≈ 294 bytes, RSA-1024 ≈ 162, RSA-4096 ≈ 550. Estimate only.
    if (buf.length > 500) return 4096; if (buf.length > 260) return 2048;
    if (buf.length > 140) return 1024; if (buf.length > 60) return 512;
    return null;
  } catch { return null; }
}

async function probeDkim(domain, selectors, resolver) {
  const found = [];
  let i = 0;
  async function worker() {
    while (i < selectors.length) {
      const sel = selectors[i++];
      const host = `${sel}._domainkey.${domain}`;
      const [txts, cnames] = await Promise.all([resolver.txt(host), resolver.cname(host)]);
      const rec = txts.find(t => /(^|;)\s*(v=DKIM1|k=|p=)/i.test(t));
      if (rec) {
        const tags = parseTags(rec);
        found.push({ selector: sel, host, record: rec.slice(0, 120) + (rec.length > 120 ? '…' : ''),
          keyType: tags.k || 'rsa', revoked: tags.p === '' || tags.p === undefined,
          keyBitsEstimate: tags.p ? rsaBits(tags.p) : null, testing: /(^|:)y(:|$)/.test(tags.t || '') });
      } else if (cnames.length) {
        found.push({ selector: sel, host, cname: cnames[0], keyType: null, revoked: false, keyBitsEstimate: null, testing: false });
      }
    }
  }
  await Promise.all(Array.from({ length: Math.min(10, selectors.length) }, worker));
  return found.sort((a, b) => a.selector.localeCompare(b.selector));
}

function providerFromMx(mx) {
  const hosts = mx.map(m => m.exchange.toLowerCase()).join(' ');
  if (/google|googlemail|aspmx/.test(hosts)) return { name: 'Google Workspace', spfInclude: 'include:_spf.google.com' };
  if (/protection\.outlook\.com|mail\.protection/.test(hosts)) return { name: 'Microsoft 365', spfInclude: 'include:spf.protection.outlook.com' };
  if (/zoho/.test(hosts)) return { name: 'Zoho Mail', spfInclude: null };
  if (/proton/.test(hosts)) return { name: 'Proton Mail', spfInclude: null };
  if (/mimecast/.test(hosts)) return { name: 'Mimecast', spfInclude: null };
  if (/pphosted|proofpoint/.test(hosts)) return { name: 'Proofpoint', spfInclude: null };
  return null;
}

export async function checkDomain(input, { resolver = realResolver(), dkimSelectors = [] } = {}) {
  const domain = normalizeDomain(input);
  if (!domain) return { input, domain: null, error: 'invalid_domain', problems: [{ priority: 1, code: 'INVALID_DOMAIN', detail: `Not a valid domain: ${input}`, fix: 'Enter a domain like example.com (email/URL also accepted).' }] };
  const problems = [];
  const add = (priority, code, detail, fix) => problems.push({ priority, code, detail, fix });

  const [mxRaw, tree, dmarcTxts] = await Promise.all([
    resolver.mx(domain), spfTree(domain, resolver), resolver.txt(`_dmarc.${domain}`)]);
  const mx = mxRaw.filter(m => m.exchange && m.exchange !== '.'); // null MX (RFC 7505) = no mail
  const provider = providerFromMx(mx);
  const spfRecords = tree.records;
  const dmarcRecords = dmarcTxts.filter(t => /^v=DMARC1(\s|;|$)/i.test(t.trim()));
  const selectors = [...new Set([...dkimSelectors.map(s => s.trim().toLowerCase()).filter(Boolean), ...COMMON_SELECTORS])];
  // Wildcard DNS (e.g. example.com) answers every selector with the same
  // record; probe a nonsense selector first and distrust matches if it hits.
  const wildcardProbe = await probeDkim(domain, [`zz-nonexistent-${Math.random().toString(36).slice(2, 10)}`], resolver);
  const dkimWildcard = wildcardProbe.length > 0;
  const dkimFound = dkimWildcard ? [] : await probeDkim(domain, selectors, resolver);
  const dkimUsable = dkimFound.filter(d => !d.revoked);

  // ---- SPF ----
  let spfCorrected;
  if (spfRecords.length === 0) {
    add(1, 'SPF_MISSING', 'No SPF TXT record at the domain root. Receivers cannot verify which servers may send for this domain.',
      provider?.spfInclude ? `Publish one SPF record including your provider (${provider.name}).` : mx.length ? 'Publish one SPF record listing every sending service (ask each provider for its include: value).' : 'If this domain never sends mail, publish v=spf1 -all. If it does send, list the senders first.');
    spfCorrected = provider?.spfInclude
      ? { host: domain, type: 'TXT', value: `v=spf1 ${provider.spfInclude} ~all`, readyToPaste: true, note: `Detected ${provider.name} from MX. Add include: terms for any other senders (newsletter, CRM, website forms) BEFORE the ~all, then tighten ~all to -all once reports confirm.` }
      : mx.length
        ? { host: domain, type: 'TXT', value: 'v=spf1 include:REPLACE-WITH-YOUR-PROVIDER ~all', readyToPaste: false, note: 'DO NOT PASTE as-is: replace the placeholder with each sending provider\'s include: value. Pasting -all/~all without your real senders will break legitimate mail.' }
        : { host: domain, type: 'TXT', value: 'v=spf1 -all', readyToPaste: true, note: 'No MX found: this is the correct record for a domain that never sends mail. If it does send via a third party, add that provider\'s include: before -all instead.' };
  } else if (spfRecords.length > 1) {
    add(1, 'SPF_MULTIPLE', `${spfRecords.length} SPF records found. RFC 7208: receivers return permerror and SPF fails for all mail.`, 'Merge into ONE record (corrected value below) and delete the others.');
    const terms = [...new Set(spfRecords.flatMap(r => parseSpf(r).terms.filter(t => !/^[+\-~?]?all$/i.test(t) && !/^redirect=/i.test(t))))];
    spfCorrected = { host: domain, type: 'TXT', value: `v=spf1 ${terms.join(' ')} ~all`.replace(/\s+/g, ' '), readyToPaste: true, note: 'Merged and de-duplicated. Delete ALL existing SPF TXT records, publish only this one. Verify every term is a current sender first.' };
  } else {
    const { mechs } = parseSpf(spfRecords[0]);
    const all = mechs.find(m => m.name === 'all');
    if (!all && !parseSpf(spfRecords[0]).modifiers.redirect) add(2, 'SPF_NO_ALL', 'SPF record has no all mechanism; unmatched senders get a neutral result.', 'End the record with ~all (softfail) or -all (hard fail).');
    if (all?.qualifier === '+') add(1, 'SPF_PLUS_ALL', '+all authorizes ANY server on the internet to send as this domain. SPF is worse than useless.', 'Replace +all with ~all immediately, then -all once senders are confirmed.');
    if (all?.qualifier === '?') add(2, 'SPF_QUESTION_ALL', '?all (neutral) gives receivers no signal about unauthorized senders.', 'Replace ?all with ~all, then -all once senders are confirmed.');
    if (all?.qualifier === '~') add(3, 'SPF_SOFTFAIL', '~all (softfail) is a reasonable interim state but weaker than -all.', 'Tighten to -all after DMARC reports show all legitimate senders are listed.');
    if (mechs.some(m => m.name === 'ptr')) add(2, 'SPF_PTR', 'ptr mechanism is deprecated (RFC 7208 §5.5), slow and unreliable.', 'Remove ptr; use ip4:/ip6:/include: for the same senders.');
    if (mechs.some(m => m.name === 'invalid')) add(1, 'SPF_INVALID_TERM', `Unrecognized SPF term(s): ${mechs.filter(m => m.name === 'invalid').map(m => m.raw).join(', ')}`, 'Fix or remove the invalid term(s); one bad term can permerror the whole record.');
    if (tree.lookups > 10) add(1, 'SPF_LOOKUP_LIMIT', `SPF needs ${tree.lookups} DNS lookups (recursive count). RFC 7208 limit is 10 — receivers return permerror and SPF fails.`, 'Remove unused include: senders, replace includes with ip4:/ip6: where the provider allows, or use a subdomain per sender. Do not use third-party SPF flattening without understanding the maintenance risk.');
    else if (tree.lookups >= 8) add(3, 'SPF_LOOKUP_NEAR_LIMIT', `SPF uses ${tree.lookups} of 10 allowed DNS lookups. One more sender may break it.`, 'Audit includes before adding another sending service.');
    if (tree.voids > 2) add(2, 'SPF_VOID_LOOKUPS', `${tree.voids} include/redirect targets return no SPF record (void lookups; limit 2).`, 'Remove includes pointing at domains with no SPF record.');
    if (tree.loop) add(1, 'SPF_LOOP', 'SPF include/redirect chain loops back on itself.', 'Break the loop; a domain must not include itself directly or indirectly.');
    const fixedTerms = parseSpf(spfRecords[0]).terms
      .filter(t => !/^[+\-~?]?ptr([:/]|$)/i.test(t))
      .map(t => /^[+?]all$/i.test(t) ? '~all' : t);
    if (!fixedTerms.some(t => /^[+\-~?]?all$/i.test(t)) && !parseSpf(spfRecords[0]).modifiers.redirect) fixedTerms.push('~all');
    const fixed = `v=spf1 ${[...new Set(fixedTerms)].join(' ')}`;
    spfCorrected = tree.lookups > 10
      ? { host: domain, type: 'TXT', value: null, readyToPaste: false, note: `No safe auto-fix: ${tree.lookups} lookups exceeds the limit of 10. Includes found: ${[...new Set(tree.includes)].join(', ')}. Remove senders you no longer use, then re-check. Never publish a second SPF record to work around this.` }
      : { host: domain, type: 'TXT', value: fixed, readyToPaste: fixed !== spfRecords[0].trim(), note: fixed !== spfRecords[0].trim() ? 'Replace the existing SPF TXT record with this value (edit in place; do not add a second record).' : 'Current record already matches the corrected form. No change needed.' };
  }

  // ---- DMARC ----
  let dmarcTags = null, dmarcStages = [];
  const ruaFor = (tags) => tags?.rua || `mailto:dmarc@${domain}`;
  if (dmarcRecords.length === 0) {
    add(1, 'DMARC_MISSING', `No DMARC record at _dmarc.${domain}. Spoofed mail faces no policy and you get no reports. Google/Yahoo bulk senders require DMARC.`,
      'Publish the monitoring record below, read aggregate reports for 2–4 weeks, then move to quarantine, then reject.');
  } else if (dmarcRecords.length > 1) {
    add(1, 'DMARC_MULTIPLE', `${dmarcRecords.length} DMARC records at _dmarc.${domain}; receivers ignore DMARC entirely.`, 'Keep ONE record (staged values below) and delete the rest.');
    dmarcTags = parseTags(dmarcRecords[0]);
  } else {
    dmarcTags = parseTags(dmarcRecords[0]);
    const p = (dmarcTags.p || '').toLowerCase();
    if (!['none','quarantine','reject'].includes(p)) add(1, 'DMARC_INVALID_P', `DMARC p= tag is missing or invalid ("${dmarcTags.p ?? ''}").`, 'Set p=none to start monitoring, then ramp to quarantine/reject.');
    if (p === 'none') add(2, 'DMARC_MONITORING_ONLY', 'p=none: receivers report but do not block spoofed mail.', 'After 2–4 weeks of clean reports, move to p=quarantine, then p=reject.');
    if (!dmarcTags.rua) add(2, 'DMARC_NO_RUA', 'No rua= aggregate report address: you are flying blind about who sends as this domain.', `Add rua=mailto:dmarc@${domain} (mailbox must exist, or use a DMARC report service).`);
    if (!dmarcTags.sp) add(3, 'DMARC_NO_SP', 'No sp= subdomain policy: subdomains inherit p=, which may not be what you intend for unused subdomains.', 'Set sp= explicitly (staged values below). Unused subdomains should end at sp=reject.');
    else if (['quarantine','reject'].includes(p) && dmarcTags.sp.toLowerCase() === 'none')
      add(2, 'DMARC_SP_WEAK', `Domain policy is p=${p} but subdomains are sp=none: spoofers can use any subdomain freely.`, `Raise sp= to match p=${p} once subdomain senders are confirmed.`);
    if (dmarcTags.pct && Number(dmarcTags.pct) < 100 && p !== 'none') add(3, 'DMARC_PCT_PARTIAL', `pct=${dmarcTags.pct}: policy applies to only ${dmarcTags.pct}% of failing mail.`, 'Raise pct to 100 once reports are clean (pct is being retired in DMARCbis; do not rely on it long-term).');
    if (dmarcTags.rua) {
      for (const uri of dmarcTags.rua.split(',').map(s => s.trim())) {
        const m = uri.match(/mailto:[^@]+@([a-z0-9.-]+)/i);
        if (m && m[1].toLowerCase() !== domain && !domain.endsWith('.' + m[1].toLowerCase())) {
          const auth = await resolver.txt(`${domain}._report._dmarc.${m[1].toLowerCase()}`);
          if (!auth.some(t => /^v=DMARC1/i.test(t.trim())))
            add(2, 'DMARC_EXTERNAL_RUA_UNAUTHORIZED', `Reports go to ${m[1]}, but ${domain}._report._dmarc.${m[1]} has no v=DMARC1 authorization record, so receivers will not send reports there.`,
              `The owner of ${m[1]} must publish TXT ${domain}._report._dmarc.${m[1]} = "v=DMARC1". You cannot publish this in your own DNS.`);
        }
      }
    }
  }
  const rua = ruaFor(dmarcTags);
  const align = `${dmarcTags?.adkim ? `; adkim=${dmarcTags.adkim}` : ''}${dmarcTags?.aspf ? `; aspf=${dmarcTags.aspf}` : ''}`;
  dmarcStages = [
    { stage: '1-monitor', host: `_dmarc.${domain}`, type: 'TXT', value: `v=DMARC1; p=none; sp=none; rua=${rua}${align}`, when: 'Publish now if DMARC is missing/weak. Read reports 2–4 weeks; fix every legitimate sender that fails alignment.' },
    { stage: '2-quarantine', host: `_dmarc.${domain}`, type: 'TXT', value: `v=DMARC1; p=quarantine; sp=quarantine; rua=${rua}${align}`, when: 'Only after reports show all legitimate mail passes aligned SPF or DKIM.' },
    { stage: '3-reject', host: `_dmarc.${domain}`, type: 'TXT', value: `v=DMARC1; p=reject; sp=reject; rua=${rua}${align}`, when: 'Final state. sp=reject also protects every subdomain, including ones that never send.' },
  ];
  const currentP = (dmarcTags?.p || 'none').toLowerCase();
  const dmarcCorrected = dmarcRecords.length === 1 && ['quarantine','reject'].includes(currentP)
    ? { host: `_dmarc.${domain}`, type: 'TXT', value: `v=DMARC1; p=${currentP}; sp=${(dmarcTags.sp || currentP).toLowerCase() === 'none' ? currentP : (dmarcTags.sp || currentP).toLowerCase()}; rua=${rua}${align}`, readyToPaste: true, note: 'Keeps your enforcing policy, makes the subdomain policy explicit, ensures reports. Confirm subdomain senders before raising sp=.' }
    : { ...dmarcStages[0], readyToPaste: true, note: 'Monitoring stage. Do NOT jump straight to p=reject on a domain with real mail — use the staged ramp in dmarcStages. Ensure the rua mailbox exists.' };

  // ---- DKIM ----
  if (dkimWildcard) add(3, 'DKIM_WILDCARD_DNS', 'This domain has wildcard DNS under _domainkey: every selector name answers, so selector probing cannot tell real keys from the wildcard. DKIM status is unknown, not absent.',
    'Supply your real selector (s= in a DKIM-Signature header) and verify that exact record manually.');
  else if (dkimUsable.length === 0) {
    add(2, 'DKIM_NOT_FOUND_COMMON', `No DKIM key found on ${selectors.length} checked selectors (${selectors.slice(0, 8).join(', ')}, …). DNS cannot list selectors, so this does NOT prove DKIM is off — your provider may use a custom selector.`,
      'Check a sent message\'s DKIM-Signature s= value and re-run with that selector. If truly absent, enable DKIM signing in your mail provider and publish the key it gives you. This tool cannot invent a DKIM key for you.');
  }
  for (const d of dkimFound.filter(x => x.revoked)) add(2, 'DKIM_REVOKED', `Selector ${d.selector} publishes an empty/revoked key (p=).`, 'Remove the revoked selector record or re-enable signing with a fresh key.');
  for (const d of dkimUsable.filter(x => x.keyBitsEstimate && x.keyBitsEstimate < 2048)) add(3, 'DKIM_WEAK_KEY', `Selector ${d.selector} key looks like ~${d.keyBitsEstimate}-bit RSA (estimate from key length).`, 'Rotate to a 2048-bit (or Ed25519) DKIM key in your provider.');
  for (const d of dkimUsable.filter(x => x.testing)) add(3, 'DKIM_TESTING_FLAG', `Selector ${d.selector} has t=y testing flag; receivers may ignore failures.`, 'Remove t=y once signing is verified.');

  if (mx.length === 0) add(3, 'MX_MISSING', 'No MX records: this domain cannot receive mail at its root.', 'Fine for a send-only or parked domain (pair with v=spf1 -all / p=reject). Otherwise publish your provider\'s MX records.');

  problems.sort((a, b) => a.priority - b.priority);
  let score = 100;
  for (const p of problems) score -= p.priority === 1 ? 25 : p.priority === 2 ? 10 : 4;
  score = Math.max(0, score);
  const grade = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F';

  return {
    domain, checkedAt: new Date().toISOString(), score, grade,
    scoreNote: 'Our rubric, not an official standard: P1 problems −25, P2 −10, P3 −4. Measures published DNS posture only — not inbox placement, reputation, or whether mail actually passes alignment.',
    provider: provider?.name ?? null,
    mx: mx.sort((a, b) => a.priority - b.priority).map(m => ({ exchange: m.exchange, priority: m.priority })),
    spf: { records: spfRecords, status: spfRecords.length === 0 ? 'missing' : spfRecords.length > 1 ? 'multiple' : 'present',
      dnsLookups: tree.lookups, lookupLimit: 10, voidLookups: tree.voids, includes: [...new Set(tree.includes)] },
    dkim: { selectorsChecked: selectors.length, found: dkimFound, wildcardDns: dkimWildcard, status: dkimWildcard ? 'unknown_wildcard_dns' : dkimUsable.length ? 'found' : 'not_found_in_checked_selectors' },
    dmarc: { records: dmarcRecords, status: dmarcRecords.length === 0 ? 'missing' : dmarcRecords.length > 1 ? 'multiple' : 'present',
      policy: dmarcTags?.p ?? null, subdomainPolicy: dmarcTags?.sp ?? null, pct: dmarcTags?.pct ?? null,
      rua: dmarcTags?.rua ?? null, ruf: dmarcTags?.ruf ?? null, adkim: dmarcTags?.adkim ?? null, aspf: dmarcTags?.aspf ?? null },
    problems,
    correctedRecords: {
      spf: spfCorrected,
      dmarc: dmarcCorrected,
      dmarcStages,
      dkim: { readyToPaste: false, note: 'DKIM keys are generated by your sending provider; no tool can create a valid one from DNS alone. Enable signing there and publish the exact TXT/CNAME it shows at <selector>._domainkey.' + domain },
      subdomainPolicy: `sp= controls subdomains that have no DMARC record of their own. Recommended end state for ${domain}: sp=reject, so unused subdomains (e.g. anything.${domain}) cannot be spoofed. Subdomains that send mail should publish their own SPF/DKIM and, if needed, their own _dmarc record.`,
    },
  };
}

export async function checkDomains(domains, opts = {}) {
  const rows = [];
  for (const d of domains) rows.push(await checkDomain(d, opts));
  return rows;
}
