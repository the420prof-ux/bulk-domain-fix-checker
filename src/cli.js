#!/usr/bin/env node
// Free CLI: up to 25 domains per run. Hosted bulk (1,000/run): Apify Actor.
import { run } from './core.js';
const args = process.argv.slice(2);
const json = args.includes('--json');
const domains = args.filter(a => a !== '--json');
if (!domains.length) {
  console.error('Usage: node src/cli.js [--json] example.com client.ca');
  process.exit(2);
}
const { rows, input } = await run({ input: { domains } });
if (json) {
  console.log(JSON.stringify(rows, null, 2));
} else {
  for (const r of rows) {
    console.log(`\n${r.domain}  combined ${r.combinedScore}  email ${r.score} (${r.grade})  AI ${r.ai?.aiScore ?? '-'}`);
    for (const p of r.problems) console.log(`  P${p.priority} ${p.code}: ${p.detail}`);
    const fixes = r.correctedRecords ?? {};
    for (const [k, v] of Object.entries(fixes)) if (v) console.log(`  fix ${k}: ${typeof v === 'string' ? v : JSON.stringify(v)}`);
  }
}
console.error(`\nchecked=${rows.length} invalid=${input.invalidCount} duplicates=${input.duplicateCount} truncated=${input.truncatedCount} (free cap 25/run)`);
