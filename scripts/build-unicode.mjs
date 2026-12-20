// node scripts/build-unicode.mjs <directory with security/confusables.txt and ucd/*.txt from https://www.unicode.org/Public/17.0.0/ flattened>
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const version = '17.0.0';
function rows(name) {
  const raw = readFileSync(join(process.argv[2], name + '.txt'), 'utf8');
  if (!raw.slice(0, 500).includes(version)) throw Error('Unexpected Unicode version in ' + name);
  return raw.split('\n').map(line => line.split('#')[0].trim()).filter(Boolean)
    .map(line => line.split(';').map(field => field.trim()));
}

const hex = value => parseInt(value, 16);
const mappings = Object.fromEntries(rows('confusables').map(([from, to]) => {
  if (from.includes(' ')) throw Error('Expected one source character');
  return [hex(from), String.fromCodePoint(...to.split(' ').map(hex))];
}));

const aliases = new Map(rows('PropertyValueAliases').filter(([key]) => key === 'sc')
  .map(([, short, long]) => [long, short]));
const scripts = Array(0x110000);
for (const file of ['Scripts', 'ScriptExtensions']) {
  for (const [range, value] of rows(file)) {
    const [start, end = start] = range.split('..').map(hex);
    const script = file === 'Scripts' ? aliases.get(value) : value;
    if (!script) throw Error('Unknown script ' + value);
    scripts.fill(script, start, end + 1);
  }
}
const ranges = [];
for (let i = 0; i < scripts.length; i++) {
  const script = scripts[i];
  if (!script || script === 'Zyyy' || script === 'Zinh') continue;
  const start = i;
  while (scripts[i + 1] === script) i++;
  ranges.push([start, i, script]);
}

const data = JSON.stringify({ version, mappings, ranges }).replace(/[^\x20-\x7e]/g,
  c => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0'));
writeFileSync(new URL('../src/core/data/unicode-security.json', import.meta.url), data + '\n');
