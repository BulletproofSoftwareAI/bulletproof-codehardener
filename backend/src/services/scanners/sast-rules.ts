/**
 * The rule set baked into the scanner image, checked before every opengrep scan.
 *
 * semgrep skips an empty rules directory when another configuration resolves: with a custom
 * semgrep-rules.yml beside it, it exits 0 without an error, which reads as a clean scan. So the image
 * build records the set in MANIFEST (scanner-rules/write-manifest.sh), and a set that no longer matches
 * it fails the scan.
 */
import { createHash } from 'crypto';
import { readFileSync, readdirSync } from 'fs';
import path from 'path';

/** What the image ships that is not a rule file. */
const NOT_RULES: ReadonlySet<string> = new Set(['LICENSES', 'VERSION', 'MANIFEST']);

export interface BakedRules {
  files: number;
  rules: number;
  /** The release the rules come from. */
  version: string;
}

function ruleFiles(dir: string, below = ''): string[] {
  return readdirSync(path.join(dir, below), { withFileTypes: true }).flatMap((e) => {
    if (!below && NOT_RULES.has(e.name)) return [];
    const file = below ? `${below}/${e.name}` : e.name;
    if (e.isDirectory()) return ruleFiles(dir, file);
    if (!e.isFile()) throw new Error(`${file} is not a regular file`);
    return [file];
  });
}

function check(dir: string): BakedRules {
  const manifest = /^files ([1-9]\d*)\nrules ([1-9]\d*)\nsha256 ([0-9a-f]{64})\n$/.exec(readFileSync(path.join(dir, 'MANIFEST'), 'utf-8'));
  if (!manifest) throw new Error('its MANIFEST does not state its files, rules and SHA-256');
  const files = ruleFiles(dir).sort();
  if (files.length !== Number(manifest[1])) throw new Error(`it has ${files.length} files, and its MANIFEST states ${manifest[1]}`);
  // The same lines `sha256sum` prints, as write-manifest.sh hashes them.
  const all = createHash('sha256');
  for (const f of files) all.update(`${createHash('sha256').update(readFileSync(path.join(dir, f))).digest('hex')}  ${f}\n`);
  if (all.digest('hex') !== manifest[3]) throw new Error('its files have changed since the image was built (the SHA-256 differs from its MANIFEST)');
  return { files: files.length, rules: Number(manifest[2]), version: readFileSync(path.join(dir, 'VERSION'), 'utf-8').trim() };
}

/** The baked rule set. Throws when it is missing, empty, partial or altered. */
export function checkBakedRules(dir: string): BakedRules {
  try {
    return check(dir);
  } catch (e) {
    throw new Error(`the scan rules in the image (${dir}) cannot be used, so the source was NOT scanned: ${e instanceof Error ? e.message : String(e)}`);
  }
}

/** How many rules semgrep says it loaded (`-v`, on stderr), custom ones included, or null when it does not say. */
export function loadedRules(stderr: string): number | null {
  const m = /^running (\d+) rules? from \d+ configs?\b/m.exec(stderr);
  return m ? Number(m[1]) : null;
}
