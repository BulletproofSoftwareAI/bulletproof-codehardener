/**
 * The rule set baked into the scanner image, checked before every opengrep scan.
 *
 * semgrep skips an empty rules directory when another configuration resolves: with a custom
 * semgrep-rules.yml beside it, it exits 0 without an error, which reads as a clean scan. So the image
 * build records the set in MANIFEST (scanner-rules/write-manifest.sh), and a set that no longer matches
 * it fails the scan.
 *
 * semgrep reads `rules/` in the set, and every file below it is checked, whatever its name. MANIFEST,
 * VERSION and the licence texts lie beside that folder, where semgrep does not read.
 */
import { createHash } from 'crypto';
import { readFileSync, readdirSync } from 'fs';
import path from 'path';

/** The folder semgrep reads. */
export const ruleDir = (set: string): string => path.join(set, 'rules');

export interface BakedRules {
  files: number;
  rules: number;
  /** The release the rules come from. */
  version: string;
}

function ruleFiles(dir: string, below = ''): string[] {
  return readdirSync(path.join(dir, below), { withFileTypes: true }).flatMap((e) => {
    const file = below ? `${below}/${e.name}` : e.name;
    if (e.isDirectory()) return ruleFiles(dir, file);
    if (!e.isFile()) throw new Error(`${file} is not a regular file`);
    return [file];
  });
}

function check(dir: string): BakedRules {
  const manifest = /^files ([1-9]\d*)\nrules ([1-9]\d*)\nsha256 ([0-9a-f]{64})\n$/.exec(readFileSync(path.join(dir, 'MANIFEST'), 'utf-8'));
  if (!manifest) throw new Error('its MANIFEST does not state its files, rules and SHA-256');
  const files = ruleFiles(ruleDir(dir)).sort();
  if (files.length !== Number(manifest[1])) throw new Error(`it has ${files.length} files, and its MANIFEST states ${manifest[1]}`);
  // The number of rules, then the lines `sha256sum` prints, as write-manifest.sh hashes them.
  const all = createHash('sha256').update(`rules ${manifest[2]}\n`);
  for (const f of files) all.update(`${createHash('sha256').update(readFileSync(path.join(ruleDir(dir), f))).digest('hex')}  ${f}\n`);
  if (all.digest('hex') !== manifest[3]) throw new Error('its files or their number of rules have changed since the image was built (the SHA-256 differs from its MANIFEST)');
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

/**
 * How many rules semgrep loaded, and how many of them are baked ones: from the list it writes to stderr with
 * `-v` before it scans, where a rule's id starts with the path of its file. Rules of severity EXPERIMENT
 * stand under a heading of their own. Null when there is no such list.
 * The JSON report names no loaded rules, and only an info-level error names one that it left out.
 */
export function loadedRules(stderr: string, bakedPrefix: string): { total: number; baked: number } | null {
  const list = [...stderr.matchAll(/^(?:Experimental )?Rules:\n((?:- .*\n)+)/gm)].flatMap((m) => m[1].trimEnd().split('\n'));
  return list.length ? { total: list.length, baked: list.filter((l) => l.startsWith(`- ${bakedPrefix}`)).length } : null;
}
