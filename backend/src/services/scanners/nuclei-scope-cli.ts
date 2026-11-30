/**
 * Build-time generator for the scanner image: writes the absolute path of every
 * template under <root> that is not provably on-target (nuclei-scope.ts), one
 * per line, to <out>, and prints a summary. nuclei.ts passes the file with
 * `-et`. Exits non-zero when nothing was scanned or the output cannot be
 * written, so a broken generator fails the image build.
 *
 *   node dist/services/scanners/nuclei-scope-cli.js /opt/nuclei-templates /opt/nuclei-templates.off-target.txt
 */
import { writeFileSync } from 'fs';
import { offTargetTemplates, summarise } from './nuclei-scope.js';

async function main(): Promise<number> {
  const [root, out] = process.argv.slice(2);
  if (!root || !out) {
    process.stderr.write('usage: nuclei-scope-cli <template root> <output list>\n');
    return 2;
  }
  const list = await offTargetTemplates(root);
  if (list.scanned === 0) {
    process.stderr.write(`nuclei-scope: no templates under ${root}\n`);
    return 1;
  }
  writeFileSync(out, list.excluded.map((e) => e.file).join('\n') + '\n', { mode: 0o644 });
  process.stdout.write(`nuclei-scope: ${list.scanned} templates scanned, ${list.excluded.length} excluded as not provably on-target, ${list.scanned - list.excluded.length} kept\n`);
  for (const line of summarise(list)) process.stdout.write(`${line}\n`);
  return 0;
}

main().then((code) => { process.exitCode = code; }, (e) => {
  process.stderr.write(`nuclei-scope: ${e instanceof Error ? e.message : String(e)}\n`);
  process.exitCode = 1;
});
