import { readFileSync } from 'node:fs';

/**
 * The CLI's version, read from its own package.json: the one version source
 * that `npm version` / a release bump edits. `--version` used to print a
 * hardcoded '0.1.0' that no release ever updated.
 *
 * `../package.json` resolves from both `src/` (tsx, vitest) and `dist/` (the
 * published bin), and npm always ships package.json, so the read cannot miss.
 */
export const CLI_VERSION: string = (
  JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as { version: string }
).version;
