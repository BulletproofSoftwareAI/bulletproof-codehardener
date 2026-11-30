/**
 * docker-compose.extended.yml publishes no password for its bundled DefectDojo database.
 *
 * 0.2.2 closure triage (CLOSURE.md, "Real, needs the owner" item 1, side item): the file hard-coded the
 * defectdojo-db password, a fixed word, in POSTGRES_PASSWORD and in the DD_DATABASE_URL the DefectDojo
 * container connects with. It is now the required variable DD_DB_PASSWORD (`${VAR:?...}`, as
 * docker-compose.yml requires its own secrets), documented in .env.example and SECURITY.md §13.2.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const read = (rel: string) => readFileSync(fileURLToPath(new URL(`../../${rel}`, import.meta.url)), 'utf8');
const REQUIRED = '${DD_DB_PASSWORD:?Set DD_DB_PASSWORD in .env}';

/** The `- NAME=value` environment lines of one service of a compose file (its block up to the next service). */
function serviceEnv(compose: string, service: string): string[] {
  const lines = compose.split('\n');
  const start = lines.findIndex((l) => l === `  ${service}:`);
  expect(start, `service ${service}`).toBeGreaterThanOrEqual(0);
  const end = lines.findIndex((l, i) => i > start && /^ {2}[a-z0-9_-]+:\s*$/.test(l));
  return lines.slice(start, end < 0 ? undefined : end).filter((l) => /^\s+- [A-Z0-9_]+=/.test(l)).map((l) => l.trim().slice(2));
}

describe('docker-compose.extended.yml: the DefectDojo database password', () => {
  const compose = read('docker-compose.extended.yml');

  it('defectdojo-db takes its password from the required variable, and nothing else', () => {
    expect(serviceEnv(compose, 'defectdojo-db').filter((l) => l.startsWith('POSTGRES_PASS'))).toEqual([`POSTGRES_PASSWORD=${REQUIRED}`]);
  });

  it('defectdojo connects with the same required variable', () => {
    expect(serviceEnv(compose, 'defectdojo').filter((l) => l.startsWith('DD_DATABASE_URL'))).toEqual([
      `DD_DATABASE_URL=postgresql://defectdojo:${REQUIRED}@defectdojo-db:5432/defectdojo`,
    ]);
  });

  it('.env.example names it, empty, and SECURITY.md lists it with the required secrets', () => {
    expect(read('.env.example').split('\n')).toContain('DD_DB_PASSWORD=');
    expect(read('SECURITY.md')).toMatch(/`docker-compose\.extended\.yml` requires\s+`DD_DB_PASSWORD`/);
  });
});
