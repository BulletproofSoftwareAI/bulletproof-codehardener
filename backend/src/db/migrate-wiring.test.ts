/**
 * Database changes are applied before anything uses the database.
 *
 * `scripts/migrate.sh` itself is tested against a real PostgreSQL
 * (tests/integration/migrate-script.itest.ts). Here: the compose files run it and
 * hold the backend and the scanner back until it succeeded, and the migration
 * files have the form the script relies on.
 */
import { describe, it, expect } from 'vitest';
import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { parse } from 'yaml';

const REPO = path.resolve(__dirname, '../../..');
const read = (rel: string) => readFileSync(path.join(REPO, rel), 'utf8');

interface Service {
  entrypoint?: string[];
  volumes?: string[];
  environment?: Record<string, string>;
  depends_on?: Record<string, { condition: string }>;
}

describe.each(['docker-compose.yml', 'docker-compose.prod.yml'])('%s', (file) => {
  const services = (parse(read(file)) as { services: Record<string, Service> }).services;

  it('runs scripts/migrate.sh with the schema and the migrations', () => {
    expect(services.migrate.entrypoint).toEqual(['/bin/sh', '/app/scripts/migrate.sh']);
    expect(services.migrate.volumes).toEqual(['./postgres:/app/postgres:ro', './scripts:/app/scripts:ro']);
  });

  it.each(['backend', 'scanner', 'init'])('%s starts only after it succeeded', (name) => {
    expect(services[name].depends_on?.migrate).toEqual({ condition: 'service_completed_successfully' });
  });
});

describe('postgres/migrations', () => {
  const files = readdirSync(path.join(REPO, 'postgres/migrations')).sort();

  // migrate.sh removes a file's own `BEGIN;` and `COMMIT;` lines, so that the file and
  // its row in applied_migrations are one transaction. Any other transaction command
  // would split them.
  it.each(files)('%s is one transaction', (f) => {
    const lines = read(`postgres/migrations/${f}`).split('\n').filter((l) => !/^\s*--/.test(l));
    const begins = lines.filter((l) => /^BEGIN;\s*$/.test(l)).length;
    expect(begins).toBeLessThanOrEqual(1);
    expect(lines.filter((l) => /^COMMIT;\s*$/.test(l)).length).toBe(begins);
    const rest = lines.filter((l) => !/^(BEGIN|COMMIT);\s*$/.test(l)).join('\n');
    expect(rest).not.toMatch(/^\s*(COMMIT|ROLLBACK|BEGIN\s*;|START TRANSACTION|END\s*;\s*$(?![\s\S]*\$\$))/im);
    expect(rest).not.toMatch(/\bCONCURRENTLY\b/i);
  });

  it('init.sql records only files that exist', () => {
    const recorded = [...read('postgres/init.sql').matchAll(/^\s+\('(\w+\.sql)', TRUE\)/gm)].map((m) => m[1]);
    expect(recorded.length).toBeGreaterThan(20);
    expect(recorded.filter((f) => !files.includes(f))).toEqual([]);
  });
});
