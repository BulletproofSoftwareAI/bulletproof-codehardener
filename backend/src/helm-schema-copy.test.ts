/**
 * The Helm chart's schema is the repository's schema.
 *
 * Helm can only read files inside the chart, so helm/codehardener/files/ holds COPIES
 * of postgres/init.sql, postgres/migrations/ and the two scripts that apply them; the
 * chart's schema Job runs them. A copy that falls behind would leave clusters on an old
 * schema while docker-compose installs the current one. After a change:
 *   cp postgres/init.sql scripts/migrate.sh scripts/migrations-adopt.sql helm/codehardener/files/
 *   cp postgres/migrations/[0-9]* helm/codehardener/files/migrations/
 *
 * Also pinned: the chart depends on no subchart. Until 0.2.1 it used the Bitnami
 * postgresql and redis subcharts, whose pinned images left Docker Hub; a default
 * install could not start its datastores (measured on k3s, 2026-11-13).
 */
import { describe, it, expect } from 'vitest';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';

const REPO = path.resolve(__dirname, '../..');
const read = (rel: string) => readFileSync(path.join(REPO, rel), 'utf8');

describe('helm chart schema and datastores', () => {
  it.each([
    ['init.sql', 'postgres/init.sql'],
    ['migrate.sh', 'scripts/migrate.sh'],
    ['migrations-adopt.sql', 'scripts/migrations-adopt.sql'],
  ])('helm/codehardener/files/%s is byte-identical to %s', (copy, source) => {
    expect(read(`helm/codehardener/files/${copy}`)).toBe(read(source));
  });

  it('the chart holds every migration, byte-identical, and no other', () => {
    const files = readdirSync(path.join(REPO, 'postgres/migrations')).sort();
    expect(files.length).toBeGreaterThan(20);
    expect(readdirSync(path.join(REPO, 'helm/codehardener/files/migrations')).sort()).toEqual(files);
    for (const f of files) {
      expect(read(`helm/codehardener/files/migrations/${f}`), f).toBe(read(`postgres/migrations/${f}`));
    }
  });

  it('the schema Job runs migrate.sh with those files', () => {
    const job = read('helm/codehardener/templates/schema-job.yaml');
    for (const f of ['init.sql', 'migrate.sh', 'migrations-adopt.sql']) expect(job).toContain(`.Files.Get "files/${f}"`);
    expect(job).toContain('.Files.Glob "files/migrations/*.sql"');
    expect(job).toContain('command: ["sh", "/schema/migrate.sh"]');
  });

  it('the chart has no subchart dependency and names no Bitnami image', () => {
    expect(read('helm/codehardener/Chart.yaml')).not.toMatch(/^dependencies:/m);
    expect(existsSync(path.join(REPO, 'helm/codehardener/Chart.lock'))).toBe(false);
    for (const rel of ['values.yaml', 'templates/postgresql.yaml', 'templates/redis.yaml', 'templates/_helpers.tpl']) {
      const active = read(`helm/codehardener/${rel}`).split('\n').filter((l) => /^\s*(image|repository):/.test(l) || l.includes('.Subcharts'));
      expect(active.filter((l) => /bitnami|\.Subcharts/.test(l))).toEqual([]);
    }
  });
});
