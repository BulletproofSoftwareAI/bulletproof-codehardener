/**
 * The Helm chart's schema is the repository's schema.
 *
 * Helm can only read files inside the chart, so helm/codehardener/files/init.sql is
 * a COPY of postgres/init.sql; the chart's schema Job applies it to an empty
 * database. A copy that falls behind would install an old schema on every new
 * cluster while docker-compose installs the current one. After changing
 * postgres/init.sql: `cp postgres/init.sql helm/codehardener/files/init.sql`.
 *
 * Also pinned: the chart depends on no subchart. Until 0.2.1 it used the Bitnami
 * postgresql and redis subcharts, whose pinned images left Docker Hub; a default
 * install could not start its datastores (measured on k3s, 2026-11-13).
 */
import { describe, it, expect } from 'vitest';
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';

const REPO = path.resolve(__dirname, '../..');
const read = (rel: string) => readFileSync(path.join(REPO, rel), 'utf8');

describe('helm chart schema and datastores', () => {
  it('helm/codehardener/files/init.sql is byte-identical to postgres/init.sql', () => {
    expect(read('helm/codehardener/files/init.sql')).toBe(read('postgres/init.sql'));
  });

  it('the schema Job applies that file only to an empty database, in one transaction', () => {
    const job = read('helm/codehardener/templates/schema-job.yaml');
    expect(job).toContain('.Files.Get "files/init.sql"');
    expect(job).toMatch(/if \[ "\$tables" = "0" \]/);
    expect(job).toContain('--single-transaction');
    expect(job).toContain('ON_ERROR_STOP=1');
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
