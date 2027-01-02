/**
 * The Helm chart offers no automatic scaling of the scanner, and says it is experimental.
 *
 * Up to 0.3.0 it had an optional KEDA trigger that could not see waiting scans: scans are
 * queued with a priority, and BullMQ keeps those in a sorted set the trigger does not read.
 * The number of scanner pods is `scanner.replicaCount`, always. Read as text, as
 * helm-schema-copy.test.ts does.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';

const CHART = path.resolve(__dirname, '../../helm/codehardener');
const read = (rel: string) => readFileSync(path.join(CHART, rel), 'utf8');

describe('helm chart scanner scaling', () => {
  it('no chart file offers KEDA', () => {
    const files = ['Chart.yaml', 'values.yaml', ...readdirSync(path.join(CHART, 'templates')).map((f) => `templates/${f}`)];
    expect(files.length).toBeGreaterThan(5);
    expect(files.filter((f) => /keda/i.test(f) || /keda/i.test(read(f)))).toEqual([]);
  });

  it('the scanner Deployment always sets replicas from scanner.replicaCount', () => {
    expect(read('templates/scanner-deployment.yaml')).toMatch(/^spec:\n {2}replicas: \{\{ \.Values\.scanner\.replicaCount \}\}\n {2}selector:/m);
  });

  it('the chart says it is experimental', () => {
    expect(read('Chart.yaml')).toMatch(/^description: .*experimental/im);
  });
});
