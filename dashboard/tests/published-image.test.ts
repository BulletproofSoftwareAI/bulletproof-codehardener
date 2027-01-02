/**
 * One published dashboard image serves every install: nothing may fix the API address in
 * it, and every way to run it must pass the address at start.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { describe, expect, it } from 'vitest';

const read = (file: string) => readFileSync(path.join(__dirname, '..', '..', file), 'utf8');

/** The `dashboard:` service of a Compose file, without comment lines. */
function dashboardService(file: string): string {
  const match = read(file).match(/^ {2}dashboard:\n((?: {3,}.*\n|\n| {2}#.*\n)*)/m);
  expect(match, `no dashboard service in ${file}`).not.toBeNull();
  return match![1]!.split('\n').filter((line) => !line.trim().startsWith('#')).join('\n');
}

describe('the published dashboard image', () => {
  it('has no API address built in', () => {
    expect(read('dashboard/Dockerfile')).toMatch(/^ARG NEXT_PUBLIC_API_URL=$/m);
    expect(read('.github/workflows/release-images.yml')).not.toMatch(/build-args/);
  });

  it('is built and published by the release workflow, from its own folder', () => {
    const workflow = read('.github/workflows/release-images.yml');
    const lists = workflow.match(/^ +image: \[.*\]$/gm) ?? [];
    expect(lists).toHaveLength(2); // build, and the multi-platform tag
    for (const list of lists) expect(list).toMatch(/\bdashboard\b/);
    expect(workflow).toMatch(
      /- image: dashboard\n +context: \.\/dashboard\n +file: dashboard\/Dockerfile\n +target: runner\n/
    );
    expect(workflow).toContain('context: ${{ matrix.context }}');
    expect(read('dashboard/Dockerfile')).toMatch(/^FROM base AS runner$/m);
  });

  it.each(['docker-compose.yml', 'docker-compose.prod.yml'])('gets its address at start from %s', (file) => {
    const service = dashboardService(file);
    expect(service).toMatch(/^ {6}DASHBOARD_API_URL: /m);
    expect(service).not.toContain('NEXT_PUBLIC_API_URL');
  });

  it('is the image docker-compose.yml runs', () => {
    expect(dashboardService('docker-compose.yml')).toMatch(/^ {4}image: .*\/codehardener-dashboard:\$\{CH_VERSION:-/m);
  });
});
