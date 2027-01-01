/**
 * n8n-templates/pr-open-scan.json asks the execute route only for scanners it runs.
 *
 * POST /internal/scanners/execute runs ONE scanner per call and answers 400 to any name that is
 * not in SCANNER_MAP. The template's code node is run here as n8n runs it (once, for all items);
 * n8n itself is not started.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { PROFILE_SCANNERS, SCANNER_MAP } from './services/scanners/pipeline.js';

interface Node { name: string; type: string; parameters: Record<string, any> }
const template = JSON.parse(readFileSync(path.resolve(__dirname, '../../n8n-templates/pr-open-scan.json'), 'utf8')) as {
  nodes: Node[]; connections: Record<string, { main: Array<Array<{ node: string }>> }>;
};
const nodeOf = (type: string) => template.nodes.find((n) => n.type === `n8n-nodes-base.${type}`)!;

const EVENT = {
  action: 'opened',
  repository: { full_name: 'acme/app' },
  pull_request: { number: 7, head: { ref: 'feature/x' }, user: { login: 'dev' } },
};

describe('n8n pull-request template', () => {
  it('asks for each scanner of the pr profile, one per call, by a name the route knows', () => {
    const run = new Function('$input', nodeOf('code').parameters.jsCode as string) as (input: unknown) => Array<{ json: Record<string, unknown> }>;
    const items = run({ first: () => ({ json: { body: EVENT } }) });
    expect(items.map((i) => i.json.scanner)).toEqual(PROFILE_SCANNERS.pr);
    for (const { json } of items) {
      expect(Object.hasOwn(SCANNER_MAP, json.scanner as string)).toBe(true);
      expect(json).toMatchObject({ projectId: 'acme/app', branch: 'feature/x', userId: 'dev', profile: 'pr' });
    }
    expect(new Set(items.map((i) => i.json.scanId)).size).toBe(1);
  });

  it('lets opened, reopened and updated pull requests through, and no other event', () => {
    const { rightValue } = nodeOf('if').parameters.conditions.conditions[0] as { rightValue: string };
    const passes = ['opened', 'reopened', 'synchronize', 'closed', 'labeled'].filter((a) => new RegExp(rightValue).test(a));
    expect(passes).toEqual(['opened', 'reopened', 'synchronize']);
  });

  it('says on its canvas that it does not scan the pull request', () => {
    expect(nodeOf('stickyNote').parameters.content).toContain("does **not** check out or scan the pull request's code, and it stores no findings");
  });

  it('every connection names a node that exists', () => {
    const names = new Set(template.nodes.map((n) => n.name));
    const used = Object.entries(template.connections).flatMap(([from, c]) => [from, ...c.main.flat().map((t) => t.node)]);
    expect(used.filter((n) => !names.has(n))).toEqual([]);
  });
});
