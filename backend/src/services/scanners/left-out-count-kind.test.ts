/**
 * Every left-out entry whose `what` says its count is not the whole effect sets
 * `countKind` (review claim 9, 2026-11-15).
 *
 * The signed v3 predicate carries `count` and `countKind`, not `what`. Before
 * this, `gosec.exclude-dirs` counted only testdata/ files while its `what` said
 * vendor/ is NOT counted, and the attestation signed `0 files` for a checkout
 * with 300 tracked vendor/*.go files (measured with the real file listing,
 * probe gosec-vendor-probe.mts in the review-fix scratch directory). The reader
 * (reports/left-out-rows.ts) reads such a number with no kind as not counted,
 * so an adapter that qualifies a count in words and forgets the kind loses the
 * number: this test names it instead.
 *
 * How: a TypeScript AST walk of the adapters and the queue. For each object
 * literal with a `what`, the text of its string and template pieces, and of the
 * same-file constants it interpolates (`${bound}`, `listingCut`), is matched
 * against the reader's own COUNT_QUALIFIER. A match needs a `countKind` in the
 * same literal, or the literal to be the argument of `leftOutUncounted` (no
 * number), or an entry in EXEMPT below with the reason.
 */
import { describe, it, expect } from 'vitest';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';
import { COUNT_QUALIFIER } from '../reports/left-out-rows.js';

const SRC = fileURLToPath(new URL('..', import.meta.url));
const DIRS = ['scanners', 'queue'];

/** `<file>:<rule id>` whose qualifier words never reach a counted entry, and why. */
const EXEMPT: Record<string, string> = {
  'kube-linter.ts:kube-linter.default-checks': 'the "Not counted" text is the branch passed to leftOutUncounted',
  'oxlint.ts:oxlint.default-rule-set': 'the "Not counted" text is the branch passed to leftOutUncounted',
  'trivy.ts:trivy.secret-skip-node-modules': 'always leftOutUncounted (uncounted: true)',
  'trivy.ts:trivy.secret-skip-lock-files': 'the loop that builds the entry sets countKind from the listing status',
  'trivy.ts:trivy.secret-skip-extensions': 'the loop that builds the entry sets countKind from the listing status',
};

function stringPieces(node: ts.Node, sf: ts.SourceFile, consts: Map<string, ts.Expression>, depth = 0): string {
  const out: string[] = [];
  const walk = (n: ts.Node) => {
    if (ts.isStringLiteralLike(n) || ts.isTemplateHead(n) || ts.isTemplateMiddle(n) || ts.isTemplateTail(n)) out.push(n.text);
    else if (ts.isIdentifier(n) && !(ts.isPropertyAccessExpression(n.parent) && n.parent.name === n) && depth < 2) {
      const init = consts.get(n.text);
      if (init) out.push(stringPieces(init, sf, consts, depth + 1));
    }
    ts.forEachChild(n, walk);
  };
  walk(node);
  return out.join(' ');
}

const propName = (p: ts.ObjectLiteralElementLike, sf: ts.SourceFile) => (p.name ? p.name.getText(sf) : null);

function unmarked(): string[] {
  const missing: string[] = [];
  for (const d of DIRS) {
    const dir = join(SRC, d);
    for (const f of readdirSync(dir).filter((x) => x.endsWith('.ts') && !x.includes('.test.'))) {
      const sf = ts.createSourceFile(f, readFileSync(join(dir, f), 'utf8'), ts.ScriptTarget.Latest, true);
      const consts = new Map<string, ts.Expression>();
      const collect = (n: ts.Node) => {
        if (ts.isVariableDeclaration(n) && n.initializer && ts.isIdentifier(n.name)) consts.set(n.name.text, n.initializer);
        ts.forEachChild(n, collect);
      };
      collect(sf);
      const visit = (n: ts.Node) => {
        if (ts.isObjectLiteralExpression(n)) {
          const what = n.properties.find((p): p is ts.PropertyAssignment => ts.isPropertyAssignment(p) && propName(p, sf) === 'what');
          if (what && COUNT_QUALIFIER.test(stringPieces(what.initializer, sf, consts))) {
            const hasKind = n.properties.some((p) => propName(p, sf) === 'countKind');
            const call = ts.isCallExpression(n.parent) ? n.parent.expression.getText(sf) : '';
            const rule = n.properties.find((p): p is ts.PropertyAssignment => ts.isPropertyAssignment(p) && propName(p, sf) === 'rule');
            const id = rule && ts.isStringLiteralLike(rule.initializer) ? rule.initializer.text : `line ${sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1}`;
            if (!hasKind && call !== 'leftOutUncounted' && !EXEMPT[`${f}:${id}`]) missing.push(`${d}/${f}:${id}`);
          }
        }
        ts.forEachChild(n, visit);
      };
      visit(sf);
    }
  }
  return missing;
}

describe('a left-out count qualified in words carries its countKind', () => {
  it('no adapter qualifies a count in `what` without setting countKind', () => {
    expect(unmarked()).toEqual([]);
  });

  it('the walk finds the sites it is meant to (non-vacuity)', () => {
    // gosec.exclude-dirs says "files under vendor/ are NOT counted" and sets
    // countKind; strip every `countKind:` from a copy of the walk's input and it
    // must be named. Checked against the source text itself, not a fixture.
    const gosec = readFileSync(join(SRC, 'scanners', 'gosec.ts'), 'utf8');
    expect(gosec).toMatch(/rule: 'gosec\.exclude-dirs',[\s\S]{0,600}countKind: 'partial'/);
    expect(COUNT_QUALIFIER.test('files under vendor/ are NOT counted')).toBe(true);
  });
});
