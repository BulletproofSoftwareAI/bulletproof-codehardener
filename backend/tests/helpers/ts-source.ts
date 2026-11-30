/**
 * Source-text helpers for STRUCTURAL tests — assertions about what the code
 * does, not about what its comments say.
 *
 * WHY THIS IS NOT A REGEX (INC-H).
 *
 * Every naive approach to "does this file reference X" was tried and failed on
 * this codebase, which comments heavily and quotes identifiers in prose:
 *
 *   - Plain `src.includes('llmVerifyEnabled')` matches the sentence "the gate
 *     must not know about `llmVerifyEnabled`" in the very comment explaining
 *     why it does not. The assertion then fails on a file that is correct.
 *   - `ts.createScanner` standalone has no parser context: it cannot tell a
 *     regex from a division, and a BACKTICK INSIDE A COMMENT desynchronizes it
 *     into consuming the rest of the file as a template literal.
 *
 * Using the real parser and walking to leaf tokens is the only version that
 * holds: leaf `getText()` excludes leading trivia, so comments drop by
 * construction — provided the JSDoc subtree is skipped explicitly, because
 * JSDoc nodes are attached as CHILDREN and a naive leaf walk pulls `/** ... *​/`
 * body text straight back in.
 */

import ts from 'typescript';

/**
 * The file's text with comments and PLAIN QUOTED STRINGS removed, keeping
 * template-literal contents.
 *
 * The string/template distinction is deliberate. A tagged SQL template
 * (`` sql`p.some_column` ``) ADDRESSES A DATABASE COLUMN and must remain
 * visible; a quoted help string mentioning the same name does not. Keeping all
 * template literals (not only tagged ones) is the conservative direction — it
 * can produce extra failures, never a false pass.
 */
export function stripCommentsAndPlainStrings(fileName: string, source: string): string {
  const sf = ts.createSourceFile(
    fileName,
    source,
    ts.ScriptTarget.Latest,
    /* setParentNodes */ true,
  );
  const kept: string[] = [];

  const visit = (node: ts.Node): void => {
    if (node.kind >= ts.SyntaxKind.FirstJSDocNode && node.kind <= ts.SyntaxKind.LastJSDocNode) {
      return;
    }
    const children = node.getChildren(sf);
    if (children.length === 0) {
      if (node.kind !== ts.SyntaxKind.StringLiteral) kept.push(node.getText(sf));
      return;
    }
    for (const child of children) visit(child);
  };

  visit(sf);
  return kept.join(' ');
}

/** True when `identifier` appears in a CODE position — not in a comment or a quoted string. */
export function referencesInCode(fileName: string, source: string, identifier: string): boolean {
  return stripCommentsAndPlainStrings(fileName, source).includes(identifier);
}

/**
 * True when the file contains an actual CALL to `name` — `name(...)` — as
 * opposed to merely mentioning it.
 *
 * Added after a negative control caught the string-matching version being
 * VACUOUS: `referencesInCode(src, 'resolveConsent')` is satisfied by the
 * `import { resolveConsent }` line alone, so a stage that imported the gate and
 * then deleted the call still passed. An import is not a call, and "the stage
 * consults the gate" is a claim about calls.
 *
 * Walks the AST rather than the token stream so `foo(` inside a string or a
 * comment cannot count, and so `a.foo()` is distinguished from `foo()`.
 */
export function callsFunction(fileName: string, source: string, name: string): boolean {
  const sf = ts.createSourceFile(fileName, source, ts.ScriptTarget.Latest, true);
  let found = false;

  const visit = (node: ts.Node): void => {
    if (found) return;
    if (ts.isCallExpression(node)) {
      const callee = node.expression;
      if (ts.isIdentifier(callee) && callee.text === name) {
        found = true;
        return;
      }
      // `gate.resolveConsent(...)` counts too — same function, namespaced import.
      if (ts.isPropertyAccessExpression(callee) && callee.name.text === name) {
        found = true;
        return;
      }
    }
    ts.forEachChild(node, visit);
  };

  visit(sf);
  return found;
}
