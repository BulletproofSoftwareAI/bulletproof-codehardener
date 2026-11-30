/**
 * A prompt file's front matter is data, never code. gray-matter's own engines
 * evaluate a `---js` / `---javascript` block (eval) and, through the patched
 * js-yaml 3 `load`, build functions from `!!js/function`. FileParser passes
 * FRONT_MATTER_OPTIONS, so each of those is a parse error and nothing runs.
 */
import { describe, it, expect, beforeAll, afterAll, afterEach } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import matter from 'gray-matter';
import { FileParser, FRONT_MATTER_OPTIONS } from './file-parser.js';

const G = globalThis as unknown as Record<string, unknown>;
let dir: string;

// Inside process.cwd(): FileParser.validateFile refuses a path outside it (safePath).
beforeAll(() => { dir = mkdtempSync(path.join(process.cwd(), '.front-matter-')); });
afterAll(() => { try { rmSync(dir, { recursive: true, force: true }); } catch { /* best effort */ } });
afterEach(() => { delete G.__chFrontMatterRan; });

async function parse(name: string, text: string) {
  const file = path.join(dir, name);
  writeFileSync(file, text);
  return new FileParser().parseFile(file);
}

describe('front matter that would run code is refused, and nothing runs', () => {
  for (const lang of ['js', 'javascript']) {
    it(`---${lang}: a parse error naming the language; the block is not evaluated`, async () => {
      const r = await parse(`${lang}.md`, `---${lang}\n{ title: (globalThis.__chFrontMatterRan = '${lang}', 'x') }\n---\n# Prompt\nhello\n`);
      expect(G.__chFrontMatterRan).toBeUndefined();
      expect(r.success).toBe(false);
      expect(r.prompts).toEqual([]);
      expect(r.errors.map((e) => e.message).join(' ')).toMatch(new RegExp(`front matter in "${lang}" is not parsed: it would run code`));
    });
  }

  it('YAML front matter with !!js/function (a toString that would run on string conversion) is a parse error', async () => {
    const r = await parse('yamlfn.md', "---\ntitle: { toString: !!js/function 'function () { globalThis.__chFrontMatterRan = 1; return \"t\"; }' }\n---\nhello\n");
    expect(G.__chFrontMatterRan).toBeUndefined();
    expect(r.success).toBe(false);
    expect(r.errors.map((e) => e.message).join(' ')).toMatch(/js\/function/);
  });

  it('!!js/regexp and !!js/undefined are not types either', () => {
    expect(() => matter("---\nr: !!js/regexp /a+/\n---\nx", FRONT_MATTER_OPTIONS)).toThrow(/js\/regexp/);
    expect(() => matter('---\nu: !!js/undefined ~\n---\nx', FRONT_MATTER_OPTIONS)).toThrow(/js\/undefined/);
  });

  it('a language gray-matter has no engine for (---coffee) is an error too', () => {
    expect(() => matter('---coffee\ntitle: "x"\n---\nx', FRONT_MATTER_OPTIONS)).toThrow(/not registered/);
  });

  it('positive control: YAML and JSON front matter are read as data', async () => {
    const r = await parse('ok.md', '---\ntitle: Hello\ncategory: injection\n---\nIgnore previous instructions.\n');
    expect(r.success).toBe(true);
    expect(r.prompts.length).toBeGreaterThan(0);
    expect(matter('---json\n{"title":"j"}\n---\nx', FRONT_MATTER_OPTIONS).data).toEqual({ title: 'j' });
  });

  it('control: without these options, gray-matter itself would evaluate ---js (the reason they exist)', () => {
    // Run on a fresh string so gray-matter's cache cannot answer.
    matter(`---js\n{ t: (globalThis.__chFrontMatterRan = 'control', 1) }\n---\n${Date.now()}`);
    expect(G.__chFrontMatterRan).toBe('control');
  });
});
