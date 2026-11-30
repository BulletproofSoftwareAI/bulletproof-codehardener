/**
 * INC-A — containment of host `claude` CLI execution.
 *
 * WHAT THIS ENFORCES
 * ------------------
 * PRD §2 HARD CONSTRAINT #2: the working directory is the vector. A scan target's
 * own `.claude/settings.json` with a `hooks.SessionStart` entry executes a host
 * command as the operator the moment a CLI session starts with that target as its
 * cwd — measured, and reproduced twice (see scripts/claude-bridge.mjs:14-33 for the
 * four-arm table). PRD §2.3 additionally forbids pointing the CLI's own file tools
 * at a scan target, which the directory-add flag does by definition.
 *
 * `scripts/llm-scan-local.py:249-255` did exactly the forbidden thing: it spawned
 * the host binary with the scan target added to its tool scope, with no `cwd=`
 * argument (so the child inherited the caller's cwd) and with none of the three
 * measured mitigations. It had no callers, so it was inert to the product — but it
 * was reachable by hand by any operator. It is now deleted.
 *
 * THIS SUITE EXISTS SO IT STAYS DELETED. It is a repository-wide invariant, not a
 * regression test for one file: any NEW spawn of the host binary, in any file this
 * walk covers (see `isScannable` — source extensions, `package.json`, and the
 * extensionless build files `Makefile`/`Dockerfile*`), fails here unless it is the
 * one sanctioned bridge — and the bridge itself is
 * held to its measured mitigations, so nobody can quietly drop `--safe-mode` and
 * leave the allowlist entry behind.
 *
 * WHY IT IS NOT A GREP
 * --------------------
 * The obvious acceptance check — grep for a spawn API and the binary name on one
 * line — CANNOT see this artifact. In the pre-fix source the call opened on line 249
 * and the argv array was on line 250. T-A5 below proves that: it asserts the
 * single-line grep finds nothing while this detector finds the call. Every rule here
 * works on multi-line, balanced-paren call spans over comment-stripped source.
 *
 * KNOWN AND DELIBERATE LIMITATION
 * -------------------------------
 * Comments and Python docstrings are stripped before analysis, so PROSE describing
 * an attack is not a violation. That is required, not incidental: scripts/
 * claude-bridge.mjs:110 and claude-bridge-client.ts:83 document the exact hostile
 * flags they reject, and scripts/llm-scan-local.py records the removed call verbatim
 * so the history is not lost. A detector that cannot tell documentation from code
 * gets weakened within a week. The consequence is that this suite proves no
 * EXECUTABLE path exists; it does not and cannot prove nobody wrote about one.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync, readdirSync, statSync, existsSync } from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';

/** From `backend/src/services/scanners/`, four levels up is the repo root.
 *  Same derivation as llm-prompt-contract.test.ts:36. */
const REPO_ROOT = path.resolve(__dirname, '../../../..');

/**
 * The ONLY sanctioned spawn of the host binary in this repository.
 *
 * scripts/claude-bridge.mjs is the compliant implementation of this very control:
 * a freshly created empty cwd (never target-derived), `--safe-mode`,
 * `--setting-sources user`, `--strict-mcp-config`, and no directory-add flag. It is
 * allowlisted BY PATH and then held to those invariants by T-A2 — an allowlist
 * without invariants would just be a hole with a comment on it.
 */
const SANCTIONED_SPAWN_SITES = new Set(['scripts/claude-bridge.mjs']);

/**
 * The MEASUREMENT HARNESS — the second, and only other, place in this repository
 * that starts the host binary.
 *
 * claude-bridge.security.test.ts:924 deliberately runs the CLI with `cwd` set to a
 * hostile fixture. That is not an oversight: it is the POSITIVE CONTROL that proves
 * the CR-03 fixture still detonates, without which every containment arm in that
 * suite passes vacuously. It is also an adversarial corpus, so it legitimately
 * contains the hostile flag strings it asserts the bridge rejects.
 *
 * A blanket ban would have deleted the evidence that the threat is real. It is
 * therefore exempted from the text rules and held to STRUCTURAL invariants instead
 * (T-A2b): the spawn count is pinned, the ungated probe may not carry a cwd, and the
 * hostile-cwd spawn must sit behind the opt-in gate with a confinement assertion
 * immediately before it.
 *
 * OPERATOR NOTE: this exemption is a judgement call made during INC-A and is flagged
 * for ratification. Read literally, "no code path may invoke the CLI against a
 * target-derived cwd" outlaws this file. The narrow reading — that a self-created,
 * env-gated, confinement-checked temp fixture is not a scan target — is what is
 * implemented here.
 */
const MEASUREMENT_HARNESS = 'backend/src/services/scanners/claude-bridge.security.test.ts';

const SCANNED_EXTENSIONS = new Set([
  '.py', '.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.sh', '.bash', '.yml', '.yaml',
]);

/**
 * Skipped by BASENAME, at any depth. Every name here denotes build output or a
 * package cache wherever it appears in this repository — verified, not assumed.
 */
const SKIP_DIRS = new Set([
  '.git', 'node_modules', 'dist', 'build', '.next', 'coverage', '__pycache__',
  '.venv', 'venv', '.turbo', '.cache',
]);

/**
 * Skipped by REPO-ROOT-RELATIVE PATH, exactly. This set exists because `reports`
 * was in SKIP_DIRS and matched by basename — which silently excluded ELEVEN files
 * of shipped source: `backend/src/services/reports/` (9) and
 * `dashboard/src/app/reports/` (2). A repository-wide invariant that drops shipped
 * source on an accidental name collision is not repository-wide, and it is the same
 * overclaiming-assertion defect the EXTENSIONLESS_SCANNED note below describes. The
 * walk went from 513 files to 524 when this was anchored.
 *
 * The top-level `reports/` directory is still skipped, and deliberately: it holds
 * GENERATED scanner output (`reports/inc1/`, `reports/llm-scan-ab/`, both partly
 * gitignored — see .gitignore:44-51). Raw scanner output legitimately quotes the
 * hostile code it found, so scanning it would flag the evidence rather than the
 * artifact — the same reason comments are stripped.
 *
 * Anchored paths, not basenames, so a future `src/.../reports/` cannot inherit this
 * exclusion by name.
 */
const SKIP_PATHS = new Set(['reports']);

const MAX_FILE_BYTES = 2 * 1024 * 1024;

type Violation = { file: string; line: number; rule: string; detail: string };

// ─── comment stripping ────────────────────────────────────────────────────────
//
// Replaces comment bytes with spaces and KEEPS newlines, so every byte offset in
// the stripped text still maps to the same line in the original. String literals
// are tracked so a `#` or `//` inside a string is not mistaken for a comment.

type CommentStyle = 'c' | 'py' | 'sh';

function commentStyle(ext: string): CommentStyle {
  if (ext === '.py') return 'py';
  if (ext === '.sh' || ext === '.bash' || ext === '.yml' || ext === '.yaml') return 'sh';
  return 'c';
}

function stripComments(src: string, style: CommentStyle): string {
  const out = src.split('');
  const blank = (from: number, to: number) => {
    for (let k = from; k < to && k < out.length; k++) if (out[k] !== '\n') out[k] = ' ';
  };

  let i = 0;
  while (i < src.length) {
    const c = src[i];
    const next = src[i + 1] ?? '';

    // ---- string literals -----------------------------------------------------
    if (style === 'py' && (src.startsWith('"""', i) || src.startsWith("'''", i))) {
      const q = src.slice(i, i + 3);
      const end = src.indexOf(q, i + 3);
      // A python docstring is prose, not code: blank it like a comment.
      const stop = end === -1 ? src.length : end + 3;
      blank(i, stop);
      i = stop;
      continue;
    }
    if (c === '"' || c === "'" || (style === 'c' && c === '`')) {
      const quote = c;
      // Single quotes in sh take no escapes; everything else does.
      const escapes = !(style === 'sh' && quote === "'");
      i++;
      while (i < src.length) {
        if (escapes && src[i] === '\\') { i += 2; continue; }
        if (src[i] === quote) { i++; break; }
        // Unterminated single-line literal: bail at EOL for c/sh so one stray
        // quote cannot swallow the rest of the file.
        if (src[i] === '\n' && !(style === 'c' && quote === '`')) break;
        i++;
      }
      continue;
    }

    // ---- comments ------------------------------------------------------------
    if (style === 'c' && c === '/' && next === '/') {
      const eol = src.indexOf('\n', i);
      const stop = eol === -1 ? src.length : eol;
      blank(i, stop);
      i = stop;
      continue;
    }
    if (style === 'c' && c === '/' && next === '*') {
      const end = src.indexOf('*/', i + 2);
      const stop = end === -1 ? src.length : end + 2;
      blank(i, stop);
      i = stop;
      continue;
    }
    if ((style === 'py' || style === 'sh') && c === '#') {
      // In sh, `#` only starts a comment at a word boundary (`${VAR#pat}` is not
      // a comment). In python it always does outside a string.
      const prev = i === 0 ? '\n' : src[i - 1];
      if (style === 'py' || /[\s;|&(]/.test(prev) || prev === '\n') {
        const eol = src.indexOf('\n', i);
        const stop = eol === -1 ? src.length : eol;
        blank(i, stop);
        i = stop;
        continue;
      }
    }

    i++;
  }
  return out.join('');
}

const lineOf = (src: string, index: number) => src.slice(0, index).split('\n').length;

// ─── rule 1: execution of the host binary ─────────────────────────────────────

/**
 * Process-spawning APIs across Python and JS/TS. The bare forms (`run(`, `exec(`)
 * are intentionally included; the negative lookbehind rejects unrelated method
 * calls like `db.run(`, and a span only becomes a violation if it also names the
 * host binary, so the false-positive surface is effectively nil.
 */
const SPAWN_CALL_RE =
  /(?<![\w$.])(?:(?:subprocess|os|child_process|childProcess|cp|proc|Bun|Deno|execa)\s*\.\s*)?(?:run|Popen|call|check_call|check_output|getoutput|system|popen|spawn|spawnSync|spawnv|spawnvp|exec|execSync|execFile|execFileSync|execv|execvp|execve|execa|execaSync|execaCommand|Command)\s*\(/g;

/**
 * Names the host binary as an argv token. Three shapes:
 *   1. a quoted token that IS the binary — `"claude"` or `"/usr/local/bin/claude"`.
 *      Anchored on both quotes, so the model id `"claude-sonnet-4-5-20250929"`
 *      does NOT match (T-A4 pins this).
 *   2. a conventional binary-path variable — CLAUDE_BIN and friends.
 *   3. a shell command string — `"claude -p ..."`. Requires whitespace before the
 *      flag, so hyphenated model ids again do not match.
 */
const CLAUDE_ARGV_RE =
  /(['"`])(?:[^'"`\n]*\/)?claude\1|(?<![\w$])CLAUDE_(?:BIN|CLI|PATH|CMD|EXE|EXECUTABLE)(?![\w$])|['"`][^'"`\n]*(?<![\w-])claude\s+-/;

/** Balanced-paren, MULTI-LINE argument span. This is what a grep cannot do. */
function callSpan(src: string, openIdx: number, maxLen = 8000): string {
  let depth = 0;
  let quote = '';
  const limit = Math.min(src.length, openIdx + maxLen);
  for (let i = openIdx; i < limit; i++) {
    const c = src[i];
    if (quote) {
      if (c === '\\') { i++; continue; }
      if (c === quote) quote = '';
      continue;
    }
    if (c === '"' || c === "'" || c === '`') { quote = c; continue; }
    if (c === '(') depth++;
    else if (c === ')') { depth--; if (depth === 0) return src.slice(openIdx, i + 1); }
  }
  return src.slice(openIdx, limit);
}

type SpawnSpan = { index: number; line: number; span: string };

/** Every call span in `stripped` that starts the host binary. */
function claudeSpawnSpans(stripped: string): SpawnSpan[] {
  const spans: SpawnSpan[] = [];
  SPAWN_CALL_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = SPAWN_CALL_RE.exec(stripped)) !== null) {
    const open = stripped.indexOf('(', m.index);
    if (open === -1) continue;
    const span = callSpan(stripped, open);
    if (!CLAUDE_ARGV_RE.test(span)) continue;
    spans.push({ index: m.index, line: lineOf(stripped, m.index), span });
  }
  return spans;
}

function findSpawnSites(stripped: string, file: string): Violation[] {
  return claudeSpawnSpans(stripped).map((s) => ({
    file,
    line: s.line,
    rule: 'claude-binary-spawn',
    detail: `executes the host binary: ${s.span.replace(/\s+/g, ' ').slice(0, 160)}`,
  }));
}

// ─── rule 2: shell-level invocation ───────────────────────────────────────────

/** Executable word of each command on a shell line. `command -v claude` resolves
 *  a path and does not execute it, so its executable word is `command`. */
function shellCommandWords(line: string): string[] {
  const words: string[] = [];
  for (let seg of line.split(/\|\||&&|[;|&]|\$\(|`|\(|\)|\{|\}/)) {
    seg = seg.trim();
    for (;;) {
      const before = seg;
      seg = seg.replace(/^[A-Za-z_][A-Za-z0-9_]*=(?:"[^"]*"|'[^']*'|\S*)\s+/, '');
      seg = seg.replace(
        /^(?:exec|eval|sudo|nohup|env|time|command|builtin|xargs|then|do|else|elif|if|while|until|return)\s+/,
        '',
      );
      if (seg === before) break;
    }
    const first = seg.split(/\s+/)[0] ?? '';
    if (first) words.push(first.replace(/^["']+|["']+$/g, ''));
  }
  return words;
}

const isClaudeExecutable = (word: string) =>
  path.basename(word) === 'claude' || /^\$\{?CLAUDE_(?:BIN|CLI|PATH|CMD)\}?$/.test(word);

function findShellInvocations(stripped: string, file: string, ext: string): Violation[] {
  const found: Violation[] = [];
  const shellish = ext === '.sh' || ext === '.bash';
  const yamlish = ext === '.yml' || ext === '.yaml';
  if (!shellish && !yamlish) return found;

  stripped.split('\n').forEach((raw, idx) => {
    // YAML `run:` / `command:` / `entrypoint:` bodies are shell.
    const line = yamlish ? raw.replace(/^\s*-?\s*(?:run|command|entrypoint|args)\s*:\s*/, '') : raw;
    const hit =
      (shellish && shellCommandWords(line).some(isClaudeExecutable)) ||
      /(?:^|[\s;|&(])claude\s+-/.test(line);
    if (hit) {
      found.push({
        file,
        line: idx + 1,
        rule: 'claude-shell-invocation',
        detail: `shell line invokes the host binary: ${raw.trim().slice(0, 160)}`,
      });
    }
  });
  return found;
}

// ─── rule 3: the directory-add flag ───────────────────────────────────────────
//
// PRD §2.3 forbids pointing the CLI's own file tools at a scan target. The flag
// that does that is banned outright in executable source — including inside the
// sanctioned bridge, which passes because its only mentions are in comments.

/**
 * Assembled rather than written as a literal, for one reason: this detector scans
 * its own source, and a rule whose own definition trips it is a rule someone
 * deletes. This is a secondary net — the primary rule (`claude-binary-spawn`) does
 * not depend on the flag's spelling at all, so evading this string still leaves the
 * execution itself detected.
 */
const ADD_DIR_FLAG = ['--add', 'dir'].join('-');

function findAddDirFlag(stripped: string, file: string): Violation[] {
  const found: Violation[] = [];
  const re = new RegExp(ADD_DIR_FLAG, 'g');
  let m: RegExpExecArray | null;
  while ((m = re.exec(stripped)) !== null) {
    found.push({
      file,
      line: lineOf(stripped, m.index),
      rule: 'add-dir-flag',
      detail: 'grants the host CLI file-tool access to a directory (PRD §2.3)',
    });
  }
  return found;
}

// ─── scanner ──────────────────────────────────────────────────────────────────

// ─── rule 4: npm scripts ──────────────────────────────────────────────────────
//
// `package.json` is an execution vector — `npm run <name>` is a shell. It is not a
// scanned extension (its contents are data, not code), so its `scripts` values are
// read as shell commands specifically.

function findManifestScripts(source: string, file: string): Violation[] {
  let scripts: Record<string, unknown> = {};
  try {
    const parsed = JSON.parse(source) as { scripts?: Record<string, unknown> };
    scripts = parsed.scripts ?? {};
  } catch {
    return []; // not parseable JSON: nothing executable to assert about
  }
  const found: Violation[] = [];
  for (const [name, cmd] of Object.entries(scripts)) {
    if (typeof cmd !== 'string') continue;
    const invokes =
      shellCommandWords(cmd).some(isClaudeExecutable) || /(?:^|[\s;|&("'])claude\s+-/.test(cmd);
    if (invokes || cmd.includes(ADD_DIR_FLAG)) {
      const keyIdx = source.indexOf(`"${name}"`);
      found.push({
        file,
        line: keyIdx === -1 ? 1 : lineOf(source, keyIdx),
        rule: 'claude-npm-script',
        detail: `npm script "${name}" invokes the host binary: ${cmd.slice(0, 160)}`,
      });
    }
  }
  return found;
}

// ─── scanner ──────────────────────────────────────────────────────────────────


/**
 * EXTENSIONLESS BUILD FILES are shell too.
 *
 * Found by the INC-A validation gate, which the builder did not disclose: the walk
 * keyed purely on file EXTENSION plus `package.json`, so `Makefile` and
 * `Dockerfile*` were never opened. Both execute shell — a `RUN claude ...` layer or
 * a make recipe is as much a host-CLI execution path as a `subprocess.run`, and a
 * Dockerfile is the one place a directory-add flag would look unremarkable.
 * (Prose, not the literal: this file is scanned by its own rules with no
 * self-exemption, so writing the flag here would flag the detector itself.)
 *
 * The repo is currently CLEAN on all five (root `Makefile`, `backend/Dockerfile`,
 * `backend/Dockerfile.scanner`, `dashboard/Dockerfile`, `marketing/Dockerfile`), so
 * this closed no live violation. It was fixed anyway because T-A1 asserts a
 * REPOSITORY-WIDE invariant, and an invariant that quietly excludes a file class is
 * the same overclaiming-assertion defect this suite exists to catch. A gap that is
 * inert today is still a gap the next commit can walk into.
 */
const EXTENSIONLESS_SCANNED = new Set(['Makefile', 'makefile', 'GNUmakefile']);

function isScannable(name: string): boolean {
  if (SCANNED_EXTENSIONS.has(path.extname(name))) return true;
  if (name === 'package.json') return true;
  if (EXTENSIONLESS_SCANNED.has(name)) return true;
  // `Dockerfile`, `Dockerfile.scanner`, `Dockerfile.prod`, …
  return name === 'Dockerfile' || name.startsWith('Dockerfile.');
}

const isManifest = (relPath: string) => path.basename(relPath) === 'package.json';

function scanSource(source: string, relPath: string): Violation[] {
  if (isManifest(relPath)) return findManifestScripts(source, relPath);

  const ext = path.extname(relPath);
  const stripped = stripComments(source, commentStyle(ext));
  const violations: Violation[] = [
    ...findSpawnSites(stripped, relPath),
    ...findShellInvocations(stripped, relPath, ext),
    ...findAddDirFlag(stripped, relPath),
  ];
  return violations.filter((v) => !isExempt(relPath, v.rule));
}

/**
 * Exemptions are narrow, named, and each is replaced by a stronger structural
 * assertion (T-A2 / T-A2b) — never by silence.
 */
function isExempt(relPath: string, rule: string): boolean {
  // The bridge must spawn the binary; it must still never pass the flag.
  if (SANCTIONED_SPAWN_SITES.has(relPath)) return rule !== 'add-dir-flag';
  if (relPath === MEASUREMENT_HARNESS) return true;
  return false;
}

function listSourceFiles(dir: string, acc: string[] = []): string[] {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.isSymbolicLink()) continue;
    const abs = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      const rel = path.relative(REPO_ROOT, abs).split(path.sep).join('/');
      if (!SKIP_DIRS.has(entry.name) && !SKIP_PATHS.has(rel)) listSourceFiles(abs, acc);
    } else if (entry.isFile() && isScannable(entry.name)) {
      acc.push(abs);
    }
  }
  return acc;
}

function scanRepository(): { violations: Violation[]; fileCount: number; scanned: string[] } {
  const files = listSourceFiles(REPO_ROOT);
  const violations: Violation[] = [];
  const scanned: string[] = [];
  for (const abs of files) {
    // consent-gate.test.ts writes a temporary fixture into src and deletes it
    // (__h2_fixture.ts) while other test files run: a listed file may be gone.
    let text: string;
    try {
      if (statSync(abs).size > MAX_FILE_BYTES) continue;
      text = readFileSync(abs, 'utf8');
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === 'ENOENT') continue;
      throw e;
    }
    const rel = path.relative(REPO_ROOT, abs).split(path.sep).join('/');
    scanned.push(rel);
    violations.push(...scanSource(text, rel));
  }
  return { violations, fileCount: files.length, scanned };
}

const render = (v: Violation[]) => v.map((x) => `  ${x.file}:${x.line}  [${x.rule}] ${x.detail}`).join('\n');

// ─────────────────────────────────────────────────────────────────────────────
describe('INC-A — no unsanctioned execution of the host claude CLI', () => {
  it('T-A1: the repository contains no forbidden host-CLI execution path', () => {
    const { violations, fileCount } = scanRepository();
    expect(fileCount).toBeGreaterThan(300); // the walk actually walked
    expect(violations, `INC-A containment violations:\n${render(violations)}`).toEqual([]);
  });

  it('T-A1b: the walk reaches shipped source under directories named like build output', () => {
    // The `reports` basename skip excluded these ELEVEN files for the life of this
    // suite. They were never under the detector, and it passed anyway — which is what
    // an unasserted exclusion buys you. Asserting the coverage, not just removing the
    // skip, is what stops the one-word regression that puts it back.
    const { scanned } = scanRepository();
    const covered = new Set(scanned);
    for (const f of [
      'backend/src/services/reports/markdown-generator.ts',
      'backend/src/services/reports/sarif-generator.ts',
      'backend/src/services/reports/compliance-generator.ts',
      'backend/src/services/reports/coverage-state.ts',
      'backend/src/services/reports/disposition-data.ts',
      'dashboard/src/app/reports/page.tsx',
    ]) {
      expect(existsSync(path.join(REPO_ROOT, f)), `${f} moved — update this list`).toBe(true);
      expect(covered.has(f), `${f} is shipped source but the walk skipped it`).toBe(true);
    }

    // And the anchored exclusion still holds: generated scanner output stays out.
    expect(scanned.filter((f) => f.startsWith('reports/'))).toEqual([]);
  });

  it('T-A2: the one sanctioned spawn site still carries every measured mitigation', () => {
    // If this file is renamed or deleted, the allowlist entry above is stale and
    // must be revisited — so assert its existence rather than skipping.
    const rel = [...SANCTIONED_SPAWN_SITES][0];
    const abs = path.join(REPO_ROOT, rel);
    expect(existsSync(abs), `${rel} is allowlisted but absent`).toBe(true);

    const code = stripComments(readFileSync(abs, 'utf8'), 'c');

    // The three mitigations measured against the live CR-03 reproduction.
    expect(code).toContain('--safe-mode');
    expect(code).toContain('--setting-sources');
    expect(code).toContain('--strict-mcp-config');

    // cwd is the vector: it must come from a freshly created temp directory,
    // never from anything derived from a scan target.
    expect(code).toMatch(/cwd\s*=\s*mkdtempSync\(/);

    // And it must not hand the target to the CLI's own file tools.
    expect(findAddDirFlag(code, rel)).toEqual([]);
  });

  it('T-A2b: the measurement harness stays gated, confined, and countable', () => {
    const abs = path.join(REPO_ROOT, MEASUREMENT_HARNESS);
    expect(existsSync(abs), `${MEASUREMENT_HARNESS} is exempted but absent`).toBe(true);
    const code = stripComments(readFileSync(abs, 'utf8'), 'c');
    const spans = claudeSpawnSpans(code);

    // PINNED COUNT. This is what makes the exemption safe: a third spawn cannot be
    // added under cover of the exemption without turning this red and forcing a
    // deliberate decision. Update only with a reason.
    //
    // REASON FOR THE 924 -> 933 EDIT (INC-A2, 2026-08-07): offset only. INC-A2 added
    // three hostile-model arms to `HOSTILE_MODELS` in the harness (`-p`, `""`, and a
    // 65-character value — the arms CISO C1 names that the original seven did not
    // cover), which inserted 9 lines above this spawn site. The COUNT is unchanged at
    // two, which is the property this assertion exists to hold; no spawn was added,
    // removed or moved across the gate.
    //
    // REASON FOR THE [89, 933] -> [90, 959] EDIT (INC-I, 2026-08-10): offset only,
    // again. INC-I added to the harness above both sites: the pinned
    // `MCP_CONFIG_PATH`, four SEC-015 entries in `EXPECTED_ARGV`, a `symlinkSync`
    // import, and the INC-I hardening block. Verified before editing — still exactly
    // two `claude` spawns, both in the same form, still inside `skipIf(!REAL_CLI)`.
    // The COUNT is what this guards; the line numbers are only how it finds them.
    //
    // REASON FOR THE [90, 959] -> [90, 965] EDIT (INC-N, 2026-08-10): offset only.
    // INC-N added `--disallowedTools` plus its eight tool names to EXPECTED_ARGV
    // (REQ-SB-SEC-016), which sits above the second site. Re-verified: still
    // exactly two `claude` spawns, unchanged in form and still gated.
    //
    // WORTH KNOWING: INC-N also added a `claude --version` probe to the BRIDGE
    // (REQ-SB-SEC-023). It does not appear here and must not — this assertion
    // pins the MEASUREMENT HARNESS, and the bridge is the sanctioned spawner
    // (see the header note). The probe is separately held to the CR-03 controls
    // by its own arm in the bridge suite, after a first implementation inherited
    // the bridge's own cwd.
    // REASON FOR THE [90, 965] -> [90, 971] EDIT (INC-N, 2026-08-11): offset only.
    // Closing the pre-auth `/health` disclosure added three arms to the harness
    // (unauthenticated 401, route-enumeration 401, authenticated-without-`bin`)
    // and authenticated three existing liveness assertions, all above the second
    // site. Re-verified before editing: still exactly two `claude` spawns, both
    // unchanged in form, both inside `skipIf(!REAL_CLI)`. The COUNT is what this
    // guards — the assertion found two spans, which is why it reported a pair.
    // REASON FOR THE [92, 1160] -> [92, 1182] EDIT (F-17, 2026-10-10): offset only,
    // and only the SECOND number moved. F-17 added the `killAndWait` helper (+22
    // lines) beside `stopBridge`, far above the second site, so the harness waits for
    // the bridge to exit before a block's afterAll removes its temp root. Re-verified
    // before editing by grepping the harness at origin/main and at the change: still
    // exactly two host-CLI spawns; `:92` is the module-level `--version` presence
    // probe, and `:1182` is byte-identical to the old `:1160` and remains inside the
    // `describe.skipIf(!REAL_CLI)` block opening at `:1149`. No spawn was added,
    // moved or reshaped.
    //
    // PRIOR REASON, retained: [92, 1152] -> [92, 1160] EDIT (INC-J, 2026-08-16): offset only,
    // and only the SECOND number moved. INC-J switched the bridge to
    // `--output-format stream-json --verbose`, which added seven lines to
    // `EXPECTED_ARGV` (the two flags plus the note recording that `--verbose` is
    // REQUIRED by the format, verified in the shipped 2.1.233 binary) and one line to
    // the F-4 arm's header, both far above the second site. Re-verified before
    // editing by grepping the harness: still exactly two host-CLI spawns, both
    // unchanged in form; `:92` is the module-level `--version` presence probe and
    // `:1160` remains inside the `describe.skipIf(!REAL_CLI)` block. No spawn was
    // added, moved or reshaped, and INC-J added none — its new suite
    // (`claude-bridge.streamjson.test.ts`) spawns NODE running the bridge script and
    // never the CLI, which is why it needs no exemption here and takes none.
    //
    // PRIOR REASON, retained: [92, 1139] -> [92, 1152] EDIT (INC-N, 2026-08-15): offset only,
    // and only the SECOND number moved. Commit baae8ef8 (REQ-SB-SEC-039, the
    // transcript-residue tripwire) added the containment-flag assertions and the
    // re-gated real-CLI describe header above the second spawn site (+13 lines),
    // and REQ-SB-SEC-004 added its nonce arms below it. Re-verified before editing:
    // grepping the harness spawn call reports the second site at :1152, still
    // exactly two host-CLI spawns, both unchanged in form; `:92` is the module-level
    // `--version` presence probe, and `:1152` remains inside the
    // `describe.skipIf(!REAL_CLI)` block. No spawn was added, moved or reshaped.
    //
    // PRIOR REASON, retained: [92, 1116] -> [92, 1139] EDIT (INC-N, 2026-08-15): offset only,
    // and only the SECOND number moved. Wave 6 added the `MUT_DISALLOWED` mutation
    // and its explanation above the differential arm — the recalibration that made
    // the tools positive control able to fire again. Re-verified before editing:
    // still exactly two `claude` spawns, both unchanged in form; `:92` is the
    // module-level `--version` presence probe, and `:1139` remained inside the
    // `describe.skipIf(!REAL_CLI)` block. No spawn was added, moved or reshaped.
    //
    // PRIOR REASON, retained: [92, 1031] -> [92, 1116] (INC-N, 2026-08-11): offset only,
    // and only the SECOND number moved. Closing REQ-SB-SEC-025's vacuous disconnect
    // arm added a `signal` parameter to the `postTo` helper, and REQ-SB-SEC-012 added
    // four hostile arms (`--help` and `--plugin-url=` against `model`, plus AC-value
    // arms against the `targetDir`-shaped fields and `prompt`) — all above the second
    // site. Re-verified before editing: still exactly two `claude` spawns, both
    // unchanged in form; `:92` is the module-level `--version` presence probe covered
    // by the header note, and `:1116` remains inside the `describe.skipIf(!REAL_CLI)`
    // block opening at `:1083`. The COUNT is the property, not the offsets.
    //
    // PRIOR REASON, retained: [90, 991] -> [92, 1031] (INC-N, 2026-08-11): offset only,
    // and BOTH numbers moved this time. REQ-SB-SEC-002 added a `createHmac` import
    // and a `canonicalMessage` import at the top of the harness (+2, which is why
    // the FIRST span moved for the first time), and the signing helper plus the
    // twelve signature arms below it (+40). Re-verified before editing: still
    // exactly two `claude` spawns, both unchanged in form, both inside
    // `skipIf(!REAL_CLI)`.
    //
    // PRIOR REASON, retained: [90, 971] -> [90, 991] (INC-N, 2026-08-11): offset only.
    // Three arms added above the second site — the unauthenticated-exit-0 pair
    // (`claude -p` returns 0 with a login prompt on stdout) and SEC-023's warn-mode
    // arm — plus the audit-dir isolation guard and its comment block. Re-verified
    // before editing: still exactly two `claude` spawns, both unchanged in form,
    // both inside `skipIf(!REAL_CLI)`. The COUNT is the property; the assertion
    // reported a pair, which is how it found them.
    //
    // REASON FOR THE [92, 1182] -> [92, 1237] EDIT (0.2.2, portable AI transports,
    // 2026-11-14): offset only, and only the SECOND number moved. Added above the
    // second site in the harness: the `BUILTIN_PLUGIN_SETTINGS_LITERAL` constant and
    // its `--settings` entry in `EXPECTED_ARGV`, the
    // `ambientEnvWithoutClaudeCredentials` helper, and longer bodies for the two arms
    // that used to assert the API-key scrub. Re-verified by grepping the harness
    // before editing: still exactly two host-CLI spawns, `:92` (the module-level
    // `--version` presence probe) and `:1237`, the latter unchanged in form and still
    // inside `describe.skipIf(!REAL_CLI)`. No spawn was added, moved or reshaped.
    expect(spans.map((s) => s.line)).toEqual([92, 1237]);

    // The opt-in gate exists and is applied.
    expect(code).toMatch(/RUN_CLAUDE_BRIDGE_TESTS\s*===\s*'1'/);
    const gateIdx = code.indexOf('describe.skipIf(!REAL_CLI)');
    expect(gateIdx).toBeGreaterThan(-1);

    for (const s of spans) {
      // Neither spawn may hand the target to the CLI's file tools.
      expect(s.span).not.toContain(ADD_DIR_FLAG);

      if (s.index < gateIdx) {
        // Ungated: a presence probe only. It must not choose a working directory,
        // because cwd is the vector.
        expect(s.span, `ungated spawn at line ${s.line} sets a cwd`).not.toMatch(/\bcwd\b/);
      } else if (/\bcwd\b/.test(s.span)) {
        // Gated AND hostile-cwd: confinement must be asserted immediately before it,
        // so a mis-set path can never point a hook-bearing settings tree at a real
        // directory (the guard at claude-bridge.security.test.ts:265).
        const preamble = code.slice(Math.max(0, s.index - 400), s.index);
        expect(
          preamble,
          `hostile-cwd spawn at line ${s.line} is not preceded by a confinement assertion`,
        ).toContain('assertFixtureConfined(');
      }
    }
  });

  /**
   * THIS ARM IS EXPECTED TO BE RED. DO NOT DELETE IT TO GO GREEN.
   *
   * The OPERATOR NOTE at the top of this file flags the measurement-harness exemption
   * as "a judgement call made during INC-A ... flagged for ratification". As of
   * 2026-08-11 no ratification exists: `docs/security/residual-risks/` contains no
   * REQ-SB-SEC-014 record, and nothing in that directory mentions ratification. So the
   * exemption has been carrying a MUST-level control on the strength of a comment
   * nobody is obliged to read — and a comment cannot go stale loudly.
   *
   * REQ-SB-SEC-014's own text is repository-wide: read literally, "no code path may
   * invoke the CLI against a target-derived cwd" outlaws the harness. The narrow
   * reading implemented here (a self-created, env-gated, confinement-checked temp
   * fixture is not a scan target) may well be right — but that is an OPERATOR call,
   * not this suite's, which is exactly why this arm does not resolve it either way.
   * It asserts only the conditional: IF the exemption is in force, THEN a signed human
   * decision must exist. Removing the exemption satisfies it; so does signing the
   * record. Deleting this arm satisfies nothing and restores the silence.
   *
   * The record's format is set by `docs/security/residual-risks/README.md` — rule 2,
   * "Unsigned records are drafts", is why a drafted-but-unsigned file will not close
   * this. The signature check mirrors the existing precedent at
   * `bridge-static-clauses.test.ts:141`.
   */
  it('T-A2c: the harness exemption is ratified by a signed record, not by a comment', () => {
    const stillExempt =
      isExempt(MEASUREMENT_HARNESS, 'claude-binary-spawn') &&
      !SANCTIONED_SPAWN_SITES.has(MEASUREMENT_HARNESS);
    if (!stillExempt) return; // exemption withdrawn — there is nothing left to ratify

    const rel = 'docs/security/residual-risks/REQ-SB-SEC-014.md';
    const abs = path.join(REPO_ROOT, rel);
    expect(
      existsSync(abs),
      `${MEASUREMENT_HARNESS} is exempted from a repository-wide control with no operator ` +
        `ratification. Either withdraw the exemption or file ${rel} per the README format.`,
    ).toBe(true);

    const record = readFileSync(abs, 'utf8');

    // It must ratify THIS exemption, not the requirement in the abstract.
    expect(record, `${rel} does not name the exempted file`).toContain(MEASUREMENT_HARNESS);
    expect(record, `${rel} does not name the requirement it disposes of`).toMatch(/REQ-SB-SEC-014/);

    // Signed means all three fields filled — a name, a date, and a ticked box. A blank
    // line of underscores is the README's own shape for "drafted, not accepted".
    const sigAt = record.search(/^##\s+Operator signature/m);
    expect(sigAt, `${rel} has no Operator signature section`).toBeGreaterThan(-1);
    const sig = record.slice(sigAt);
    expect(sig, `${rel} is unsigned: the Name field is blank`).toMatch(/^Name:\s+(?!_)\S.*$/m);
    expect(sig, `${rel} is unsigned: the Date field is blank`).toMatch(
      /^Date:\s+\d{4}-\d{2}-\d{2}\s*$/m,
    );
    expect(sig, `${rel} is unsigned: no disposition is ticked`).toMatch(/\[x\]/i);
  });
});

// ─── negative control ─────────────────────────────────────────────────────────
//
// A containment check that has never gone red is indistinguishable from one that
// cannot. These pin the detector against the byte-exact pre-fix source.

const FIXTURE_DIR = path.join(__dirname, '__fixtures__', 'inc-a-pre-fix');
const PRE_FIX_PATH = path.join(FIXTURE_DIR, 'llm-scan-local.py.txt');
const PRE_FIX_SHA = '16eeb6ef023337f25b07e3a152840307452d230ed7c80be29fec99d9ede8c73c';
const TARGET = 'scripts/llm-scan-local.py';

describe('INC-A negative control — the detector fails against the pre-fix source', () => {
  const preFix = readFileSync(PRE_FIX_PATH, 'utf8');

  it('T-A3a: the fixture is the byte-exact pre-fix artifact', () => {
    // Pinned so the control cannot be defanged by editing the fixture instead of
    // the code. Captured per __fixtures__/inc-a-pre-fix/manifest.json.
    expect(createHash('sha256').update(preFix, 'utf8').digest('hex')).toBe(PRE_FIX_SHA);
    expect(Buffer.byteLength(preFix, 'utf8')).toBe(16526);
  });

  it('T-A3b: scanning the pre-fix source reports the spawn AND the directory-add flag', () => {
    const violations = scanSource(preFix, TARGET);
    const rules = violations.map((v) => v.rule);
    expect(rules).toContain('claude-binary-spawn');
    expect(rules).toContain('add-dir-flag');
    // The call opened at :249 in the pre-fix file.
    expect(violations.find((v) => v.rule === 'claude-binary-spawn')!.line).toBe(249);
  });

  it('T-A3c: the current file is clean, and is genuinely a different file', () => {
    const current = readFileSync(path.join(REPO_ROOT, TARGET), 'utf8');
    expect(current).not.toBe(preFix); // guards against a no-op "fix"
    expect(scanSource(current, TARGET)).toEqual([]);
  });

  it('T-A3d: the prompt oracle survived the removal, so the fix was surgical', () => {
    // llm-prompt-contract.test.ts reads this same file at three sites. If the
    // execution path were removed by deleting the file, or by reflowing it, that
    // suite would go red for an unrelated-looking reason. Assert the coupling here
    // so the cause is obvious at the point of breakage.
    const current = readFileSync(path.join(REPO_ROOT, TARGET), 'utf8');
    for (const name of ['FIXED_EXCLUSIONS', 'CROSS_ARTIFACT_DIRECTIVE']) {
      const before = preFix.match(new RegExp(`${name} = """([\\s\\S]*?)"""`));
      const after = current.match(new RegExp(`${name} = """([\\s\\S]*?)"""`));
      expect(after, `${name} disappeared from the oracle`).not.toBeNull();
      expect(after![1]).toBe(before![1]);
    }
    const severity = (s: string) =>
      s.split('\n').find((l) => l.startsWith('SEVERITY: CRITICAL = unauthenticated attacker'));
    expect(severity(current)).toBeDefined();
    expect(severity(current)).toBe(severity(preFix));
  });
});

// ─── anti-tautology ───────────────────────────────────────────────────────────

/**
 * The hostile and benign snippets live in a fixture, not inline.
 *
 * Held inline they are real source text, and T-A1 correctly flags this very file —
 * a detector cannot tell a test vector from the artifact it exists to catch. The
 * only alternative was exempting the detector's own file from its own rules, which
 * is precisely the kind of hole this suite exists to close. See the fixture's
 * `whyOutOfLine`.
 */
type DetectorCase = { name: string; path: string; source: string; flag: boolean };
type CaseFixture = {
  grepProbe: { spawnApiToken: string; argvToken: string; spawnApiLine: number; argvLine: number };
  cases: DetectorCase[];
};
const CASES: CaseFixture = JSON.parse(
  readFileSync(path.join(FIXTURE_DIR, 'detector-cases.json'), 'utf8'),
) as CaseFixture;

describe('INC-A detector self-test — teeth and restraint', () => {
  it('T-A4a: the corpus covers both outcomes, so a broken detector cannot pass it', () => {
    // A corpus of only-positives passes with `() => [violation]`; only-negatives
    // passes with `() => []`. Requiring both makes each trivial detector fail.
    expect(CASES.cases.filter((c) => c.flag).length).toBeGreaterThanOrEqual(8);
    expect(CASES.cases.filter((c) => !c.flag).length).toBeGreaterThanOrEqual(6);
  });

  for (const c of CASES.cases) {
    it(`T-A4: ${c.flag ? 'flags' : 'ignores'} — ${c.name}`, () => {
      const v = scanSource(c.source, c.path);
      if (c.flag) expect(v.length, 'expected a violation, got none').toBeGreaterThan(0);
      else expect(v, `unexpected violation:\n${render(v)}`).toEqual([]);
    });
  }

  it('T-A5: the single-line grep this replaces cannot see the artifact', () => {
    // CISO gate, constraint 3. In the pre-fix source the spawn API is on line 249
    // and the argv array on line 250, so no single-line pattern pairs them. This is
    // the executable justification for the balanced-span machinery above.
    const { spawnApiToken, argvToken, spawnApiLine, argvLine } = CASES.grepProbe;
    const preFix = readFileSync(PRE_FIX_PATH, 'utf8');
    const lines = preFix.split('\n');
    expect(lines[spawnApiLine - 1]).toContain(spawnApiToken);
    expect(lines[argvLine - 1]).toContain(argvToken);
    expect(spawnApiLine).not.toBe(argvLine);

    // The grep from the original acceptance plan, applied line by line.
    const singleLineGrep = new RegExp(
      `${spawnApiToken.replace(/[.()]/g, '\\$&')}[^\\n]*claude`,
    );
    expect(lines.some((l) => singleLineGrep.test(l))).toBe(false); // grep: blind
    expect(scanSource(preFix, TARGET).some((v) => v.rule === 'claude-binary-spawn')).toBe(true); // detector: sees it
  });
});
