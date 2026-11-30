/**
 * REQ-SB-001, second acceptance clause — the STATIC half.
 *
 * The row (docs/BRD-scanner-blindness.md:320) requires:
 *
 *   "…`docker exec <scanner container> which claude` returns non-zero."
 *
 * That command needs Docker and a built image, so it lives in
 * `backend/tests/integration/keyless-container.itest.ts` and does not run in the fast
 * unit suite. This file is the half that CAN run everywhere, and it is the earlier and
 * cheaper gate: `which claude` can only return non-zero if nothing ever put the CLI in
 * the image, so the image RECIPE is where the property is actually established.
 *
 * The two halves fail at different times and that is the point. A dependency added to
 * `package.json` turns this file red on the commit that adds it; the itest only turns red
 * after somebody rebuilds. Neither substitutes for the other.
 *
 * ── WHY THE CLAUSE EXISTS ──────────────────────────────────────────────────────────
 * REQ-SB-001 requires the transport to run `claude -p` as a HOST process under the
 * invoking host user, and forbids any `claude` invocation originating inside a
 * container. A `claude` binary present in the scanner image is the standing
 * precondition for violating that — the container's auth would have to come from
 * somewhere, and the only somewhere is a mounted credential, which REQ-SB-003 forbids
 * outright. Absence in the image is what makes the host-bridge transport the only
 * reachable one rather than merely the configured one.
 *
 * ── SCOPE, AND WHAT IS DELIBERATELY NOT DUPLICATED ─────────────────────────────────
 * The compose-level `ANTHROPIC_API_KEY: ""` shadow pin is already asserted by
 * `req-sb-003-credential-surfaces.test.ts` — the fleet walk at :105 and the
 * "must not fix the pin away" arm at :114. Not repeated here. This file asserts only
 * the one thing that file does not: that the CLI itself is absent from the image.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';

const REPO = path.resolve(__dirname, '../../../..');
const DOCKERFILE = path.join(REPO, 'backend/Dockerfile.scanner');
const PKG = path.join(REPO, 'backend/package.json');

/**
 * The detector is a DENY-ALL over the word, not an enumeration of install spellings.
 *
 * The enumeration was written first and the non-vacuity arm below immediately defeated
 * it: `COPY --from=builder /usr/local/bin/claude /usr/local/bin/claude` matched none of
 * `@anthropic-ai/claude-code`, `npm install … claude`, or the curl-pipe-sh form. Any
 * list of spellings is a list of the spellings someone thought of, and the ways to get
 * a binary into an image are unbounded (multi-stage COPY, wget, apk add, a tarball, a
 * symlink, a renamed vendored copy).
 *
 * Deny-all is affordable here precisely because the image is CLEAN: `Dockerfile.scanner`
 * contains zero occurrences of the word today, so the strict rule costs nothing and
 * closes every spelling at once.
 *
 * Two exemptions, and neither is the binary: the `CLAUDE_BRIDGE_*` variable names and
 * the `/run/claude-bridge/...` mount paths. Both are the REQ-SB-001 transport's own
 * configuration — a URL and two file paths pointing at the HOST bridge — and they are
 * the mechanism by which the container avoids having a CLI, so a rule that banned them
 * would forbid the compliant design. `CLAUDE_BIN` and a bare `claude` are NOT exempt.
 */
const BRIDGE_CONFIG_TOKENS: RegExp[] = [
  /CLAUDE_BRIDGE_[A-Z0-9_]*/g,
  /claude-bridge/gi,
];

/** Every instruction line that still mentions `claude` once bridge config is discounted. */
function claudeMentions(lines: string[]): string[] {
  return lines.filter((l) => {
    const stripped = BRIDGE_CONFIG_TOKENS.reduce((acc, re) => acc.replace(re, ''), l);
    return /claude/i.test(stripped);
  });
}

interface PackageJson {
  dependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
  optionalDependencies?: Record<string, string>;
  scripts?: Record<string, string>;
}

/** Dockerfile lines with comments stripped — a comment naming `claude` is not an install. */
function instructionLines(dockerfile: string): string[] {
  return dockerfile
    .split('\n')
    .map((l) => l.replace(/^\s*#.*$/, ''))
    .filter((l) => l.trim().length > 0);
}

describe('REQ-SB-001 — the scanner image contains no `claude` CLI', () => {
  it('Dockerfile.scanner neither installs nor copies the Claude CLI', () => {
    const lines = instructionLines(readFileSync(DOCKERFILE, 'utf8'));
    // Non-vacuity: this image installs ~66 tools. If the walk sees a handful of lines,
    // the file moved or the comment stripper ate it, and every assertion below is free.
    expect(lines.length, 'Dockerfile.scanner does not look like the 66-tool image').toBeGreaterThan(200);
    expect(
      lines.filter((l) => /^\s*(RUN|COPY|ADD)\b/.test(l)).length,
      'no RUN/COPY/ADD instructions found — the parse is wrong, not the image',
    ).toBeGreaterThan(50);

    const offending = claudeMentions(lines);
    expect(
      offending,
      `Dockerfile.scanner puts the Claude CLI in the image — REQ-SB-001 forbids any ` +
      `container-originated \`claude\` invocation:\n${offending.join('\n')}`,
    ).toEqual([]);
  });

  it('the package.json the image installs does not pull the CLI in as a declared dependency', () => {
    // Dockerfile.scanner:9-12 does `COPY package*.json ./` then `npm install`, and :535
    // repeats it for the runtime stage. So a dependency declared here IS in the image,
    // with its binaries in node_modules/.bin — which `npm exec`/`npx claude` resolves
    // even though bare `which claude` would not. The Dockerfile arm alone misses this.
    const pkg = JSON.parse(readFileSync(PKG, 'utf8')) as PackageJson;
    const declared = [
      ...Object.keys(pkg.dependencies ?? {}),
      ...Object.keys(pkg.devDependencies ?? {}),
      ...Object.keys(pkg.optionalDependencies ?? {}),
    ];
    // Non-vacuity: the backend has a real dependency set.
    expect(declared.length, 'no dependencies parsed from backend/package.json').toBeGreaterThan(10);

    const offending = declared.filter((d) => /claude-code/i.test(d) || d === '@anthropic-ai/claude-agent-sdk');
    expect(
      offending,
      `backend/package.json declares the Claude CLI, so it ships inside the scanner ` +
      `image: ${offending.join(', ')}`,
    ).toEqual([]);
  });

  it('no npm script in the installed package invokes `claude`', () => {
    const pkg = JSON.parse(readFileSync(PKG, 'utf8')) as PackageJson;
    const scripts = Object.entries(pkg.scripts ?? {});
    expect(scripts.length, 'no scripts parsed from backend/package.json').toBeGreaterThan(3);
    const offending = scripts.filter(([, body]) => /(^|[\s;&|])claude(\s|$)/.test(body));
    expect(
      offending.map(([n, b]) => `${n}: ${b}`),
      'an npm script shells out to `claude` — inside the container that is a ' +
      'container-originated invocation, which REQ-SB-001 forbids',
    ).toEqual([]);
  });

  it('the detector is not vacuous — it flags a synthetic install of the CLI', () => {
    // Without this, every arm above passes just as well against patterns that match
    // nothing at all, which is how a static assertion quietly becomes decoration.
    const planted = [
      'RUN npm install -g @anthropic-ai/claude-code',
      // This one defeated the first version of this detector, which enumerated install
      // spellings. It is why the rule is now deny-all over the word.
      'COPY --from=builder /usr/local/bin/claude /usr/local/bin/claude',
      'RUN curl -fsSL https://claude.ai/install.sh | sh',
      'RUN wget -qO /usr/local/bin/claude https://example.invalid/claude && chmod +x /usr/local/bin/claude',
      'RUN ln -s /opt/vendored/cli /usr/local/bin/claude',
    ];
    for (const line of planted) {
      expect(claudeMentions([line]), `the detector does not catch: ${line}`).toEqual([line]);
    }

    // And it must not fire on the ordinary lines this image really contains, nor on the
    // bridge configuration that IS the compliant design.
    for (const benign of [
      'RUN npm install -g eslint @eslint/js eslint-plugin-security',
      'RUN npm install -g artillery',
      'COPY src ./src',
      'ENV CLAUDE_BRIDGE_URL=http://host.docker.internal:7010',
      'ENV CLAUDE_BRIDGE_TOKEN_FILE=/run/claude-bridge/token',
    ]) {
      expect(claudeMentions([benign]), `the detector false-positives on: ${benign}`).toEqual([]);
    }
  });
});
