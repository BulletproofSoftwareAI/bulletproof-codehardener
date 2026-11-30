/**
 * The scratch paths each repository-code adapter created itself (docs/security/repo-code-isolation.md).
 *
 * A step that runs in the repo-runner gets its scratch directories sent to the runner before it runs
 * and brought back after it. Which ones used to be read from the step's own text (argv, cwd,
 * environment), and that text can carry what the scanned repository chose: a file name, or the output
 * of an earlier step reused as an argument (aflpp's `find | head -1`). So a hostile repository could
 * name any `<tmp>/<name>` of the scanner and have it sent to the runner, or have files accepted into it.
 *
 * Now an adapter claims each scratch path when it creates it (`claimRepoCodeScratch`), and the spawn
 * chokepoint sends and accepts only that adapter's claimed roots and its per-run home. A step that names
 * any other temporary path is refused. Claims are forgotten when the scan's runner session ends
 * (repo-code-isolation.ts), so none outlives a scan.
 */
import os from 'os';
import path from 'path';
import { isCleanAbsolute } from '../../repo-runner/wire.js';

/** Adapter id -> the `<tmp>/<name>` roots it claimed. A Map, so no key is inherited from a prototype. */
const CLAIMS: Map<string, Set<string>> = new Map();

/**
 * Record that `adapter` created `p` (a path directly in or deeper under the OS temp directory) and may
 * send it to and accept it from the repo-runner. What is recorded is `p`'s root, `<tmp>/<first segment>`:
 * that is the unit the runner transports. Returns `p` unchanged so a call site can wrap the expression
 * that makes the path. Throws for anything else: a claim that silently records nothing would turn into
 * a refused step far from the mistake.
 */
export function claimRepoCodeScratch(adapter: string, p: string): string {
  if (typeof adapter !== 'string' || adapter === '') throw new Error('claimRepoCodeScratch: no adapter id');
  const tmp = os.tmpdir();
  if (!isCleanAbsolute(p) || !p.startsWith(`${tmp}/`)) {
    throw new Error(`claimRepoCodeScratch: ${JSON.stringify(p)} is not a clean absolute path under the temporary directory ${tmp}`);
  }
  const root = path.join(tmp, p.slice(tmp.length + 1).split('/')[0]);
  let roots = CLAIMS.get(adapter);
  if (roots === undefined) CLAIMS.set(adapter, (roots = new Set()));
  roots.add(root);
  return p;
}

/** The roots `adapter` claimed in the scan in progress (sorted). Never another adapter's. */
export function claimedRepoCodeScratch(adapter: string): readonly string[] {
  return Object.freeze([...(CLAIMS.get(adapter) ?? [])].sort());
}

/** Forget every claim (the scan's runner session starts or ends). */
export function clearRepoCodeScratch(): void {
  CLAIMS.clear();
}
