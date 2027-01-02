import { spawnSync } from 'node:child_process';
import { describe, it, expect, vi } from 'vitest';
import {
  prepareRepoCheckout,
  cloneArgs,
  FULL_HISTORY_PROFILES,
  ScanTargetError,
  isValidBranchName,
  isValidCommitSha,
  isValidRepoUrl,
  redactRepoUrl,
  type GitRunner,
  type TargetDirOps,
} from './scan-target.js';

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

const TARGET = '/scan-target';
const REPO = 'file:///host-code/codehardener';
const TIP = 'a'.repeat(40);

/** A recorded git invocation, flattened for readable assertions. */
type Call = string[];

interface FakeGit {
  runner: GitRunner;
  calls: Call[];
  /** The `env` option of every call, in order (undefined when none was passed). */
  envs: Array<Record<string, string> | undefined>;
  /** Space-joined argv for every call, in order. */
  lines(): string[];
  indexOf(fragment: string): number;
}

/**
 * Build a GitRunner whose behaviour is driven by a handler. Returning a string is
 * stdout; returning an Error rejects, which is how git failures are simulated.
 */
function fakeGit(handler: (args: string[]) => string | Error): FakeGit {
  const calls: Call[] = [];
  const envs: Array<Record<string, string> | undefined> = [];
  const runner: GitRunner = {
    async run(args, opts) {
      calls.push(args);
      envs.push(opts?.env);
      const out = handler(args);
      if (out instanceof Error) throw out;
      return { stdout: out, stderr: '' };
    },
  };
  const lines = () => calls.map((c) => c.join(' '));
  return {
    runner,
    calls,
    envs,
    lines,
    indexOf: (fragment) => lines().findIndex((l) => l.includes(fragment)),
  };
}

/** Default handler: an existing clone of REPO, already at TIP. */
function healthyRepo(overrides: (args: string[]) => string | Error | undefined = () => undefined) {
  return (args: string[]): string | Error => {
    const o = overrides(args);
    if (o !== undefined) return o;
    const line = args.join(' ');
    if (line.includes('remote get-url origin')) return `${REPO}\n`;
    if (line.includes('rev-parse')) return `${TIP}\n`;
    return '';
  };
}

function fakeFs(opts: { shallow?: boolean } = {}): TargetDirOps & { emptied: string[] } {
  const emptied: string[] = [];
  return {
    emptied,
    async emptyDir(dir) {
      emptied.push(dir);
    },
    async exists(p) {
      return p.endsWith('.git/shallow') ? Boolean(opts.shallow) : true;
    },
  };
}

const base = { targetDir: TARGET, repoUrl: REPO, branch: 'main' };

// ---------------------------------------------------------------------------
// A. Input validation
// ---------------------------------------------------------------------------

describe('A. input validation', () => {
  it('accepts the branch names real projects use', () => {
    for (const b of ['main', 'develop', 'fix/scanner-blindness-20260729', 'release/v1.2.3', 'v2_x', '0abc', 'fix/#123', 'user@feature', 'c++', 'größe', 'a{b}', '@',
      // Git takes these. No shell ever sees the name: createGitRunner passes it as one argument.
      'has;semicolon', 'has$(sub)', 'has`tick`']) {
      expect(isValidBranchName(b), b).toBe(true);
    }
  });

  it('rejects argument injection and malformed refs', () => {
    const bad = [
      '--upload-pack=touch /tmp/pwned', // the argument-injection vector
      '-x',
      '--help',
      '', // empty
      '.hidden', // leading dot is an invalid ref
      '/leading-slash',
      'a..b', // ref rule
      'a//b',
      'trailing/',
      'trailing.',
      'thing.lock',
      'has space',
      'has\nnewline',
      'has:colon',
      'has~tilde',
      'has^caret',
      'has?question',
      'has*star',
      'has[bracket',
      'has@{reflog}',
      'HEAD',
      'a'.repeat(1025),
    ];
    for (const b of bad) expect(isValidBranchName(b), JSON.stringify(b)).toBe(false);
  });

  it('decides as git itself does', () => {
    const characters = Array.from({ length: 127 }, (_, i) => String.fromCharCode(i + 1));
    const names = ['a..b', 'a//b', '/a', 'a/', '.a', 'a/.b', 'a.', 'a.lock', 'a.lock/b', 'a.lockb', '@', '@a', 'HEAD', 'HEAD/a', '-a', 'a@{b', 'a{b', 'é',
      ...characters.map((c) => `a${c}b`)];
    for (const name of names) {
      const git = spawnSync('git', ['check-ref-format', '--branch', name]).status === 0;
      expect(isValidBranchName(name), JSON.stringify(name)).toBe(git);
    }
  }, 60000);

  it('accepts only hex object names of plausible length', () => {
    expect(isValidCommitSha('abc1234')).toBe(true);
    expect(isValidCommitSha('f'.repeat(40))).toBe(true);
    expect(isValidCommitSha('ABCDEF1')).toBe(true);
    for (const s of ['abc123', 'g'.repeat(40), 'f'.repeat(41), 'HEAD', 'main', '--detach', '', 'abc 123']) {
      expect(isValidCommitSha(s), s).toBe(false);
    }
  });

  it('accepts the transports in use and rejects the code-execution ones', () => {
    for (const u of [
      'file:///host-code/codehardener',
      'https://github.com/org/repo.git',
      'http://gitserver.local/repo.git',
      'ssh://git@github.com/org/repo.git',
      'git://example.com/repo.git',
      'git@github.com:org/repo.git',
      '/absolute/local/path',
    ]) {
      expect(isValidRepoUrl(u), u).toBe(true);
    }

    for (const u of [
      // git's `ext::` transport runs an arbitrary command. This is the one that
      // matters most, and it is why the scheme list is an allow-list.
      'ext::sh -c "touch /tmp/pwned"',
      'ext::git-upload-pack',
      '--upload-pack=touch /tmp/pwned',
      '-u',
      'https://host/repo\nrepo2', // newline splitting
      'https://host/re po',
      'javascript://x',
      'ftp://host/repo',
      'relative/path',
      '',
      `https://host/${'a'.repeat(3000)}`,
    ]) {
      expect(isValidRepoUrl(u), JSON.stringify(u)).toBe(false);
    }
  });

  it('redacts credentials out of a URL', () => {
    expect(redactRepoUrl('https://user:ghp_secret@github.com/o/r.git'))
      .toBe('https://***@github.com/o/r.git');
    expect(redactRepoUrl(REPO)).toBe(REPO);
  });
});

// ---------------------------------------------------------------------------
// B. Update path — the verified sequence
// ---------------------------------------------------------------------------

describe('history depth: one commit by default, the whole branch on the deep and full profiles', () => {
  it('without fullHistory the clone is --depth 1', async () => {
    const git = fakeGit(healthyRepo());
    await prepareRepoCheckout(base, { git: git.runner, fs: fakeFs() });
    expect(git.lines()[0]).toBe(`clone --depth 1 --branch main -- ${REPO} ${TARGET}`);
  });

  it('with fullHistory the clone has no --depth and still fetches the scanned branch only', async () => {
    const git = fakeGit(healthyRepo());
    const out = await prepareRepoCheckout({ ...base, fullHistory: true }, { git: git.runner, fs: fakeFs() });
    expect(git.lines()[0]).toBe(`clone --single-branch --branch main -- ${REPO} ${TARGET}`);
    expect(git.lines().some((l) => l.includes('--depth'))).toBe(false);
    expect(out).toEqual({ mode: 'clone', branch: 'main', headSha: TIP, pinnedToCommit: false });
  });

  it('the profiles that get the whole history are deep and full, and no other', () => {
    expect([...FULL_HISTORY_PROFILES].sort()).toEqual(['deep', 'full']);
    for (const p of ['quick', 'standard', 'comprehensive', '', 'DEEP']) expect(FULL_HISTORY_PROFILES.has(p), p).toBe(false);
  });

  it('cloneArgs keeps `--` before the URL in both forms', () => {
    for (const full of [true, false]) {
      const a = cloneArgs('main', 'https://h/x.git', '/d', full);
      expect(a.slice(-3)).toEqual(['--', 'https://h/x.git', '/d']);
    }
  });
});

describe('B. every scan re-clones: nothing is updated in place', () => {
  it('an existing checkout of the same repository is emptied and cloned again', async () => {
    const git = fakeGit(healthyRepo());
    const fs = fakeFs();
    const out = await prepareRepoCheckout(base, { git: git.runner, fs });

    expect(out).toEqual({ mode: 'clone', branch: 'main', headSha: TIP, pinnedToCommit: false });
    expect(fs.emptied).toEqual([TARGET]);
    expect(git.lines()[0]).toBe(`clone --depth 1 --branch main -- ${REPO} ${TARGET}`);
    // Nothing reads or reuses the old checkout: a repository's code may have
    // written its .git/hooks or .git/config in an earlier scan.
    for (const gone of ['remote get-url', 'config --replace-all', 'fetch', 'checkout -f -B', 'set-upstream-to']) {
      expect(git.lines().some((l) => l.includes(gone)), gone).toBe(false);
    }
    expect(git.indexOf('clean -fd')).toBeGreaterThan(0);
  });

  it('cleans with -fd and never -fdx', async () => {
    const git = fakeGit(healthyRepo());
    await prepareRepoCheckout(base, { git: git.runner, fs: fakeFs() });
    const cleans = git.calls.filter((c) => c.includes('clean'));
    expect(cleans).toHaveLength(1);
    // `-x` would delete ignored files — node_modules and build output — on every
    // scan. Some scanners need installed dependencies to run at all.
    expect(cleans[0]).toContain('-fd');
    expect(cleans[0]).not.toContain('-fdx');
    expect(cleans[0]).not.toContain('-x');
  });

  it('does not issue the removed `git reset --hard`', async () => {
    const git = fakeGit(healthyRepo());
    await prepareRepoCheckout(base, { git: git.runner, fs: fakeFs() });
    // `checkout -f -B` already sets HEAD, index and worktree.
    expect(git.lines().some((l) => l.includes('reset'))).toBe(false);
  });

  it('never spawns anything but git, and never through a shell', async () => {
    const git = fakeGit(healthyRepo());
    await prepareRepoCheckout(base, { git: git.runner, fs: fakeFs() });
    for (const call of git.calls) {
      for (const arg of call) {
        expect(typeof arg).toBe('string');
        // No argv element is ever a shell fragment.
        expect(arg).not.toMatch(/&&|\|\||;|\$\(|`/);
      }
    }
  });
});

// ---------------------------------------------------------------------------
// C/D. Clone path
// ---------------------------------------------------------------------------

describe('C. clone path', () => {
  it('empties the directory and clones when the remote URL differs', async () => {
    const git = fakeGit(healthyRepo((a) =>
      a.join(' ').includes('remote get-url') ? 'file:///host-code/other\n' : undefined,
    ));
    const fs = fakeFs();
    const out = await prepareRepoCheckout(base, { git: git.runner, fs });

    expect(out.mode).toBe('clone');
    expect(fs.emptied).toEqual([TARGET]);
    expect(git.lines()).toContain(
      `clone --depth 1 --branch main -- ${REPO} ${TARGET}`,
    );
    // `--` terminates option parsing before the URL and path.
    const clone = git.calls.find((c) => c[0] === 'clone')!;
    expect(clone[clone.indexOf('--') + 1]).toBe(REPO);
  });

  it('D. treats "not a git repo" as clone, not as an error', async () => {
    const git = fakeGit(healthyRepo((a) =>
      a.join(' ').includes('remote get-url')
        ? new Error('fatal: not a git repository')
        : undefined,
    ));
    const out = await prepareRepoCheckout(base, { git: git.runner, fs: fakeFs() });
    expect(out.mode).toBe('clone');
  });

  it('surfaces a clone failure as a retryable ScanTargetError', async () => {
    const git = fakeGit(healthyRepo((a) => {
      if (a.join(' ').includes('remote get-url')) return 'file:///host-code/other\n';
      if (a[0] === 'clone') return new Error('fatal: could not read from remote');
      return undefined;
    }));
    const err = await prepareRepoCheckout(base, { git: git.runner, fs: fakeFs() }).catch((e) => e);
    expect(err).toBeInstanceOf(ScanTargetError);
    expect(err.reason).toBe('clone_failed');
    expect(err.retryable).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// E/F. Failure semantics
// ---------------------------------------------------------------------------

describe('E. transient git failures throw and are retryable', () => {
  it.each([
    ['clone --depth 1', 'clone_failed'],
    ['rev-parse refs/remotes/origin', 'verify_failed'],
  ])('%s failure -> %s', async (fragment, reason) => {
    const git = fakeGit(healthyRepo((a) =>
      a.join(' ').includes(fragment) ? new Error('boom') : undefined,
    ));
    const err = await prepareRepoCheckout(base, { git: git.runner, fs: fakeFs() }).catch((e) => e);
    expect(err).toBeInstanceOf(ScanTargetError);
    expect(err.reason).toBe(reason);
    expect(err.retryable).toBe(true);
  });

  it('does NOT silently fall through to whatever is on disk', async () => {
    // The regression this whole module exists to prevent: the old code caught every
    // failure, logged "scanning stale contents", and let the scan report a score.
    const git = fakeGit(healthyRepo((a) =>
      a[0] === 'clone' ? new Error('network down') : undefined,
    ));
    await expect(prepareRepoCheckout(base, { git: git.runner, fs: fakeFs() })).rejects.toThrow(
      ScanTargetError,
    );
  });
});

describe('F. invalid input is rejected before any process is spawned', () => {
  it.each([
    [{ branch: '--upload-pack=touch /tmp/pwned' }, 'invalid_branch'],
    [{ branch: '-x' }, 'invalid_branch'],
    [{ branch: 'a:b' }, 'invalid_branch'],
    [{ commitSha: '--detach' }, 'invalid_commit'],
    [{ commitSha: 'nothex!' }, 'invalid_commit'],
    [{ repoUrl: 'ext::sh -c "id"' }, 'invalid_repo_url'],
    [{ repoUrl: '--upload-pack=id' }, 'invalid_repo_url'],
  ])('%o -> %s, zero git calls, non-retryable', async (patch, reason) => {
    const git = fakeGit(healthyRepo());
    const err = await prepareRepoCheckout({ ...base, ...patch }, {
      git: git.runner,
      fs: fakeFs(),
    }).catch((e) => e);

    expect(err).toBeInstanceOf(ScanTargetError);
    expect(err.reason).toBe(reason);
    expect(err.retryable).toBe(false);
    // The load-bearing assertion: validation runs BEFORE git, so a hostile value
    // never reaches an argv at all.
    expect(git.calls).toEqual([]);
  });
});

// ---------------------------------------------------------------------------
// G. commitSha ladder
// ---------------------------------------------------------------------------

describe('G. commit pinning', () => {
  const sha = 'b'.repeat(40);
  const withSha = { ...base, commitSha: sha };
  const headIsSha = healthyRepo((a) =>
    a.join(' ').includes('rev-parse HEAD') ? `${sha}\n` : undefined,
  );

  it('unshallows only when .git/shallow exists', async () => {
    const shallow = fakeGit(headIsSha);
    await prepareRepoCheckout(withSha, { git: shallow.runner, fs: fakeFs({ shallow: true }) });
    expect(shallow.lines().some((l) => l.includes('--unshallow'))).toBe(true);

    const complete = fakeGit(headIsSha);
    await prepareRepoCheckout(withSha, { git: complete.runner, fs: fakeFs({ shallow: false }) });
    // On a complete repo `--unshallow` errors out, and paying for full history on
    // every pinned scan is wasteful besides.
    expect(complete.lines().some((l) => l.includes('--unshallow'))).toBe(false);
  });

  it('checks out detached and reports pinnedToCommit', async () => {
    const git = fakeGit(headIsSha);
    const out = await prepareRepoCheckout(withSha, { git: git.runner, fs: fakeFs() });
    expect(git.lines()).toContain(`-C ${TARGET} checkout -f --detach ${sha}`);
    expect(out).toEqual({ mode: 'clone', branch: 'main', headSha: sha, pinnedToCommit: true });
  });

  it('falls back to fetching the exact object, then gives up as non-silent failure', async () => {
    let checkoutAttempts = 0;
    const git = fakeGit((a) => {
      const line = a.join(' ');
      if (line.includes('--detach')) {
        checkoutAttempts++;
        return new Error('fatal: reference is not a tree');
      }
      if (line.includes('remote get-url origin')) return `${REPO}\n`;
      if (line.includes('rev-parse')) return `${TIP}\n`;
      return '';
    });
    const err = await prepareRepoCheckout(withSha, { git: git.runner, fs: fakeFs() }).catch((e) => e);
    expect(checkoutAttempts).toBe(2); // direct, then after an explicit object fetch
    expect(err).toBeInstanceOf(ScanTargetError);
    expect(err.reason).toBe('commit_checkout_failed');
  });

  it('an unshallow failure is non-fatal on its own', async () => {
    const git = fakeGit((a) => {
      const line = a.join(' ');
      if (line.includes('--unshallow')) return new Error('fatal: not a shallow repository');
      if (line.includes('remote get-url origin')) return `${REPO}\n`;
      if (line.includes('rev-parse HEAD')) return `${sha}\n`;
      if (line.includes('rev-parse')) return `${TIP}\n`;
      return '';
    });
    const warns: string[] = [];
    const out = await prepareRepoCheckout(withSha, {
      git: git.runner,
      fs: fakeFs({ shallow: true }),
      onWarn: ({ step }) => warns.push(step),
    });
    expect(out.headSha).toBe(sha);
    expect(warns).toContain('unshallow');
  });
});

// ---------------------------------------------------------------------------
// H. Post-condition
// ---------------------------------------------------------------------------

describe('H. post-condition verification', () => {
  it('throws when HEAD does not match the branch tip even though every step "succeeded"', async () => {
    const git = fakeGit((a) => {
      const line = a.join(' ');
      if (line.includes('remote get-url origin')) return `${REPO}\n`;
      if (line.includes('rev-parse HEAD')) return `${'c'.repeat(40)}\n`;
      if (line.includes('rev-parse refs/remotes/origin/main')) return `${TIP}\n`;
      return '';
    });
    const err = await prepareRepoCheckout(base, { git: git.runner, fs: fakeFs() }).catch((e) => e);
    expect(err).toBeInstanceOf(ScanTargetError);
    expect(err.reason).toBe('verify_failed');
    // The message must name both shas — this is the record an operator reads.
    expect(err.message).toContain('c'.repeat(40));
    expect(err.message).toContain(TIP);
  });

  it('throws when HEAD is not the pinned commit', async () => {
    const git = fakeGit(healthyRepo()); // rev-parse HEAD returns TIP, not the pin
    const err = await prepareRepoCheckout({ ...base, commitSha: 'd'.repeat(40) }, {
      git: git.runner,
      fs: fakeFs(),
    }).catch((e) => e);
    expect(err).toBeInstanceOf(ScanTargetError);
    expect(err.reason).toBe('verify_failed');
  });

  it('accepts an abbreviated pin that HEAD starts with', async () => {
    const git = fakeGit(healthyRepo());
    const out = await prepareRepoCheckout({ ...base, commitSha: 'aaaaaaa' }, {
      git: git.runner,
      fs: fakeFs(),
    });
    expect(out.headSha).toBe(TIP);
  });
});

// ---------------------------------------------------------------------------
// I. Non-fatal steps and credential hygiene
// ---------------------------------------------------------------------------

describe('I. non-fatal steps and redaction', () => {
  it.each(['clean -fd'])(
    '%s failing does not fail the checkout',
    async (fragment) => {
      const git = fakeGit(healthyRepo((a) =>
        a.join(' ').includes(fragment) ? new Error('nope') : undefined,
      ));
      const onWarn = vi.fn();
      const out = await prepareRepoCheckout(base, { git: git.runner, fs: fakeFs(), onWarn });
      expect(out.headSha).toBe(TIP);
      expect(onWarn).toHaveBeenCalledTimes(1);
    },
  );

  it('never leaks credentials into the error message', async () => {
    const secretUrl = 'https://marc:ghp_SUPERSECRET@github.com/org/private.git';
    const git = fakeGit((a) => {
      const line = a.join(' ');
      if (line.startsWith('clone')) {
        // git itself echoes the remote URL back in stderr — redaction has to run over
        // the message text, not only over the URL we were handed.
        return new Error(`fatal: could not read Username for '${secretUrl}'`);
      }
      if (line.includes('rev-parse')) return `${TIP}\n`;
      return '';
    });
    const err = await prepareRepoCheckout({ ...base, repoUrl: secretUrl }, {
      git: git.runner,
      fs: fakeFs(),
    }).catch((e) => e);

    expect(err).toBeInstanceOf(ScanTargetError);
    expect(err.message).not.toContain('ghp_SUPERSECRET');
    expect(err.message).not.toContain('marc:');
    expect(err.message).toContain('***@github.com');
  });

  it('a clean_failed directory wipe is retryable and reported, not swallowed', async () => {
    const git = fakeGit(healthyRepo((a) =>
      a.join(' ').includes('remote get-url') ? 'file:///host-code/other\n' : undefined,
    ));
    const fs: TargetDirOps = {
      async emptyDir() {
        throw new Error('EACCES: permission denied');
      },
      async exists() {
        return true;
      },
    };
    const err = await prepareRepoCheckout(base, { git: git.runner, fs }).catch((e) => e);
    expect(err).toBeInstanceOf(ScanTargetError);
    expect(err.reason).toBe('clean_failed');
    expect(err.retryable).toBe(true);
  });
});

describe('J. F-18: URL credentials never reach git argv or the checkout', () => {
  const CRED_URL = 'https://scanbot:fake-f18-password@github.com/org/private.git';
  const CLEAN_URL = 'https://github.com/org/private.git';
  const BASIC = Buffer.from('scanbot:fake-f18-password').toString('base64');

  function credRepo(origin: string) {
    return (a: string[]): string => {
      const line = a.join(' ');
      if (line.includes('remote get-url origin')) return `${origin}\n`;
      if (line.includes('rev-parse')) return `${TIP}\n`;
      return '';
    };
  }

  it('clones the credential-free URL; only the clone carries the credential, through the env', async () => {
    const git = fakeGit(credRepo('file:///host-code/other'));
    const out = await prepareRepoCheckout({ ...base, repoUrl: CRED_URL }, { git: git.runner, fs: fakeFs() });

    expect(out.mode).toBe('clone');
    const clone = git.lines().find((l) => l.startsWith('clone '));
    expect(clone).toBe(`clone --depth 1 --branch main -- ${CLEAN_URL} ${TARGET}`);
    for (const line of git.lines()) {
      expect(line).not.toContain('fake-f18-password');
      expect(line).not.toContain('scanbot');
    }
    git.calls.forEach((call, i) => {
      if (call[0] === 'clone') {
        expect(git.envs[i]).toEqual({
          GIT_CONFIG_COUNT: '1',
          GIT_CONFIG_KEY_0: 'http.https://github.com/.extraHeader',
          GIT_CONFIG_VALUE_0: `Authorization: Basic ${BASIC}`,
        });
      } else {
        // checkout, clean, rev-parse: local, and nothing they run can read a credential.
        expect(git.envs[i], call.join(' ')).toBeUndefined();
      }
    });
  });

  it('a pinned scan authenticates its fetch rungs, and no local call gets the credential', async () => {
    const sha = 'c'.repeat(40);
    let detach = 0;
    const git = fakeGit((a) => {
      const line = a.join(' ');
      if (line.includes('--detach') && detach++ === 0) return new Error('fatal: reference is not a tree');
      if (line.includes('rev-parse HEAD')) return `${sha}\n`;
      return '';
    });
    const out = await prepareRepoCheckout({ ...base, repoUrl: CRED_URL, commitSha: sha }, { git: git.runner, fs: fakeFs({ shallow: true }) });

    expect(out.mode).toBe('clone');
    git.calls.forEach((call, i) => {
      const remote = call[0] === 'clone' || call.includes('fetch');
      expect(git.envs[i]?.GIT_CONFIG_VALUE_0, call.join(' ')).toBe(remote ? `Authorization: Basic ${BASIC}` : undefined);
    });
    expect(git.lines().filter((l) => l.includes(' fetch '))).toHaveLength(2);
  });

  it('a pre-F-18 checkout whose origin holds the credentials re-clones once, scrubbing them', async () => {
    const git = fakeGit(credRepo(CRED_URL));
    const fs = fakeFs();
    const out = await prepareRepoCheckout({ ...base, repoUrl: CRED_URL }, { git: git.runner, fs });

    expect(out.mode).toBe('clone');
    expect(fs.emptied).toEqual([TARGET]);
  });

  it('a token supplied as the username alone is sent with an empty password', async () => {
    const git = fakeGit(credRepo('file:///host-code/other'));
    await prepareRepoCheckout(
      { ...base, repoUrl: 'https://fake-f18-usertoken@github.com/org/private.git' },
      { git: git.runner, fs: fakeFs() },
    );
    expect(git.lines().join('\n')).not.toContain('fake-f18-usertoken');
    expect(git.envs[0]?.GIT_CONFIG_VALUE_0)
      .toBe(`Authorization: Basic ${Buffer.from('fake-f18-usertoken:').toString('base64')}`);
  });

  it.each([
    ['a credential-free https URL', CLEAN_URL],
    ['an ssh URL (the user is a login name)', 'ssh://git@github.com/org/repo.git'],
    ['an scp-style URL', 'git@github.com:org/repo.git'],
    ['a file URL', REPO],
  ])('%s is passed through unchanged with no auth env', async (_label, url) => {
    const git = fakeGit(credRepo('file:///host-code/other'));
    await prepareRepoCheckout({ ...base, repoUrl: url }, { git: git.runner, fs: fakeFs() });
    expect(git.lines().find((l) => l.startsWith('clone '))).toBe(`clone --depth 1 --branch main -- ${url} ${TARGET}`);
    expect(git.envs.every((env) => env === undefined)).toBe(true);
  });
});
