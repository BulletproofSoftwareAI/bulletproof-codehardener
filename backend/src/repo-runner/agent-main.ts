/**
 * Entry point of the repo-runner container (docker-compose.yml, service `repo-runner`).
 * Refuses to start unless it is what the design says it is: root (so that it can drop
 * every step to a session uid) in a container whose environment holds no secret.
 */
import * as fs from 'fs';
import * as path from 'path';
import { DEFAULT_DEPS, agentConfigFromEnv, createAgent, loadOrCreateKey, secretLikeNames } from './repo-runner-agent.js';

function fatal(message: string): never {
  process.stderr.write(`repo-runner: ${message}\n`);
  process.exit(1);
}

if (typeof process.getuid !== 'function' || process.getuid() !== 0) {
  fatal('must start as root (it starts every step as an unprivileged session uid, which needs CAP_SETUID); see docs/security/repo-code-isolation.md');
}
const secrets = secretLikeNames(process.env);
if (secrets.length > 0) {
  fatal(`this container must hold no secret, but its environment has: ${secrets.join(', ')} (names only). Remove them from the repo-runner service.`);
}

const keyFile = process.env.REPO_CODE_RUNNER_KEY_FILE ?? '/run/repo-runner/key';
const scannerUid = Number(process.env.REPO_CODE_SCANNER_UID ?? '1001');
if (!Number.isInteger(scannerUid) || scannerUid < 1) fatal('REPO_CODE_SCANNER_UID must be the scanner user\'s uid');

try {
  const cfg = agentConfigFromEnv(process.env, __dirname);
  for (const dir of [cfg.targetRoot, cfg.tmpRoot]) {
    if (!fs.statSync(dir).isDirectory()) fatal(`${dir} is not a directory`);
  }
  fs.chmodSync(path.dirname(keyFile), 0o755);
  const key = loadOrCreateKey(keyFile, scannerUid);
  const agent = createAgent(cfg, key);
  agent.server.listen(cfg.port, cfg.host, () => DEFAULT_DEPS.log('listening', { port: cfg.port, proxy: cfg.proxy !== '' }));
  const stop = () => { void agent.close().then(() => process.exit(0)); };
  process.on('SIGTERM', stop);
  process.on('SIGINT', stop);
} catch (e) {
  fatal(e instanceof Error ? e.message : String(e));
}
