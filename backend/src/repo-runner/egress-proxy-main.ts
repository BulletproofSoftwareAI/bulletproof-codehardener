/** Entry point of the repo-egress container (docker-compose.yml, service `repo-egress`). */
import { allowList, createEgressProxy } from './egress-proxy.js';

const log = (event: string, detail: Record<string, unknown>): void => {
  process.stdout.write(`${JSON.stringify({ t: new Date().toISOString(), event, ...detail })}\n`);
};

try {
  const allow = allowList(process.env.REPO_CODE_EGRESS_ALLOW ?? '');
  const port = Number(process.env.REPO_CODE_EGRESS_PORT ?? '3128');
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('REPO_CODE_EGRESS_PORT must be a port');
  const { server } = createEgressProxy(allow, log);
  server.listen(port, '0.0.0.0', () => log('listening', { port, allow: allow.map((e) => `${e.host}:${e.port}`) }));
  process.on('SIGTERM', () => server.close(() => process.exit(0)));
} catch (e) {
  process.stderr.write(`repo-egress: ${e instanceof Error ? e.message : String(e)}\n`);
  process.exit(1);
}
