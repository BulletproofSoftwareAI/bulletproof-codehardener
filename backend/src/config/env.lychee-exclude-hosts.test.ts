/**
 * Boot-time parsing of LYCHEE_EXCLUDE_HOSTS by the REAL env module (re-imported
 * per case after setting the variable; `process.exit` is stubbed to throw so a
 * refused start is observable). The value becomes lychee arguments
 * (scanners/lychee.ts), so a value that is not a list of hostnames must stop
 * the process instead of reaching the scanner.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

const KEY = 'LYCHEE_EXCLUDE_HOSTS';
let saved: string | undefined;
let errors: ReturnType<typeof vi.spyOn>;

beforeEach(() => {
  saved = process.env[KEY];
  delete process.env[KEY];
  process.env.NODE_ENV = 'test';
  vi.resetModules();
  vi.spyOn(process, 'exit').mockImplementation(((code?: number) => { throw new Error(`process.exit(${code})`); }) as never);
  errors = vi.spyOn(console, 'error').mockImplementation(() => undefined);
});

afterEach(() => {
  if (saved === undefined) delete process.env[KEY];
  else process.env[KEY] = saved;
  vi.restoreAllMocks();
  vi.resetModules();
});

const load = async (value?: string) => {
  if (value !== undefined) process.env[KEY] = value;
  return import('./env.js');
};

describe('LYCHEE_EXCLUDE_HOSTS at start-up', () => {
  it('unset means no host', async () => {
    expect((await load()).lycheeExcludeHosts).toEqual([]);
  });

  it('empty (the docker-compose default) means no host', async () => {
    expect((await load('')).lycheeExcludeHosts).toEqual([]);
  });

  it('a list of hostnames is exported parsed', async () => {
    expect((await load('A.example, b.example,')).lycheeExcludeHosts).toEqual(['a.example', 'b.example']);
  });

  it.each(['a.example,--dump', '-v', '.*', 'a.example|b.example', 'https://a.example', 'a.example b.example', '*.a.example'])(
    'refuses to start with %s, naming the variable',
    async (value) => {
      await expect(load(value)).rejects.toThrow('process.exit(1)');
      expect(errors.mock.calls.flat().join(' ')).toContain('LYCHEE_EXCLUDE_HOSTS');
    },
  );
});
