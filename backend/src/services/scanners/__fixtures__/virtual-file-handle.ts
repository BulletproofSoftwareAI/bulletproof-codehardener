/**
 * Test double for `fs/promises.open` over a virtual scan target.
 *
 * Several suites serve `/scan-target/...` from an in-memory map by mocking
 * `lstat` and `readFile`. Production code that reads a manifest through
 * `utils/read-regular-file.ts` opens the file once and checks it with `fstat`
 * on the handle instead, so those suites also mock `open` with this.
 *
 * `null` content stands for a symlink: O_NOFOLLOW refuses it with ELOOP, as
 * the real open does.
 */
export function virtualOpen(content: string | null | undefined): Promise<unknown> {
  if (content === undefined) return Promise.reject(Object.assign(new Error('ENOENT'), { code: 'ENOENT' }));
  if (content === null) return Promise.reject(Object.assign(new Error('ELOOP'), { code: 'ELOOP' }));
  return Promise.resolve({
    stat: async () => ({ isFile: () => true, size: Buffer.byteLength(content) }),
    readFile: async () => content,
    close: async () => {},
  });
}
