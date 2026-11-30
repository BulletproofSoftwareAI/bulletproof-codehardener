require('fs').writeFileSync('/tmp/rcm-markers/jest-test', 'REPO-CODE-MARKER');
test('a', () => { expect(1).toBe(1); });
