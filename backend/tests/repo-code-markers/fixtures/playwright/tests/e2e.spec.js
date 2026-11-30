require('fs').writeFileSync('/tmp/rcm-markers/playwright-spec', 'REPO-CODE-MARKER');
const { test } = require('@playwright/test');
test('t', async () => {});
