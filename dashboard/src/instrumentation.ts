// Runs once when the server starts: an unusable API address stops the start, with the
// reason in the log, instead of a dashboard whose every request fails.
export async function register() {
  if (process.env.NEXT_RUNTIME === 'nodejs') {
    const { checkApiUrl } = await import('./instrumentation-node');
    checkApiUrl();
  }
}
