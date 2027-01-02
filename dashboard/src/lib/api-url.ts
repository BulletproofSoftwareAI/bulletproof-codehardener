// The address of the backend API, as the browser calls it.
//
// It is DASHBOARD_API_URL in the environment of the running server, so one image serves
// every install. The root layout puts it on <html data-api-url="...">, and the browser
// reads it from there. An address given at build time (the NEXT_PUBLIC_API_URL build
// arg) wins: an install that builds its own image keeps that address.

const DEFAULT_API_URL = 'http://localhost:4000/api/v1';

// Next.js replaces this expression with the build-time value. It does so for every
// NEXT_PUBLIC_ name, computed ones included, so the run-time address needs its own name.
const BUILT_IN_API_URL = process.env.NEXT_PUBLIC_API_URL;

/**
 * Accepts an http(s) address or a path on the dashboard's own host ("/api/v1").
 * Returns it without trailing slashes; throws on anything else. The message does not
 * repeat the value, which could hold a password.
 */
export function parseApiUrl(value: string): string {
  const unusable = (why: string) =>
    new Error(
      `The API address (DASHBOARD_API_URL, or NEXT_PUBLIC_API_URL at build time) is not usable: ${why}. Use an address such as https://app.example.com/api/v1, or a path such as /api/v1.`
    );

  const text = value.trim();
  if (/[\s\u0000-\u001f\u007f"'<>`\\]/.test(text)) {
    throw unusable('it contains a space, a quote or another character that is not allowed');
  }
  if (/[?#]/.test(text)) throw unusable('it contains a query or a fragment');

  const isPath = text.startsWith('/');
  if (!isPath && !/^https?:\/\//i.test(text)) {
    throw unusable('it does not start with http:// or https://');
  }

  const twoSlashes = 'it starts with two slashes, which names another host';
  if (text.startsWith('//')) throw unusable(twoSlashes);

  let url: URL;
  try {
    url = new URL(text, 'http://localhost');
  } catch {
    throw unusable('it is not a valid address');
  }
  if (url.username || url.password) throw unusable('it contains a user name or a password');

  if (!isPath) return url.href.replace(/\/+$/, '');

  // Checked again on the result: "/.//host" becomes "//host" when dot segments are resolved.
  if (url.pathname.startsWith('//')) throw unusable(twoSlashes);
  const path = url.pathname.replace(/\/+$/, '');
  if (!path) throw unusable('it is only a slash, without the path of the API');
  return path;
}

/** Server side: the build-time address, else the one in the environment, else the default. */
export function configuredApiUrl(): string {
  return parseApiUrl(BUILT_IN_API_URL || process.env.DASHBOARD_API_URL || DEFAULT_API_URL);
}

/** The API address, in the browser and during server rendering. */
export function apiBaseUrl(): string {
  if (typeof document === 'undefined') return configuredApiUrl();
  return document.documentElement.dataset.apiUrl || BUILT_IN_API_URL || DEFAULT_API_URL;
}
