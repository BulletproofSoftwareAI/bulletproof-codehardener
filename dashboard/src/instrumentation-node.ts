import { configuredApiUrl } from '@/lib/api-url';

export function checkApiUrl(): void {
  try {
    console.log(`API address for the browser: ${configuredApiUrl()}`);
  } catch (error) {
    console.error(error instanceof Error ? error.message : error);
    process.exit(1);
  }
}
