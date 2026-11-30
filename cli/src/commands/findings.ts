import { apiRequest, printJson, colorSeverity, terminalSafe } from '../api.js';

interface FindingsOptions {
  severity?: string;
  limit: string;
  url: string;
  apiKey?: string;
  json?: boolean;
}

export async function findingsCommand(scanId: string, opts: FindingsOptions): Promise<void> {
  try {
    const params = new URLSearchParams();
    params.set('limit', opts.limit);
    if (opts.severity) params.set('severity', opts.severity);

    const result = await apiRequest('GET', `/scans/${scanId}/findings?${params}`, {
      url: opts.url,
      apiKey: opts.apiKey,
    }) as Record<string, any>;

    if (opts.json) {
      printJson(result);
      return;
    }

    const findings = result.data?.data || result.data || [];
    if (findings.length === 0) {
      // NOT "No findings." on its own. This command lists the findings of a
      // scan; it does not — and with only `/scans/:id/findings` in hand, cannot
      // — establish that the scan assessed anything. A scan with the terminal
      // `unknown` verdict has an empty finding list BY CONSTRUCTION, so a bare
      // "No findings." is precisely the sentence that turns "we read nothing"
      // into "there is nothing wrong". The verdict lives on the scan, so this
      // says what it knows and names the command that knows the rest.
      console.log('No findings returned for this scan.');
      console.log(`This is not by itself a clean result — a scan that assessed nothing also returns none.`);
      console.log(`Check the verdict: codehardener status ${scanId}`);
      return;
    }

    /**
     * REQ-SB-SEC-030 — every server-supplied field is `terminalSafe`d on its way
     * to the tty. All four are scanner- or model-authored strings that reach this
     * line with no escaping of any kind applied anywhere upstream of it.
     *
     * `severity` goes through `colorSeverity`, which WRAPS it in real escape
     * sequences — so it is sanitized BEFORE that wrap, not after, or the strip
     * would remove the colour codes this command deliberately emits along with the
     * hostile ones it does not.
     *
     * `f.line_number` is interpolated as-is: it is compared numerically by the
     * truthiness guard and is a number in every response shape, so it carries no
     * text. `terminalSafe` is applied to the composed location anyway, because
     * "it's always a number" is exactly the assumption a JSON body from an
     * untrusted server does not have to honour.
     */
    for (const f of findings) {
      const location = f.file_path
        ? terminalSafe(`${f.file_path}${f.line_number ? ':' + f.line_number : ''}`)
        : '';
      console.log(`${colorSeverity(terminalSafe(f.severity))} ${terminalSafe(f.title)}`);
      if (location) console.log(`  ${location}`);
      if (f.fix_description) console.log(`  Fix: ${terminalSafe(f.fix_description)}`);
      console.log();
    }

    const meta = result.data?.meta;
    if (meta) {
      console.log(`Showing ${findings.length} of ${meta.total} findings`);
    }
  } catch (error) {
    console.error('Error:', error instanceof Error ? error.message : error);
    process.exit(1);
  }
}
