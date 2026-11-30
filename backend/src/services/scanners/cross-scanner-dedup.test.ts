import { describe, it, expect } from 'vitest';
import {
  DEDUP_REASON_PREFIX,
  buildDedupKey,
  chooseSurvivor,
  dedupReason,
  isDedupReason,
  normalizeFindingPath,
  planDedup,
  type DedupCandidate,
} from './cross-scanner-dedup.js';

let seq = 0;
function candidate(over: Partial<DedupCandidate> = {}): DedupCandidate {
  seq += 1;
  return {
    id: `id-${String(seq).padStart(4, '0')}`,
    scanner: 'grype',
    ruleId: 'CVE-2026-45623',
    severity: 'high',
    filePath: '/marketing/package-lock.json',
    fixAvailable: true,
    purl: 'pkg:npm/postcss@8.4.31',
    scanSource: 'filesystem',
    ...over,
  };
}

describe('normalizeFindingPath', () => {
  it('maps the two scanners\' spellings of the same file onto one value', () => {
    // grype roots its locations at its scan dir; trivy emits a relative Target.
    expect(normalizeFindingPath('/marketing/package-lock.json')).toBe('marketing/package-lock.json');
    expect(normalizeFindingPath('marketing/package-lock.json')).toBe('marketing/package-lock.json');
    expect(normalizeFindingPath('/scan-target/marketing/package-lock.json')).toBe(
      'marketing/package-lock.json',
    );
  });

  it('keeps distinct lockfiles distinct', () => {
    expect(normalizeFindingPath('/package-lock.json')).not.toBe(
      normalizeFindingPath('/marketing/package-lock.json'),
    );
  });

  it('tolerates null and undefined', () => {
    expect(normalizeFindingPath(null)).toBe('');
    expect(normalizeFindingPath(undefined)).toBe('');
  });
});

describe('buildDedupKey', () => {
  it('returns null without a purl, so purl-less rows never group', () => {
    expect(buildDedupKey(candidate({ purl: null }))).toBeNull();
  });

  it('returns null without a ruleId', () => {
    expect(buildDedupKey(candidate({ ruleId: null }))).toBeNull();
  });

  /**
   * C1. A purl carries no workspace qualifier and trivy reports PkgPath:null, so
   * the SAME package@version in two of this repo's six lockfiles yields an
   * identical purl. Those are two independently-remediable instances. Keying
   * without the normalized path would merge them and dismiss a real finding.
   */
  it('separates the same package@version in different lockfiles', () => {
    const root = candidate({ filePath: '/package-lock.json' });
    const marketing = candidate({ filePath: '/marketing/package-lock.json' });
    expect(buildDedupKey(root)).not.toBe(buildDedupKey(marketing));
  });

  it('unifies grype and trivy spellings of the same lockfile', () => {
    const g = candidate({ scanner: 'grype', filePath: '/marketing/package-lock.json' });
    const t = candidate({ scanner: 'trivy', filePath: 'marketing/package-lock.json' });
    expect(buildDedupKey(g)).toBe(buildDedupKey(t));
  });

  it('separates a filesystem finding from the same CVE inside a container image', () => {
    const fs = candidate({ scanSource: 'filesystem' });
    const img = candidate({ scanSource: 'image' });
    expect(buildDedupKey(fs)).not.toBe(buildDedupKey(img));
  });
});

describe('chooseSurvivor', () => {
  it('prefers the higher severity', () => {
    const hi = candidate({ scanner: 'trivy', severity: 'critical' });
    const lo = candidate({ scanner: 'grype', severity: 'high' });
    expect(chooseSurvivor([lo, hi]).id).toBe(hi.id);
  });

  it('prefers fix-available at equal severity', () => {
    const withFix = candidate({ scanner: 'trivy', fixAvailable: true });
    const without = candidate({ scanner: 'grype', fixAvailable: false });
    expect(chooseSurvivor([without, withFix]).id).toBe(withFix.id);
  });

  it('falls back to the lexicographically-first scanner', () => {
    const g = candidate({ scanner: 'grype' });
    const t = candidate({ scanner: 'trivy' });
    expect(chooseSurvivor([t, g]).scanner).toBe('grype');
  });

  it('is independent of input order — an attestation is signed over this set', () => {
    const a = candidate({ scanner: 'grype' });
    const b = candidate({ scanner: 'trivy' });
    expect(chooseSurvivor([a, b]).id).toBe(chooseSurvivor([b, a]).id);
  });
});

describe('planDedup', () => {
  /**
   * C1. The grype/trivy high-severity pairs measured on the pre-fix `deep`
   * control scan (80cb2997) must collapse to exactly one survivor each, with the
   * other copy demoted — not merged away, not dropped.
   */
  it('collapses each grype/trivy pair to one survivor and one duplicate', () => {
    const cves = ['CVE-2026-45623', 'GHSA-f88m-g3jw-g9cj', 'GHSA-r28c-9q8g-f849'];
    const rows = cves.flatMap((ruleId) => [
      candidate({ scanner: 'grype', ruleId, filePath: '/marketing/package-lock.json' }),
      candidate({ scanner: 'trivy', ruleId, filePath: 'marketing/package-lock.json' }),
    ]);

    const decisions = planDedup(rows);

    expect(decisions).toHaveLength(cves.length);
    for (const d of decisions) {
      expect(d.losers).toHaveLength(1);
      expect(d.survivor.scanner).toBe('grype');
      expect(d.losers[0]!.scanner).toBe('trivy');
    }
    // Every input row is still accounted for: 3 survive, 3 are marked duplicate.
    const touched = decisions.length + decisions.reduce((n, d) => n + d.losers.length, 0);
    expect(touched).toBe(rows.length);
  });

  /**
   * C3. The pre-fix control scan carried 406 `LICENSE-MIT` rows. They share a
   * ruleId and severity and differ only by package. They carry NO purl, and that
   * is the only thing stopping them collapsing into one row and silently
   * returning ~81 points (4·√406) of penalty.
   */
  it('collapses zero of the 406 purl-less LICENSE-MIT rows', () => {
    const licenseRows = Array.from({ length: 406 }, (_, i) =>
      candidate({
        scanner: 'trivy',
        ruleId: 'LICENSE-MIT',
        severity: 'low',
        purl: null,
        filePath: 'package-lock.json',
        fixAvailable: false,
        // Identical in every field the key would otherwise look at.
        scanSource: 'filesystem',
        id: `lic-${i}`,
      }),
    );

    const decisions = planDedup(licenseRows);

    expect(decisions).toHaveLength(0);
    expect(decisions.reduce((n, d) => n + d.losers.length, 0)).toBe(0);
  });

  it('leaves the same package@version in two lockfiles as two open findings', () => {
    const rows = [
      candidate({ scanner: 'grype', filePath: '/package-lock.json' }),
      candidate({ scanner: 'trivy', filePath: 'package-lock.json' }),
      candidate({ scanner: 'grype', filePath: '/marketing/package-lock.json' }),
      candidate({ scanner: 'trivy', filePath: 'marketing/package-lock.json' }),
    ];

    const decisions = planDedup(rows);

    // Two independent groups, each collapsing 2 -> 1. NOT one group of 4.
    expect(decisions).toHaveLength(2);
    expect(decisions.every((d) => d.losers.length === 1)).toBe(true);
  });

  it('ignores a lone finding with no counterpart', () => {
    expect(planDedup([candidate({ scanner: 'grype' })])).toHaveLength(0);
  });

  it('ignores two rows from the SAME scanner — that is in-scan dedup\'s job', () => {
    const rows = [candidate({ scanner: 'grype' }), candidate({ scanner: 'grype' })];
    expect(planDedup(rows)).toHaveLength(0);
  });

  it('produces a stable ordering regardless of input order', () => {
    const rows = [
      candidate({ scanner: 'grype', ruleId: 'CVE-B' }),
      candidate({ scanner: 'trivy', ruleId: 'CVE-B' }),
      candidate({ scanner: 'grype', ruleId: 'CVE-A' }),
      candidate({ scanner: 'trivy', ruleId: 'CVE-A' }),
    ];
    const forward = planDedup(rows).map((d) => d.key);
    const reversed = planDedup([...rows].reverse()).map((d) => d.key);
    expect(forward).toEqual(reversed);
  });
});

describe('dedup reason round-trip', () => {
  it('produces a reason the SQL carry-forward filter and the report code both match', () => {
    const reason = dedupReason(candidate({ scanner: 'grype', ruleId: 'CVE-2026-45623' }));
    expect(reason.startsWith(DEDUP_REASON_PREFIX)).toBe(true);
    expect(isDedupReason(reason)).toBe(true);
  });

  it('does not misclassify a real dismissal', () => {
    expect(isDedupReason(null)).toBe(false);
    expect(isDedupReason('Accepted risk — internal tooling only')).toBe(false);
    expect(isDedupReason('Sanitized by framework default')).toBe(false);
  });
});
