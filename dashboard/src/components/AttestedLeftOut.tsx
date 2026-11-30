'use client';

/**
 * What the scan left out by default, as SIGNED in the attestation (v3).
 *
 * Shown on the attestation page beside the verification result, so what a
 * verifier is told was left out is visible where the attestation is. A v1 or
 * v2 attestation was signed before the predicate carried this; the card says
 * so instead of showing an empty list, which would read as "nothing left out".
 *
 * Every string comes from the stored predicate (rule ids and sources written
 * by scanner adapters). It is rendered as React text only.
 */
import type { ReactNode } from 'react';
import Link from 'next/link';
import { readAttestedLeftOut } from '@/lib/attested-left-out';
import { leftOutCountLabel } from '@/components/LeftOutByDefault';
import { cn } from '@/lib/utils';

/**
 * `signed`: whether the attestation carries a signature (`Attestation.isSigned`).
 * The heading said "(signed)" for every attestation, unsigned ones included
 * (review claim c, 2026-11-15); an unsigned one says it is not.
 */
export function AttestedLeftOutCard({ predicate, scanId, signed }: { predicate: unknown; scanId?: string; signed: boolean }) {
  const reading = readAttestedLeftOut(predicate);
  const scanLink = scanId ? (
    <Link href={`/scans/${scanId}`} className="text-primary-400 hover:text-primary-300">the scan</Link>
  ) : 'the scan';

  return (
    <div className="card p-6" data-testid="attested-left-out">
      <h3 className="text-lg font-semibold text-text-primary mb-1">Left out by default ({signed ? 'signed' : 'not signed'})</h3>
      {!signed && (
        <p className="text-sm text-warning mb-2" data-testid="attested-left-out-unsigned">
          This attestation carries no signature: what it says the scan left out is stored, not signed, and nothing
          vouches for it.
        </p>
      )}
      <p className="text-xs text-text-tertiary mb-4 font-mono">
        Predicate: {reading.version === 'unknown' ? 'unrecognised' : `scan/${reading.version}`}
      </p>

      {'unreadable' in reading ? (
        <p className="text-sm text-warning">
          This attestation&apos;s predicate could not be read, so what it attests about defaults is not shown.
          The scan&apos;s own record is on {scanLink}.
        </p>
      ) : reading.leftOut === null ? (
        <p className="text-sm text-text-secondary">
          This attestation is scan/{reading.version}: it was signed before the attestation carried what the scan
          left out by default, and says nothing about it. What the scan left out is listed on {scanLink}.
        </p>
      ) : (
        <AttestedLeftOutBody leftOut={reading.leftOut} scanLink={scanLink} />
      )}
    </div>
  );
}

function AttestedLeftOutBody({ leftOut, scanLink }: {
  leftOut: NonNullable<ReturnType<typeof readAttestedLeftOut>['leftOut']>;
  scanLink: ReactNode;
}) {
  return (
    <div className="space-y-4">
      {!leftOut.recorded ? (
        <p className="text-sm text-warning">
          Not recorded: the scan was stored before what a scan leaves out by default was recorded, so this
          attestation cannot say what it left out.
        </p>
      ) : leftOut.entries.length === 0 ? (
        <p className="text-sm text-text-secondary">No default rule left anything out of this scan.</p>
      ) : (
        <>
          <p className="text-sm text-text-secondary">
            {leftOut.entries.length} rule(s), each with what it left out in this scan. What each rule leaves out
            and why are described on {scanLink}.
          </p>
          <ul className="space-y-1">
            {leftOut.entries.map((e, i) => (
              <li key={`${e.scanner}-${e.rule}-${i}`} className="text-sm rounded border border-border-primary bg-bg-secondary/40 p-2">
                <div className="flex flex-wrap items-baseline justify-between gap-2">
                  <span className="font-mono text-xs text-text-primary">{e.scanner} · {e.rule}</span>
                  <span className={cn('text-xs font-medium', e.count === null ? 'text-warning' : 'text-text-secondary')}>
                    {leftOutCountLabel(e, { kindSigned: false })}
                  </span>
                </div>
                <p className="text-xs text-text-tertiary"><span className="font-medium">Rule lives in:</span> {e.source}</p>
              </li>
            ))}
          </ul>
        </>
      )}

      {leftOut.malformedDropped.length > 0 && (
        <p className="text-sm text-warning" data-testid="attested-left-out-dropped">
          Malformed entries dropped:{' '}
          {leftOut.malformedDropped.map((d) => `${d.scanner} (${d.entries})`).join(', ')}
        </p>
      )}

      <div>
        <h4 className="text-xs font-semibold text-text-tertiary uppercase tracking-wider mb-1">
          Findings dismissed by a default rule
        </h4>
        {leftOut.dismissedByDefaultRule === null ? (
          <p className="text-sm text-warning">Not counted when this attestation was signed.</p>
        ) : leftOut.dismissedByDefaultRule.length === 0 ? (
          <p className="text-sm text-text-secondary">None.</p>
        ) : (
          <ul className="text-sm text-text-secondary space-y-0.5">
            {leftOut.dismissedByDefaultRule.map((d) => (
              <li key={`${d.scanner}-${d.rule}`}>
                <span className="font-mono text-xs">{d.scanner} · {d.rule}</span>: {d.findings.toLocaleString()} finding(s)
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}
