/**
 * The attestation page shows what the SIGNED predicate (v3) says the scan left
 * out by default (owner's ruling 2026-11-15).
 *
 * Measured by reading dashboard/src at 2a6cda4: the attestation page rendered
 * the score, the verification result and a summary block, and nothing of the
 * predicate; `Attestation` had no `predicate` field although
 * `GET /attestations/:id` serves it (backend attestations.controller.ts
 * transformAttestation). A v1/v2 attestation must say it carries no left-out
 * list rather than show an empty one.
 */
import '@testing-library/jest-dom/vitest';

import { render, screen, within } from '@testing-library/react';
import { describe, it, expect, vi, beforeEach } from 'vitest';

const state = vi.hoisted(() => ({ predicate: null as unknown, isSigned: true }));
const INJECTED = '<img src=x onerror="alert(1)"> scanner-configs/x.yaml';

const V3 = {
  type: 'https://github.com/BulletproofSoftwareAI/bulletproof-codehardener/attestation/scan/v3',
  score: 749,
  leftOut: {
    recorded: true,
    entries: [
      { scanner: '_file_inventory', rule: 'file-inventory.skip-dir-node-modules', count: 19034, countKind: 'exact', unit: 'files', source: 'file-walk.ts DEFAULT_EXCLUDED_DIRS' },
      { scanner: 'trivy', rule: 'trivy.secret-allow-rules', count: null, countKind: null, unit: 'findings', source: INJECTED },
    ],
    malformedDropped: [{ scanner: 'bandit', entries: 1 }],
    dismissedByDefaultRule: [{ scanner: 'gosec', rule: 'gosec.nosec', findings: 2 }],
  },
};

vi.mock('next/navigation', () => ({ useParams: () => ({ id: 'att-0123456789abcdef' }) }));
vi.mock('@/lib/api', () => ({
  attestationsApi: {
    get: vi.fn(async () => ({
      id: 'att-0123456789abcdef', scanId: 'scan-1', projectId: 'p', projectName: 'demo', score: 749,
      attestationType: 'in-toto', predicateType: (state.predicate as { type?: string } | null)?.type ?? null,
      subjectName: 'demo', subjectDigest: 'ab', signatureAlgorithm: 'ed25519-local', rekorLogId: null, rekorLogIndex: null,
      transparencyLogUrl: null, isSigned: state.isSigned, isVerifiable: state.isSigned, hasCertificate: state.isSigned,
      signedAt: '2026-11-15T12:00:00.000Z', createdAt: '2026-11-15T12:00:00.000Z',
      predicate: state.predicate,
    })),
    verify: vi.fn(async () => ({ valid: true, unsigned: false, signatureAlgorithm: 'ed25519-local' })),
  },
}));

const { default: AttestationDetailPage } = await import('@/app/attestations/[id]/page');
const { readAttestedLeftOut } = await import('@/lib/attested-left-out');

async function card() {
  render(<AttestationDetailPage />);
  return screen.findByTestId('attested-left-out');
}

beforeEach(() => { state.predicate = null; state.isSigned = true; });

describe('attestation page: what the signed predicate says was left out', () => {
  it('v3: lists each signed entry with its scanner, rule, count ("not counted") and source', async () => {
    state.predicate = V3;
    const block = await card();
    expect(block).toHaveTextContent('Predicate: scan/v3');
    expect(within(block).getByText('_file_inventory · file-inventory.skip-dir-node-modules')).toBeInTheDocument();
    expect(within(block).getByText('19,034 files')).toBeInTheDocument();
    expect(within(block).getByText('not counted')).toBeInTheDocument();
    expect(block).toHaveTextContent('Rule lives in: file-walk.ts DEFAULT_EXCLUDED_DIRS');
    expect(within(block).getByTestId('attested-left-out-dropped')).toHaveTextContent('bandit (1)');
    expect(block).toHaveTextContent('gosec · gosec.nosec: 2 finding(s)');
    // A source is rendered as text: the markup arrives as characters, not an element.
    expect(block).toHaveTextContent(INJECTED);
    expect(block.querySelector('img')).toBeNull();
  });

  // Review claim 9 (2026-11-15): the signed entry carries what its number claims.
  it('v3: says what each signed count claims (at least, at most, only part counted)', async () => {
    const e = (rule: string, count: number, countKind: string, unit = 'files') => ({ scanner: 'gosec', rule, count, countKind, unit, source: 's' });
    state.predicate = { ...V3, leftOut: { ...V3.leftOut, entries: [
      e('gosec.exclude-dirs', 0, 'partial'), e('x.cut', 12, 'lower-bound'), e('x.listed', 3, 'upper-bound', 'fingerprints'),
    ] } };
    const block = await card();
    expect(within(block).getByText('at least 0 files (only part counted)')).toBeInTheDocument();
    expect(within(block).getByText('at least 12 files')).toBeInTheDocument();
    expect(within(block).getByText('at most 3 fingerprints')).toBeInTheDocument();
  });

  it('v3 signed before the kind was: a number without a kind says the kind was not signed', async () => {
    state.predicate = { ...V3, leftOut: { ...V3.leftOut, entries: [
      { scanner: 'gosec', rule: 'gosec.exclude-dirs', count: 0, unit: 'files', source: 's' },
    ] } };
    const block = await card();
    expect(within(block).getByText('0 files (whether this is the whole effect was not signed)')).toBeInTheDocument();
  });

  it('a kind that is not one of the kinds makes the section unreadable', async () => {
    state.predicate = { ...V3, leftOut: { ...V3.leftOut, entries: [{ ...V3.leftOut.entries[0], countKind: 'about' }] } };
    expect(await card()).toHaveTextContent('could not be read');
  });

  // Review claim c (2026-11-15): the heading said "(signed)" for every attestation.
  it('says "(not signed)", and that nothing vouches for the list, on an unsigned attestation', async () => {
    state.predicate = V3;
    state.isSigned = false;
    const block = await card();
    expect(block).toHaveTextContent('Left out by default (not signed)');
    expect(block).not.toHaveTextContent('Left out by default (signed)');
    expect(within(block).getByTestId('attested-left-out-unsigned')).toHaveTextContent('carries no signature');
  });

  it('says "(signed)" on a signed one, with no unsigned warning', async () => {
    state.predicate = V3;
    const block = await card();
    expect(block).toHaveTextContent('Left out by default (signed)');
    expect(within(block).queryByTestId('attested-left-out-unsigned')).toBeNull();
  });

  it('v3 with nothing left out says so; with recorded:false it says nothing was recorded', async () => {
    state.predicate = { ...V3, leftOut: { recorded: true, entries: [], malformedDropped: [], dismissedByDefaultRule: [] } };
    let block = await card();
    expect(block).toHaveTextContent('No default rule left anything out of this scan.');
    expect(block).toHaveTextContent('Findings dismissed by a default rule');
    expect(block).toHaveTextContent('None.');
    block.remove();

    state.predicate = { ...V3, leftOut: { recorded: false, entries: [], malformedDropped: [], dismissedByDefaultRule: null } };
    render(<AttestationDetailPage />);
    block = (await screen.findAllByTestId('attested-left-out')).at(-1)!;
    expect(block).toHaveTextContent('Not recorded');
    expect(block).not.toHaveTextContent('No default rule left anything out');
    expect(block).toHaveTextContent('Not counted when this attestation was signed.');
  });

  it('v2: says the attestation carries no left-out list, instead of showing an empty one', async () => {
    state.predicate = { type: 'https://github.com/BulletproofSoftwareAI/bulletproof-codehardener/attestation/scan/v2', score: 800 };
    const block = await card();
    expect(block).toHaveTextContent('Predicate: scan/v2');
    expect(block).toHaveTextContent('signed before the attestation carried what the scan left out by default');
    expect(within(block).getByRole('link', { name: 'the scan' })).toHaveAttribute('href', '/scans/scan-1');
    expect(block).not.toHaveTextContent('No default rule left anything out');
  });

  it('an absent or malformed predicate is reported as unreadable, never as "nothing left out"', async () => {
    state.predicate = null;
    let block = await card();
    expect(block).toHaveTextContent('Predicate: unrecognised');
    expect(block).toHaveTextContent('could not be read');
    block.remove();

    state.predicate = { ...V3, leftOut: { ...V3.leftOut, entries: [{ rule: 'no-scanner' }] } };
    render(<AttestationDetailPage />);
    block = (await screen.findAllByTestId('attested-left-out')).at(-1)!;
    expect(block).toHaveTextContent('could not be read');
  });
});

describe('readAttestedLeftOut', () => {
  it('reads the stored JSON text as well as the parsed value', () => {
    expect(readAttestedLeftOut(JSON.stringify(V3))).toEqual(readAttestedLeftOut(V3));
    expect(readAttestedLeftOut(V3)).toMatchObject({ version: 'v3', leftOut: { entries: V3.leftOut.entries } });
  });

  it('v1 reads as v1 with no section', () => {
    expect(readAttestedLeftOut({ type: 'https://github.com/BulletproofSoftwareAI/bulletproof-codehardener/attestation/scan/v1' })).toEqual({ version: 'v1', leftOut: null });
  });
});
