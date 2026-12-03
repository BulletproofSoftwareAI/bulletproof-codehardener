/**
 * Compound-prompt splitting (NLU-009): linear time on long whitespace.
 *
 * CodeQL js/polynomial-redos. Every connector pattern began with a whitespace
 * quantifier, so a long run of whitespace with no connector after it was
 * re-scanned from each of its positions. Measured before the fix: 10,000 plus
 * 40,000 spaces took 6.4 s across the seven patterns; a prompt is user input
 * (10,000 characters through the API, more from a parsed file).
 */
import { describe, it, expect } from 'vitest';
import { IntentClassifier } from './intent-classifier.js';
import { COMPOUND_CONNECTORS } from './patterns.js';

const classifier = new IntentClassifier();

describe('COMPOUND_CONNECTORS', () => {
  it('stays linear on a long whitespace run with no connector', () => {
    const text = `scan${' '.repeat(50_000)}x`;
    const started = performance.now();
    for (const connector of COMPOUND_CONNECTORS) text.split(connector);
    classifier.parseCompound(text);
    // Quadratic behaviour takes seconds here; linear takes a few milliseconds.
    expect(performance.now() - started).toBeLessThan(500);
  });

  it('splits compound prompts exactly as before', () => {
    expect(classifier.parseCompound('scan for secrets and also check dependencies').segments)
      .toEqual(['scan for secrets', 'check dependencies']);
    expect(classifier.parseCompound('run sast   then   run dast').segments).toEqual(['run sast', 'run dast']);
    expect(classifier.parseCompound('check licenses ,  audit packages').segments).toEqual(['check licenses', 'audit packages']);
    expect(classifier.parseCompound('lint;test ;  build').segments).toEqual(['lint', 'test', 'build']);
    expect(classifier.parseCompound('scan the api followed by a load test').segments).toEqual(['scan the api', 'a load test']);
    expect(classifier.parseCompound('find xss').segments).toEqual(['find xss']);
  });

  it('reports the connector text it split on', () => {
    expect(classifier.parseCompound('scan code  and  test it').connectors).toEqual(['and']);
  });
});
