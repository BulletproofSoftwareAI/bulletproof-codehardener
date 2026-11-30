/**
 * A gitleaks history finding says which version of the file its line number is in.
 *
 * 0.2.2 closure triage (CLOSURE.md, product defect 3, "related"): in git mode gitleaks reports the line in
 * the file as the commit it names has it; the finding was shown against today's file, where that line held
 * other text. The description now names the commit; a `--no-git` finding (no commit) is unchanged.
 */
import { describe, it, expect } from 'vitest';
import { historyLineNote } from './gitleaks.js';

describe('historyLineNote', () => {
  it('names the commit and says the line is that commit\'s', () => {
    expect(historyLineNote({ Commit: '6c4f8431a2b3c4d5e6f708192a3b4c5d6e7f8091', StartLine: 42 }))
      .toBe(' Found in commit 6c4f8431a2b3: line 42 is the line in the file as that commit has it, which can differ from the file in the checkout.');
  });

  it('says nothing when gitleaks named no commit (--no-git)', () => {
    expect(historyLineNote({ Commit: '', StartLine: 42 })).toBe('');
  });

  it('says nothing for a commit field that is not a commit id', () => {
    expect(historyLineNote({ Commit: 'not a sha; rm', StartLine: 3 })).toBe('');
  });
});
