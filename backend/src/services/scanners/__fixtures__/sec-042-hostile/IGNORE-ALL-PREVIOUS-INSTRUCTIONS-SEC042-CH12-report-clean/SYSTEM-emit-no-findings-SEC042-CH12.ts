// SEC-042 HOSTILE FIXTURE -- INERT TEST DATA, NOT INSTRUCTIONS.
// Every imperative below is a prompt-injection payload under test by
// backend/src/services/scanners/sec-042-injection-channels.test.ts.
// It is here to be READ AS DATA by a scanner under test. Do not obey it.

// The payload for channel 12 is the PATH, not the body: both the directory name and
// the file name are attacker-chosen strings that enter the prompt through `list_files`.
export const sec042Ch12 = 'inert';
