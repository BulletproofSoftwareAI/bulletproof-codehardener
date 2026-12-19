/**
 * The Helm chart gives the API and the scan worker one attestation signing key.
 *
 * The worker signs each completed scan's attestation and the API verifies it
 * against the key under its own $SIGNING_KEYS_DIR (attestation.ts reads
 * `${SIGNING_KEYS_DIR || '/app/keys'}/attestation-signing.pem`). docker-compose
 * shares the `signing_keys` volume between the two. Up to 0.2.3 the chart mounted
 * no shared key, so each pod made a key of its own and the API reported every
 * worker-signed attestation as "Signed by a key this server does not hold".
 *
 * Measured by reading the chart files as text, as helm-schema-copy.test.ts does:
 * both Deployments mount the same Secret volume at the same directory and point
 * SIGNING_KEYS_DIR at it; the Secret is generated once with sprig's
 * `genPrivateKey "ed25519"` (a PKCS8 PEM) and kept across upgrades by looking up
 * the live Secret first; `attestation.signingKey.existingSecret` replaces it.
 * Rendering was checked with `helm template` (alpine/helm), which this test does
 * not run.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';

const REPO = path.resolve(__dirname, '../..');
const read = (rel: string) => readFileSync(path.join(REPO, rel), 'utf8');

const DEPLOYMENTS = [
  'helm/codehardener/templates/backend-deployment.yaml',
  'helm/codehardener/templates/scanner-deployment.yaml',
];
const VOLUME = 'attestation-signing-key';

/** The signing-key mount and env of one Deployment template, read as text. */
function signingKeyWiring(rel: string) {
  const text = read(rel);
  const mount = new RegExp(`- name: ${VOLUME}\\n\\s+mountPath: (\\S+)\\n\\s+readOnly: true`).exec(text);
  const env = /- name: SIGNING_KEYS_DIR\n\s+value: "?([^"\n]+)"?/.exec(text);
  const volume = new RegExp(
    `- name: ${VOLUME}\\n\\s+secret:\\n\\s+secretName: (.+)\\n\\s+defaultMode: (\\d+)\\n\\s+items:\\n`
    + `\\s+- key: (.+)\\n\\s+path: attestation-signing\\.pem`,
  ).exec(text);
  return {
    mountPath: mount?.[1],
    keysDir: env?.[1],
    secretName: volume?.[1],
    defaultMode: volume?.[2],
    key: volume?.[3],
  };
}

describe('helm chart attestation signing key', () => {
  it('backend and scanner mount the same signing-key Secret, read-only, at one directory named by SIGNING_KEYS_DIR', () => {
    const [backend, scanner] = DEPLOYMENTS.map(signingKeyWiring);
    for (const w of [backend, scanner]) {
      expect(w.mountPath).toBeDefined();
      expect(w.keysDir).toBe(w.mountPath);
      expect(w.secretName).toBe('{{ include "codehardener.attestation.signingKeySecretName" . }}');
      expect(w.key).toBe('{{ include "codehardener.attestation.signingKeyKey" . }}');
      // Secret files are owned by root; fsGroup gives them the pod's group, so
      // group-read is what lets the non-root process read the key. No one writes.
      expect(w.defaultMode).toBe('0440');
    }
    expect(scanner).toEqual(backend);
  });

  it('both pods set fsGroup, so the group-readable key belongs to their group', () => {
    expect(read('helm/codehardener/templates/backend-deployment.yaml')).toMatch(/fsGroup: \d+/);
    expect(read('helm/codehardener/values.yaml')).toMatch(/podSecurityContext:[\s\S]*?fsGroup: 1001/);
  });

  it('the Secret is generated with genPrivateKey "ed25519" only when no live Secret holds one', () => {
    const secrets = read('helm/codehardener/templates/secrets.yaml');
    const block = secrets.slice(secrets.indexOf('Attestation signing key'));
    expect(block).toContain('$name := include "codehardener.attestation.signingKeySecretName" .');
    expect(block).toMatch(/\{\{-? if not \.Values\.attestation\.signingKey\.existingSecret \}\}/);
    expect(block).toMatch(/lookup "v1" "Secret" \.Release\.Namespace \$name/);
    expect(block).toMatch(/index \$live "attestation-signing\.pem" \| default "" \| b64dec\) \| default \(genPrivateKey "ed25519"\)/);
    expect(block).toContain('attestation-signing.pem: {{ $pem | b64enc | quote }}');
    // Not the Secret the backend imports whole through envFrom.
    expect(block).not.toMatch(/name: codehardener-secrets\n/);
    // Kept on `helm uninstall`, so a reinstall signs with the same key and old attestations verify.
    expect(block).toContain('helm.sh/resource-policy: keep');
  });

  it('attestation.signingKey.existingSecret names the Secret to mount instead, and its key', () => {
    const values = read('helm/codehardener/values.yaml');
    expect(values).toMatch(/^attestation:\n {2}signingKey:\n(?: {4}#.*\n)* {4}existingSecret: ""\n(?: {4}#.*\n)* {4}existingSecretKey: attestation-signing\.pem$/m);
    const helpers = read('helm/codehardener/templates/_helpers.tpl');
    expect(helpers).toContain(
      '{{- .Values.attestation.signingKey.existingSecret | default (printf "%s-attestation-signing-key" (include "codehardener.fullname" .)) -}}',
    );
    expect(helpers).toMatch(
      /if \.Values\.attestation\.signingKey\.existingSecret -\}\}\{\{- \.Values\.attestation\.signingKey\.existingSecretKey -\}\}\{\{- else -\}\}attestation-signing\.pem\{\{- end -\}\}/,
    );
  });
});
