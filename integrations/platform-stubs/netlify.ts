/**
 * Netlify Build Plugin Stub
 *
 * Runs Code Hardener security scan during Netlify build.
 * Install: npm install netlify-plugin-codehardener
 *
 * The API key (input `apiKey` or CODEHARDENER_API_KEY) is sent as
 * `Authorization: ApiKey <key>`; a key sent as `Bearer` is read as a JWT and
 * answers 401. It needs the permissions scans:write and scans:read.
 *
 * The project id (input `projectId` or CODEHARDENER_PROJECT_ID) is REQUIRED: the
 * id (a UUID) of the Code Hardener project to scan. POST /api/v1/scans answers
 * 422 without it, so the build fails before any request when it is missing.
 */

interface NetlifyPluginInputs {
  profile?: string;
  failOn?: string;
  apiKey?: string;
  projectId?: string;
}

interface NetlifyBuildUtils {
  build: { failBuild: (msg: string) => void };
  status: { show: (opts: { summary: string; text: string }) => void };
}

export const onPreBuild = async ({
  inputs,
  utils,
}: {
  inputs: NetlifyPluginInputs;
  utils: NetlifyBuildUtils;
}) => {
  const apiUrl = process.env.CODEHARDENER_URL || 'http://localhost:4000';
  const apiKey = inputs.apiKey || process.env.CODEHARDENER_API_KEY;

  if (!apiKey) {
    console.log('CODEHARDENER_API_KEY not set — skipping security scan');
    return;
  }

  const profile = inputs.profile || 'quick';
  const failOn = inputs.failOn || 'critical';

  // Operator ruling Q34. Validated BEFORE any network work, and loudly: an
  // unrecognised `failOn` used to fall off the end of the if-chain below and
  // leave the build ungated while looking configured. A typo in a gate's
  // configuration is a broken gate, and nothing here can tell "the user meant
  // critical" from "the user meant no gate", so it refuses to guess.
  const VALID_FAIL_ON = ['never', 'critical', 'high', 'medium', 'low'];
  if (!VALID_FAIL_ON.includes(failOn)) {
    utils.build.failBuild(
      `Code Hardener: unsupported failOn value '${failOn}'. Valid values: ${VALID_FAIL_ON.join(', ')}. Refusing to run an ungated check.`,
    );
    return;
  }

  const projectId = inputs.projectId || process.env.CODEHARDENER_PROJECT_ID;
  if (!projectId) {
    utils.build.failBuild(
      'Code Hardener: no project id. Set the plugin input `projectId` or CODEHARDENER_PROJECT_ID to the id of the project to scan (POST /api/v1/scans requires it).',
    );
    return;
  }

  console.log(`Running Code Hardener ${profile} scan...`);

  // Q34 DEFECT 2, second cause. These live OUTSIDE the try, and the gate that
  // reads them runs outside it too. `utils.build.failBuild` THROWS — that is how
  // it fails a Netlify build — so calling it from inside the try meant the catch
  // below immediately swallowed it and logged the deliberate build failure as a
  // "non-blocking" scan error. The gate could not fail the build even when it
  // decided to. Fixing the count shape alone would have left a gate that reads
  // the right number and still cannot act on it.
  let score = 0;
  let critical = 0;
  let high = 0;
  let medium = 0;
  let low = 0;

  // THE VERDICT, and whether one was ever produced.
  //
  // `riskLevel` was never read by this plugin at all — the gate below judged
  // counts only. `completed` records whether the poll loop actually SAW a
  // terminal `completed` status, because falling out of that loop was previously
  // indistinguishable from a clean scan: the counts stay at their initialised 0,
  // `utils.status.show` reports "Score: 0/1000", and every count arm compares
  // `0 > 0` and passes. A build whose scan never finished went green.
  //
  // `noVerdictReason` collapses the two ways that happens — poll exhaustion and a
  // thrown request error — into ONE fact, because they are one fact: no verdict
  // was produced. The cause differs; the consequence for a gate does not.
  let riskLevel: string | null = null;
  let completed = false;
  let noVerdictReason: string | null = null;

  try {
    const response = await fetch(`${apiUrl}/api/v1/scans`, {
      method: 'POST',
      headers: {
        'Authorization': `ApiKey ${apiKey}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        projectId,
        repositoryUrl: process.env.REPOSITORY_URL,
        branch: process.env.BRANCH,
        commitSha: process.env.COMMIT_REF,
        profile,
        triggerType: 'netlify',
      }),
    });

    const result = await response.json() as Record<string, any>;
    const scanId = result.data?.id;

    // Poll for completion
    for (let i = 0; i < 100; i++) {
      await new Promise(r => setTimeout(r, 3000));
      const status = await fetch(`${apiUrl}/api/v1/scans/${scanId}`, {
        headers: { 'Authorization': `ApiKey ${apiKey}` },
      }).then(r => r.json()) as Record<string, any>;

      if (status.data?.status === 'completed') {
        score = status.data.score || 0;
        // Q34 DEFECT 2. `findingsCount` is the severity MAP the API serves
        // (openapi.yaml:741-749). `findingsSummary`, which these lines used to
        // read, is an ARRAY of open finding objects (openapi.yaml:758-763) — and
        // in JavaScript `array.critical` is `undefined`, which `|| 0` turned into
        // a clean zero. Not an error, not a warning: a permanent 0 that made this
        // gate incapable of firing for any scan, on any project, ever.
        critical = status.data.findingsCount?.critical || 0;
        high = status.data.findingsCount?.high || 0;
        medium = status.data.findingsCount?.medium || 0;
        low = status.data.findingsCount?.low || 0;
        // `?? 'unknown'` and not `|| 'unknown'`: a gate reads this, and the right
        // default for an absent verdict is the terminal one, not a pass.
        riskLevel = status.data.riskLevel ?? 'unknown';
        completed = true;
        break;
      }
    }

    if (!completed) {
      noVerdictReason = 'the scan did not complete within the poll window';
    }
  } catch (error) {
    // The REQUEST error is still logged rather than thrown — but it no longer
    // ends in a green build. Before this, the catch swallowed the failure and
    // execution fell through to a gate reading five zeros that had never been
    // assigned, so an API outage produced "Score: 0/1000" and a PASS. That is the
    // same "assessed nothing, reported clean" masquerade the verdict gate exists
    // to stop, arriving by a different route.
    console.log('Code Hardener scan failed:', error);
    noVerdictReason = `the scan request failed: ${error instanceof Error ? error.message : String(error)}`;
  }

  utils.status.show({
    summary: `Score: ${score}/1000`,
    text: `Critical: ${critical}, High: ${high}, Medium: ${medium}, Low: ${low}`,
  });

  // ---- REQ-SB-061 / Q22: a scan that assessed NOTHING fails the build --------
  //
  // Ported from `github-action/action.yml`, which was the only surface that had
  // this. BOTH arms are DELIBERATELY BEFORE, AND INDEPENDENT OF, `failOn`.
  // `failOn` selects which finding SEVERITY blocks a build — a policy choice
  // about results. Neither of these is a result: they are the absence of one.
  // `failOn: 'never'` says "do not block me on what you found", which cannot
  // sensibly mean "do not tell me you found nothing because you read nothing".
  if (noVerdictReason !== null) {
    utils.build.failBuild(
      `Code Hardener produced no verdict for this build — ${noVerdictReason}. ` +
      'The zero score and zero finding counts shown above are placeholders that were never assigned, not a clean result.',
    );
    return;
  }

  // `unknown` is the TERMINAL not-assessed verdict (REQ-SB-061 / operator ruling
  // Q22): the scan ran, and no analyzer produced a usable reading.
  if (riskLevel === 'unknown') {
    utils.build.failBuild(
      "Code Hardener could not assess this code: verdict 'unknown' — no analyzer produced a usable reading (REQ-SB-061 / operator ruling Q22). " +
      'Either no analyzer was dispatched at all, or every dispatched analyzer failed, skipped, or read zero files. ' +
      'This is a hard FAIL, not a clean result — the score is capped and the finding count is zero because nothing was assessed, not because nothing is wrong. ' +
      "Check the scan's coverage report for the per-analyzer reason.",
    );
    return;
  }

  // Each arm fails on its own severity AND everything above it. `medium` and
  // `low` were unimplemented before Q34, so those settings silently passed.
  if (failOn === 'never') return;
  if (failOn === 'critical' && critical > 0) {
    utils.build.failBuild(`Code Hardener: ${critical} critical findings`);
  } else if (failOn === 'high' && (critical + high) > 0) {
    utils.build.failBuild(`Code Hardener: ${critical} critical, ${high} high findings`);
  } else if (failOn === 'medium' && (critical + high + medium) > 0) {
    utils.build.failBuild(`Code Hardener: ${critical} critical, ${high} high, ${medium} medium findings`);
  } else if (failOn === 'low' && (critical + high + medium + low) > 0) {
    utils.build.failBuild(`Code Hardener: ${critical} critical, ${high} high, ${medium} medium, ${low} low findings`);
  }
};
