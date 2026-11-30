/**
 * Which transport do the AI stages use? ONE decision, made in ONE place.
 *
 * There are two ways the five LLM stages (llm-threatmodel, llm-vuln-scan, llm-triage,
 * llm-patch and the llm-verifier) can reach a model, and the operator chooses:
 *
 *   `api-key`  the operator's own Anthropic API key (`ANTHROPIC_API_KEY`). The
 *              container-side tool loop talks to api.anthropic.com directly.
 *   `runner`   the optional `llm-runner` service (`CLAUDE_BRIDGE_URL`): the pinned,
 *              unmodified Claude Code CLI, signed in with the operator's own Claude
 *              subscription, behind the authenticated single-shot bridge.
 *
 * The shipped default is NEITHER. See docs/AI-TRANSPORTS.md.
 *
 * WHY THIS FILE EXISTS. Through 0.2.1 the two callers disagreed: `llm-verifier.ts`
 * tried the bridge first and `llm-agent.ts` tried the API key first, so with both
 * configured one scan's stages silently split across two transports, two bills and
 * two different disclosures of what leaves the machine. Nothing recorded that a
 * choice had been made, because no code made one.
 *
 * THE RULE.
 *   1. A transport is used ONLY when `LLM_TRANSPORT` names it (`api-key` | `runner`)
 *      AND that transport is configured. If the named transport is not configured,
 *      that is a configuration error: the stages do not run, and they do NOT fall
 *      back to the other transport.
 *   2. With `LLM_TRANSPORT` unset, NOTHING runs, whatever credentials happen to be
 *      present. A credential in the environment is not a choice: Compose fills the
 *      key's default-empty substitution from the operator's SHELL as well as from
 *      the env file, so a key exported for some other tool reaches this process
 *      without anyone having decided to send source code anywhere. (The first 0.2.2
 *      draft of this rule used "the one configured transport" here; that turned
 *      route A on by accident.) If a credential or runner URL IS present while the
 *      setting is unset, the skip says so and names the setting.
 *   3. With nothing configured and nothing chosen, nothing runs and nothing is
 *      transmitted. This is the shipped default.
 *
 * FAIL CLOSED means "do not call a model", never "crash the scan": every state other
 * than `selected` surfaces as a structured, human-readable stage skip.
 */
import { env } from '../../config/env.js';
import { bridgeConfigured } from './claude-bridge-client.js';

export type LlmTransport = 'api-key' | 'runner';

export const LLM_TRANSPORTS: readonly LlmTransport[] = ['api-key', 'runner'];

/** The inputs to the decision. Booleans and one string: no secret ever enters here. */
export interface LlmTransportFacts {
  /** The raw `LLM_TRANSPORT` setting. Empty, whitespace or undefined all mean unset. */
  setting: string | undefined;
  /** `ANTHROPIC_API_KEY` is non-empty. */
  apiKeyConfigured: boolean;
  /** `CLAUDE_BRIDGE_URL` is set (the operator pointed this install at a runner). */
  runnerConfigured: boolean;
}

export type LlmTransportProblem =
  /** One or both transports are configured, and `LLM_TRANSPORT` does not choose. */
  | 'not_chosen'
  /** `LLM_TRANSPORT` names a transport that is not configured. */
  | 'selected_not_configured'
  /** `LLM_TRANSPORT` is not one of the two known values. */
  | 'unknown_setting';

export type LlmTransportDecision =
  | { status: 'selected'; transport: LlmTransport }
  | { status: 'none' }
  | { status: 'misconfigured'; problem: LlmTransportProblem; message: string };

const GUIDE = 'See docs/AI-TRANSPORTS.md.';

/**
 * THE decision. Pure: same facts in, same decision out, no environment, no I/O.
 * Every caller that needs to know which transport applies goes through this.
 */
export function decideLlmTransport(facts: LlmTransportFacts): LlmTransportDecision {
  const setting = (facts.setting ?? '').trim();

  if (setting !== '') {
    if (setting !== 'api-key' && setting !== 'runner') {
      return {
        status: 'misconfigured',
        problem: 'unknown_setting',
        // The bad value is NOT echoed: this text reaches scan results and reports,
        // and an operator who pasted a credential into the wrong variable should not
        // find it there.
        message: 'LLM_TRANSPORT is set to a value that is not recognised. Use `api-key` or '
          + `\`runner\`, or leave it empty. No AI stage will run until it is corrected. ${GUIDE}`,
      };
    }
    const configured = setting === 'api-key' ? facts.apiKeyConfigured : facts.runnerConfigured;
    if (!configured) {
      return {
        status: 'misconfigured',
        problem: 'selected_not_configured',
        message: setting === 'api-key'
          ? 'LLM_TRANSPORT=api-key, but ANTHROPIC_API_KEY is empty. Set ANTHROPIC_API_KEY, or '
            + `change LLM_TRANSPORT. The other transport is not used as a fallback. ${GUIDE}`
          : 'LLM_TRANSPORT=runner, but CLAUDE_BRIDGE_URL is empty. Set CLAUDE_BRIDGE_URL to the '
            + 'llm-runner service (http://llm-runner:7010) and start it, or change LLM_TRANSPORT. '
            + `The other transport is not used as a fallback. ${GUIDE}`,
      };
    }
    return { status: 'selected', transport: setting };
  }

  // LLM_TRANSPORT is unset from here on, and NOTHING below returns `selected`.
  // Presence of a credential is not consent to use it.
  if (facts.apiKeyConfigured || facts.runnerConfigured) {
    const both = facts.apiKeyConfigured && facts.runnerConfigured;
    const present = both
      ? 'ANTHROPIC_API_KEY and CLAUDE_BRIDGE_URL are both set'
      : facts.apiKeyConfigured ? 'ANTHROPIC_API_KEY is set' : 'CLAUDE_BRIDGE_URL is set';
    const fix = both
      ? 'Set LLM_TRANSPORT to `api-key` or `runner`'
      : facts.apiKeyConfigured ? 'Set LLM_TRANSPORT to `api-key`' : 'Set LLM_TRANSPORT to `runner`';
    return {
      status: 'misconfigured',
      problem: 'not_chosen',
      message: `An AI transport is configured but none is chosen: ${present}, and LLM_TRANSPORT is `
        + `empty. ${fix} to use it. No AI stage runs until then; a credential that happens to be `
        + `present in the environment is never used on its own. ${GUIDE}`,
    };
  }
  return { status: 'none' };
}

/** The facts as the environment states them. Synchronous; reads no file. */
export function llmTransportFacts(): LlmTransportFacts {
  return {
    setting: env.LLM_TRANSPORT,
    apiKeyConfigured: Boolean(env.ANTHROPIC_API_KEY),
    runnerConfigured: Boolean(env.CLAUDE_BRIDGE_URL),
  };
}

/** A stage skip, in the scanner-coverage vocabulary. */
export interface LlmTransportSkip {
  skipReason: 'no_llm_api_key' | 'llm_transport_misconfigured';
  skipHint: string;
}

/**
 * The hint for "no usable AI transport", for a named feature.
 *
 * Two different situations reach it and the operator needs to be told which:
 * nothing is configured at all (the shipped default), or the runner is configured
 * but its two shared secrets cannot be read, which in practice means the
 * `llm-runner` service was never started.
 */
export function llmNoTransportHint(feature: string): string {
  const facts = llmTransportFacts();
  if ((facts.setting ?? '').trim() === 'runner' && facts.runnerConfigured) {
    return `The runner transport is chosen and CLAUDE_BRIDGE_URL is set, but the llm-runner's access token and signing key could not `
      + `be read (CLAUDE_BRIDGE_TOKEN_FILE / CLAUDE_BRIDGE_HMAC_KEY_FILE), so ${feature} did not run. `
      + 'Start the runner (`docker compose --profile llm-runner up -d`), then restart the scanner. '
      + GUIDE;
  }
  return `No AI transport is configured, so ${feature} did not run. Either set ANTHROPIC_API_KEY (your `
    + 'own Anthropic API key) and set LLM_TRANSPORT to `api-key`, or start the optional llm-runner '
    + 'service, set CLAUDE_BRIDGE_URL and set LLM_TRANSPORT to `runner` (your own Claude subscription, '
    + `self-hosted installs only). ${GUIDE}`;
}

/**
 * The pre-flight every AI stage runs before any other work: `null` to proceed, or the
 * skip to report. Synchronous and environment-level, so a stage can ask it before it
 * has loaded a project, read a file or spent a token.
 *
 * `selected` here means "LLM_TRANSPORT names a transport that is configured". Whether the
 * runner's secrets are actually readable is established at call time by
 * `resolveLlmTransport`, which never falls back to the other transport either.
 */
export function llmTransportSkip(feature: string): LlmTransportSkip | null {
  const decision = decideLlmTransport(llmTransportFacts());
  if (decision.status === 'selected') return null;
  if (decision.status === 'none') {
    return { skipReason: 'no_llm_api_key', skipHint: llmNoTransportHint(feature) };
  }
  return { skipReason: 'llm_transport_misconfigured', skipHint: decision.message };
}

/**
 * Thrown at call time when the transport configuration is contradictory. A stage's
 * pre-flight normally reports this as a skip before any call is attempted; this is
 * what stops a caller that skipped the pre-flight from reaching a model anyway.
 */
export class LlmTransportConfigError extends Error {
  readonly problem: LlmTransportProblem;
  constructor(problem: LlmTransportProblem, message: string) {
    super(message);
    this.name = 'LlmTransportConfigError';
    this.problem = problem;
  }
}

/**
 * The transport for THIS call, or `null` when none is usable.
 *
 *   - throws `LlmTransportConfigError` when the configuration is contradictory;
 *   - returns `null` when nothing is configured, or when the runner is the chosen
 *     transport but its token / HMAC key cannot be read. `null` never means "try the
 *     other one": the caller reports a skip.
 *
 * `runnerConfigured` is true here when the URL is set OR the client reports the
 * runner fully usable. Neither makes the runner the transport: only the
 * `LLM_TRANSPORT` setting does. With the setting unset this returns `null` when
 * nothing is configured and throws (`not_chosen`) when something is.
 */
export async function resolveLlmTransport(): Promise<LlmTransport | null> {
  const runnerUsable = await bridgeConfigured();
  const facts = llmTransportFacts();
  const decision = decideLlmTransport({
    ...facts,
    runnerConfigured: facts.runnerConfigured || runnerUsable,
  });
  if (decision.status === 'misconfigured') {
    throw new LlmTransportConfigError(decision.problem, decision.message);
  }
  if (decision.status === 'none') return null;
  if (decision.transport === 'runner' && !runnerUsable) return null;
  return decision.transport;
}
