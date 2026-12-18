/**
 * Deployment posture of an entry point (control plane, runner, VM runner).
 *
 * Production posture is what turns on every fail-closed check (Core identity,
 * delegated cgroups, egress proxy, attested isolation before dispatch). It used
 * to be inferred from `NODE_ENV === 'production'` alone, so an operator who
 * forgot one variable got the development posture silently — no error, no log.
 *
 * Rules (`WASLA_TOOLS_ENV`):
 * - `production` ⇒ production.
 * - `development` ⇒ development, but refused if `NODE_ENV=production` or
 *   `RUNNER_PRODUCTION=1` say otherwise (ambiguous ⇒ refuse, never pick).
 * - unset ⇒ production if `NODE_ENV=production` or `RUNNER_PRODUCTION=1`
 *   (the stricter reading); otherwise refused: the development posture is
 *   only ever chosen explicitly.
 * - any other value ⇒ refused.
 */
export const POSTURE_VAR = 'WASLA_TOOLS_ENV';
export type Posture = 'production' | 'development';

export class PostureError extends Error {
  readonly code = 'POSTURE_AMBIGUOUS';
}

/** Production signals other than `WASLA_TOOLS_ENV` that are present in `env`. */
function productionSignals(env: NodeJS.ProcessEnv): string[] {
  const signals: string[] = [];
  if (env.NODE_ENV === 'production') signals.push('NODE_ENV=production');
  if (env.RUNNER_PRODUCTION === '1') signals.push('RUNNER_PRODUCTION=1');
  return signals;
}

/** Posture of an entry point. Throws `PostureError` instead of guessing. */
export function postureFromEnv(env: NodeJS.ProcessEnv): Posture {
  const raw = env[POSTURE_VAR];
  const signals = productionSignals(env);
  if (raw === undefined || raw === '') {
    if (signals.length > 0) return 'production';
    throw new PostureError(`${POSTURE_VAR} is required (production|development); refusing to guess the development posture`);
  }
  if (raw === 'production') return 'production';
  if (raw === 'development') {
    if (signals.length > 0) throw new PostureError(`${POSTURE_VAR}=development contradicts ${signals.join(', ')}; refusing to start`);
    return 'development';
  }
  throw new PostureError(`${POSTURE_VAR} must be "production" or "development", got ${JSON.stringify(raw)}`);
}

/**
 * Library default for `createToolPlane({ production })` when the caller does
 * not pass it: production if any production signal is present; a contradictory
 * or invalid `WASLA_TOOLS_ENV` throws. Unset everywhere ⇒ false (library and
 * tests); the entry points use `postureFromEnv`, which refuses that case.
 */
export function productionSignalled(env: NodeJS.ProcessEnv): boolean {
  const raw = env[POSTURE_VAR];
  if (raw === undefined || raw === '') return productionSignals(env).length > 0;
  return postureFromEnv(env) === 'production';
}
