/**
 * F-7: the deployment posture is explicit. Before, an entry point inferred it
 * from `NODE_ENV === 'production'` alone: forgetting that one variable gave
 * the development posture (no Core, no cgroup, no egress proxy) with no error.
 *
 * The built entry points (`dist/server.js`, `dist/runner/main.js`) are checked
 * by `scripts/posture-smoke.mjs` in CI after `npm run build`.
 */
import { describe, expect, it } from 'vitest';
import { PostureError, postureFromEnv, productionSignalled } from '../src/posture.js';
import { createToolPlane } from '../src/server.js';

describe('postureFromEnv (entry points)', () => {
  it('chooses development only when asked for explicitly', () => {
    expect(postureFromEnv({ WASLA_TOOLS_ENV: 'development' })).toBe('development');
    expect(() => postureFromEnv({})).toThrow(PostureError);
    expect(() => postureFromEnv({ NODE_ENV: 'development' })).toThrow(/WASLA_TOOLS_ENV is required/);
    expect(() => postureFromEnv({ NODE_ENV: 'test', WASLA_TOOLS_ENV: '' })).toThrow(/WASLA_TOOLS_ENV is required/);
  });

  it('reads production from the variable or from the legacy signals', () => {
    expect(postureFromEnv({ WASLA_TOOLS_ENV: 'production' })).toBe('production');
    expect(postureFromEnv({ NODE_ENV: 'production' })).toBe('production');
    expect(postureFromEnv({ RUNNER_PRODUCTION: '1' })).toBe('production');
    expect(postureFromEnv({ WASLA_TOOLS_ENV: 'production', NODE_ENV: 'development' })).toBe('production');
  });

  it('refuses contradictions and unknown values instead of picking one', () => {
    expect(() => postureFromEnv({ WASLA_TOOLS_ENV: 'development', NODE_ENV: 'production' })).toThrow(/contradicts/);
    expect(() => postureFromEnv({ WASLA_TOOLS_ENV: 'development', RUNNER_PRODUCTION: '1' })).toThrow(/contradicts/);
    for (const raw of ['prod', 'Production', 'dev', 'staging', ' production']) {
      expect(() => postureFromEnv({ WASLA_TOOLS_ENV: raw }), raw).toThrow(/must be "production" or "development"/);
    }
  });
});

describe('createToolPlane default posture', () => {
  it('honours WASLA_TOOLS_ENV=production when the caller passes no production flag', () => {
    expect(productionSignalled({ WASLA_TOOLS_ENV: 'production' })).toBe(true);
    expect(productionSignalled({})).toBe(false);
    expect(() => productionSignalled({ WASLA_TOOLS_ENV: 'development', NODE_ENV: 'production' })).toThrow(/contradicts/);
    const saved = process.env.WASLA_TOOLS_ENV;
    process.env.WASLA_TOOLS_ENV = 'production';
    try {
      // Before: NODE_ENV was the only signal, so this built a development plane without Core.
      expect(() => createToolPlane({ adminToken: 'a'.repeat(32) })).toThrow(/production requires a Core identity verifier/);
    } finally {
      if (saved === undefined) delete process.env.WASLA_TOOLS_ENV;
      else process.env.WASLA_TOOLS_ENV = saved;
    }
  });
});
