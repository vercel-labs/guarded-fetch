import { afterEach, describe, expect, it, vi } from 'vitest';

/**
 * Stands in for a runtime that replaces the `undici` package with its own
 * shim: `Agent` constructs fine but has no `dispatch`, and `fetch` ignores
 * the `dispatcher` option. Bun behaves this way (checked on 1.1.45, 1.2.23,
 * 1.3.14 and 1.4.5).
 */
vi.mock('undici', async (importOriginal) => {
  const actual = await importOriginal<typeof import('undici')>();
  class ShimAgent {
    readonly closed = false;
  }
  return { ...actual, Agent: ShimAgent };
});

const { createGuardedFetch } = await import('./create-guarded-fetch');
const { createGuardedDispatcher, getSharedGuardedDispatcher } =
  await import('./guarded-dispatcher');
const { guardedFetch } = await import('./guarded-fetch');

const UNENFORCEABLE = /connect-time IP pinning .* cannot be enforced/;

describe('a runtime whose undici Agent cannot dispatch', () => {
  const fetchSpy = vi.fn(async () => new Response('ok'));

  afterEach(() => {
    fetchSpy.mockClear();
  });

  it('refuses to build the shared dispatcher', () => {
    expect(() => getSharedGuardedDispatcher()).toThrow(UNENFORCEABLE);
  });

  it('refuses to build a fresh dispatcher', () => {
    expect(() => createGuardedDispatcher()).toThrow(UNENFORCEABLE);
  });

  it('refuses to build a guarded fetch', () => {
    expect(() => createGuardedFetch()).toThrow(UNENFORCEABLE);
  });

  it('rejects guardedFetch before any request is sent', async () => {
    await expect(
      guardedFetch('https://93.184.215.14/', { fetch: fetchSpy }),
    ).rejects.toThrow(UNENFORCEABLE);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it('still lets a caller opt out with dispatcher: null', async () => {
    const response = await guardedFetch('https://93.184.215.14/', {
      fetch: fetchSpy,
      dispatcher: null,
    });
    expect(await response.text()).toBe('ok');
    expect(fetchSpy).toHaveBeenCalledTimes(1);
  });
});
