import dns from 'node:dns';

import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import { assertUrlIsSafeToFetch } from './assert-url-safe';
import {
  GuardedFetchError,
  GuardedFetchErrorCode,
  OPAQUE_ERROR_MESSAGE,
} from './errors';
import { guardedFetch } from './guarded-fetch';
import {
  startDnsStubServer,
  type DnsStubServer,
} from './test-utils/dns-stub-server';

let stub: DnsStubServer;
let originalServers: string[];

beforeAll(async () => {
  originalServers = dns.getServers();
  stub = await startDnsStubServer();
  dns.setServers([stub.address]);
});

afterAll(async () => {
  dns.setServers(originalServers);
  await stub.close();
});

beforeEach(() => {
  stub.records.clear();
  stub.queries.clear();
});

describe('preflight DNS failure cause preservation (resolver-level)', () => {
  it('preserves ENOTFOUND cause through assertUrlIsSafeToFetch', async () => {
    const error = await assertUrlIsSafeToFetch(
      'https://missing.example.test/',
    ).catch((caught: unknown) => caught);

    expect(error).toBeInstanceOf(GuardedFetchError);
    const guarded = error as GuardedFetchError;
    expect(guarded.code).toBe(GuardedFetchErrorCode.HOSTNAME_UNSAFE);
    expect(guarded.cause).toMatchObject({ code: dns.NOTFOUND });
  });

  it('preserves ETIMEOUT cause through guardedFetch when the resolver never answers', async () => {
    stub.records.set('blackhole.example.test', { blackhole: true });

    const error = await guardedFetch('https://blackhole.example.test/', {
      timeoutMs: 10_000,
    }).catch((caught: unknown) => caught);

    expect(error).toBeInstanceOf(GuardedFetchError);
    const guarded = error as GuardedFetchError;
    expect(guarded.code).toBe(GuardedFetchErrorCode.HOSTNAME_UNSAFE);
    expect(guarded.cause).toMatchObject({
      code: dns.TIMEOUT,
      hostname: 'blackhole.example.test',
    });
  }, 10_000);

  it('preserves ETIMEOUT cause in opaqueErrors mode without leaking message details', async () => {
    stub.records.set('blackhole-opaque.example.test', { blackhole: true });

    const error = await guardedFetch('https://blackhole-opaque.example.test/', {
      timeoutMs: 10_000,
      opaqueErrors: true,
    }).catch((caught: unknown) => caught);

    expect(error).toBeInstanceOf(GuardedFetchError);
    const guarded = error as GuardedFetchError;
    expect(guarded.code).toBe(GuardedFetchErrorCode.HOSTNAME_UNSAFE);
    expect(guarded.message).toBe(OPAQUE_ERROR_MESSAGE);
    expect(guarded.cause).toMatchObject({
      code: dns.TIMEOUT,
      hostname: 'blackhole-opaque.example.test',
    });
  }, 10_000);
});
