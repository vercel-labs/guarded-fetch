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

let stub: DnsStubServer | undefined;
let originalServers: string[] | undefined;

beforeAll(async () => {
  originalServers = dns.getServers();
  stub = await startDnsStubServer();
  dns.setServers([stub.address]);
});

afterAll(async () => {
  try {
    if (originalServers) {
      dns.setServers(originalServers);
    }
  } finally {
    await stub?.close();
  }
});

beforeEach(() => {
  stub?.records.clear();
  stub?.queries.clear();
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
    expect(stub?.queries.get('missing.example.test/A')).toBeGreaterThanOrEqual(
      1,
    );
  });

  it('preserves ETIMEOUT cause through guardedFetch in normal and opaqueErrors modes', async () => {
    stub?.records.set('blackhole.example.test', { blackhole: true });
    stub?.records.set('blackhole-opaque.example.test', { blackhole: true });

    const [normalError, opaqueError] = await Promise.all([
      guardedFetch('https://blackhole.example.test/', {
        timeoutMs: 10_000,
      }).catch((caught: unknown) => caught),
      guardedFetch('https://blackhole-opaque.example.test/', {
        timeoutMs: 10_000,
        opaqueErrors: true,
      }).catch((caught: unknown) => caught),
    ]);

    expect(normalError).toBeInstanceOf(GuardedFetchError);
    const normalGuarded = normalError as GuardedFetchError;
    expect(normalGuarded.code).toBe(GuardedFetchErrorCode.HOSTNAME_UNSAFE);
    expect(normalGuarded.cause).toMatchObject({
      code: dns.TIMEOUT,
      hostname: 'blackhole.example.test',
    });

    expect(opaqueError).toBeInstanceOf(GuardedFetchError);
    const opaqueGuarded = opaqueError as GuardedFetchError;
    expect(opaqueGuarded.code).toBe(GuardedFetchErrorCode.HOSTNAME_UNSAFE);
    expect(opaqueGuarded.message).toBe(OPAQUE_ERROR_MESSAGE);
    expect(opaqueGuarded.cause).toMatchObject({
      code: dns.TIMEOUT,
      hostname: 'blackhole-opaque.example.test',
    });

    expect(
      stub?.queries.get('blackhole.example.test/A'),
    ).toBeGreaterThanOrEqual(1);
    expect(
      stub?.queries.get('blackhole-opaque.example.test/A'),
    ).toBeGreaterThanOrEqual(1);
  }, 15_000);
});
