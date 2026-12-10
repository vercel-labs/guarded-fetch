import { beforeEach, describe, expect, it, vi, type Mock } from 'vitest';
vi.mock('./resolve-host', () => ({ resolveHost: vi.fn() }));

import { checkHostnameSafetyForServerSideFetch } from './hostname-safety';
import { resolveHost } from './resolve-host';
import { HostnameUnsafeSubReason } from './url-blocked';

const mockLookup = resolveHost as unknown as Mock;

beforeEach(() => {
  mockLookup.mockReset();
});

describe(checkHostnameSafetyForServerSideFetch, () => {
  it('classifies empty hostname', async () => {
    await expect(checkHostnameSafetyForServerSideFetch('')).resolves.toEqual({
      safe: false,
      subReason: HostnameUnsafeSubReason.INVALID,
    });
  });

  it('classifies localhost', async () => {
    await expect(
      checkHostnameSafetyForServerSideFetch('localhost'),
    ).resolves.toEqual({
      safe: false,
      subReason: HostnameUnsafeSubReason.LOCALHOST,
    });
    expect(mockLookup).not.toHaveBeenCalled();
  });

  it('classifies .localhost suffix', async () => {
    await expect(
      checkHostnameSafetyForServerSideFetch('app.localhost'),
    ).resolves.toEqual({
      safe: false,
      subReason: HostnameUnsafeSubReason.LOCALHOST,
    });
  });

  it('classifies .local mDNS names', async () => {
    await expect(
      checkHostnameSafetyForServerSideFetch('printer.local'),
    ).resolves.toEqual({
      safe: false,
      subReason: HostnameUnsafeSubReason.LOCAL_DOMAIN,
    });
  });

  it('classifies unsafe IP literals', async () => {
    await expect(
      checkHostnameSafetyForServerSideFetch('10.0.0.1'),
    ).resolves.toEqual({
      safe: false,
      subReason: HostnameUnsafeSubReason.IP_LITERAL_UNSAFE,
    });
    expect(mockLookup).not.toHaveBeenCalled();
  });

  it('accepts public IP literals', async () => {
    await expect(
      checkHostnameSafetyForServerSideFetch('8.8.8.8'),
    ).resolves.toEqual({
      safe: true,
    });
  });

  it('classifies DNS resolution failure and preserves the cause', async () => {
    const dnsError = Object.assign(new Error('queryA ENOTFOUND nx.invalid'), {
      code: 'ENOTFOUND',
    });
    mockLookup.mockRejectedValueOnce(dnsError);
    await expect(
      checkHostnameSafetyForServerSideFetch('nx.invalid'),
    ).resolves.toEqual({
      safe: false,
      subReason: HostnameUnsafeSubReason.DNS_RESOLUTION_FAILED,
      cause: dnsError,
    });
  });

  it('preserves ETIMEOUT cause on DNS timeout', async () => {
    const timeoutError = Object.assign(
      new Error('queryA ETIMEOUT slow.invalid'),
      { code: 'ETIMEOUT' },
    );
    mockLookup.mockRejectedValueOnce(timeoutError);
    await expect(
      checkHostnameSafetyForServerSideFetch('slow.invalid'),
    ).resolves.toEqual({
      safe: false,
      subReason: HostnameUnsafeSubReason.DNS_RESOLUTION_FAILED,
      cause: timeoutError,
    });
  });

  it('classifies empty DNS answers', async () => {
    mockLookup.mockResolvedValueOnce([]);
    await expect(
      checkHostnameSafetyForServerSideFetch('empty.example'),
    ).resolves.toEqual({
      safe: false,
      subReason: HostnameUnsafeSubReason.DNS_RESOLUTION_FAILED,
    });
  });

  it('classifies private addresses from DNS', async () => {
    mockLookup.mockResolvedValueOnce([{ address: '10.0.0.1', family: 4 }]);
    await expect(
      checkHostnameSafetyForServerSideFetch('metadata.attacker.example'),
    ).resolves.toEqual({
      safe: false,
      subReason: HostnameUnsafeSubReason.DNS_UNSAFE_ADDRESS,
    });
  });

  it('accepts public DNS answers', async () => {
    mockLookup.mockResolvedValueOnce([{ address: '93.184.216.34', family: 4 }]);
    await expect(
      checkHostnameSafetyForServerSideFetch('example.com'),
    ).resolves.toEqual({
      safe: true,
    });
  });

  it.each([
    ['localhost.', HostnameUnsafeSubReason.LOCALHOST],
    ['local', HostnameUnsafeSubReason.LOCAL_DOMAIN],
    ['server.local.', HostnameUnsafeSubReason.LOCAL_DOMAIN],
    ['internal', HostnameUnsafeSubReason.LOCAL_DOMAIN],
    ['metadata.google.internal', HostnameUnsafeSubReason.LOCAL_DOMAIN],
  ])('classifies %s by name without DNS', async (hostname, subReason) => {
    await expect(
      checkHostnameSafetyForServerSideFetch(hostname),
    ).resolves.toEqual({ safe: false, subReason });
    expect(mockLookup).not.toHaveBeenCalled();
  });

  it('resolves a trailing-dot name as given', async () => {
    mockLookup.mockResolvedValueOnce([{ address: '8.8.8.8', family: 4 }]);
    await expect(
      checkHostnameSafetyForServerSideFetch('example.com.'),
    ).resolves.toEqual({ safe: true });
    expect(mockLookup).toHaveBeenCalledWith('example.com.');
  });
});
