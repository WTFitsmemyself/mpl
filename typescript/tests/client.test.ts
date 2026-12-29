import { describe, it, expect, afterEach, vi } from 'vitest';
import { Client, MplError } from '../src/index';

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('Client error paths', () => {
  it('reports a failed request as E-MPL-UNKNOWN with the reason in message', async () => {
    vi.stubGlobal('fetch', vi.fn(() => {
      throw new Error('boom');
    }));
    const client = new Client('http://localhost:9443');

    await expect(client.call('calendar.create', {})).rejects.toBeInstanceOf(MplError);
    await expect(client.call('calendar.create', {})).rejects.toMatchObject({
      code: 'E-MPL-UNKNOWN',
      message: expect.stringContaining('Request failed: Error: boom'),
    });
  });
});
