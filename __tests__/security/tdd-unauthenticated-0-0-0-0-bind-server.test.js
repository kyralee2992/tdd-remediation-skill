'use strict';

const path = require('path');
const { start } = require('../../lib/server');

describe('SEC: unauthenticated 0.0.0.0 bind regression', () => {
  let server;

  afterEach(async () => {
    if (server && server.close) {
      await new Promise((resolve) => server.close(resolve));
    }
  });

  it('refuses external 0.0.0.0 bind (or defaults to 127.0.0.1) when no serverApiKey is configured', async () => {
    // Red: currently binds to 0.0.0.0 even without apiKey → test fails
    // Green: after fix, either throws or binds only to 127.0.0.1
    let thrown = false;
    try {
      server = await start([]);
      const addr = server.address();
      expect(addr).toBeTruthy();
      expect(addr.address).not.toBe('0.0.0.0');
      if (addr.address !== '127.0.0.1') {
        // allow IPv6 localhost equivalent in some environments
        expect(['::1', '127.0.0.1']).toContain(addr.address);
      }
    } catch (err) {
      thrown = true;
      expect(err.message).toMatch(/api.?key|external bind|localhost/i);
    }
    expect(thrown || server).toBeTruthy();
  });
});
