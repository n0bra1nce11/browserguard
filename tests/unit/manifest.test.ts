import { describe, expect, it } from 'vitest';
// @ts-expect-error plain build script
import { manifestFor, manifestProblems } from '../../scripts/manifest.mjs';

describe.each(['chromium', 'firefox'])('%s manifest', (target) => {
  it('is approved', () => { expect(manifestProblems(manifestFor(target), target)).toEqual([]); });
  it('does not run in private windows', () => { expect(manifestFor(target).incognito).toBe('not_allowed'); });
  it.each([
    ['a new mandatory permission', { permissions: ['storage', 'tabs'] }],
    ['management made mandatory', { permissions: ['storage', 'management', 'alarms'] }],
    ['host access', { host_permissions: ['<all_urls>'] }],
    ['optional hosts', { optional_host_permissions: ['https://*/*'] }],
    ['content scripts', { content_scripts: [] }],
    ['external messaging', { externally_connectable: { ids: ['*'] } }],
    ['web accessible files', { web_accessible_resources: [] }],
    ['a weaker policy', { content_security_policy: { extension_pages: "script-src 'self' 'unsafe-eval'" } }],
  ])('rejects %s', (_label, change) => {
    expect(manifestProblems({ ...manifestFor(target), ...change }, target)).not.toEqual([]);
  });
});
