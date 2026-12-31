import { describe, expect, it } from 'vitest';
import { isTrustedSender, parseRequest } from '../../src/shared/messages.ts';

describe('internal messages', () => {
  it('accepts only documented operations', () => {
    expect(parseRequest({ v: 1, op: 'status' })).toEqual({ v: 1, op: 'status' });
    expect(parseRequest({ v: 1, op: 'eval' })).toBeNull();
    expect(parseRequest({ v: 2, op: 'status' })).toBeNull();
    expect(parseRequest({ v: 1, op: 'status', extra: 1 })).toBeNull();
    expect(parseRequest('status')).toBeNull();
    expect(parseRequest(Object.create({ v: 1, op: 'status' }))).toBeNull();
    expect(parseRequest({ v: 1, op: 'monitoring', enabled: 'yes' })).toBeNull();
    expect(parseRequest({ v: 1, op: 'monitoring', enabled: true })).toEqual({ v: 1, op: 'monitoring', enabled: true });
  });
  it('accepts only settings with allowed values', () => {
    expect(parseRequest({ v: 1, op: 'settings', values: { intervalMinutes: 15, notify: true } })).toEqual({ v: 1, op: 'settings', values: { intervalMinutes: 15, notify: true } });
    for (const values of [{ intervalMinutes: 1 }, { monitoring: true }, { theme: 'x' }, { notify: 'yes' }, null, [], {}]) expect(parseRequest({ v: 1, op: 'settings', values })).toBeNull();
  });
  it('accepts only its own extension pages', () => {
    const base = 'chrome-extension://self/';
    expect(isTrustedSender({ id: 'self', url: `${base}popup.html` }, 'self', base)).toBe(true);
    expect(isTrustedSender({ id: 'other', url: `${base}popup.html` }, 'self', base)).toBe(false);
    expect(isTrustedSender({ id: 'self', url: 'https://evil.example/' }, 'self', base)).toBe(false);
    expect(isTrustedSender({ id: 'self' }, 'self', base)).toBe(false);
    expect(isTrustedSender({ id: 'self', url: `${base}unknown.html` }, 'self', base)).toBe(false);
  });
});
