// Single source of truth for both manifests, and the allowlist they are checked against.
export const VERSION = '1.0.0';
export const GECKO_ID = 'browserguard@n0bra1nce11.github.io';

const CSP = [
  "default-src 'none'", "script-src 'self' 'wasm-unsafe-eval'", "style-src 'self'", "img-src 'self'", "font-src 'self'",
  "connect-src 'self'", "worker-src 'self'", "object-src 'none'", "base-uri 'none'", "form-action 'none'", "frame-ancestors 'none'",
].join('; ');

const base = {
  manifest_version: 3,
  name: 'BrowserGuard',
  version: VERSION,
  description: 'Understand your browser extensions: permissions, access, packages and changes. Local only.',
  icons: { 16: 'icons/icon-16.png', 32: 'icons/icon-32.png', 48: 'icons/icon-48.png', 128: 'icons/icon-128.png' },
  action: { default_title: 'BrowserGuard', default_popup: 'popup.html', default_icon: { 16: 'icons/icon-16.png', 32: 'icons/icon-32.png' } },
  content_security_policy: { extension_pages: CSP },
};

export const EXPECTED = {
  chromium: { permissions: ['storage'], optional_permissions: ['alarms', 'management', 'notifications'] },
  // Firefox does not allow "alarms" to be optional. It shows no warning and exposes no data.
  firefox: { permissions: ['alarms', 'storage'], optional_permissions: ['management', 'notifications'] },
};

export function manifestFor(target) {
  const permissions = EXPECTED[target];
  if (target === 'chromium') {
    return { ...base, ...permissions, minimum_chrome_version: '130', options_page: 'dashboard.html', background: { service_worker: 'background.js' } };
  }
  return {
    ...base, ...permissions,
    options_ui: { page: 'dashboard.html', open_in_tab: true },
    background: { scripts: ['background.js'] },
    browser_specific_settings: { gecko: { id: GECKO_ID, strict_min_version: '140.0', data_collection_permissions: { required: ['none'] } } },
  };
}

const ALLOWED_KEYS = new Set([
  'manifest_version', 'name', 'version', 'description', 'icons', 'action', 'content_security_policy', 'permissions', 'optional_permissions',
  'minimum_chrome_version', 'options_page', 'options_ui', 'background', 'browser_specific_settings',
]);

/** Returns every way a manifest departs from the approved shape. Empty means approved. */
export function manifestProblems(manifest, target) {
  const problems = [];
  const same = (a, b) => JSON.stringify([...(a ?? [])].sort()) === JSON.stringify([...b].sort());
  for (const key of Object.keys(manifest)) if (!ALLOWED_KEYS.has(key)) problems.push(`unexpected manifest key: ${key}`);
  if (!same(manifest.permissions, EXPECTED[target].permissions)) problems.push(`mandatory permissions differ: ${manifest.permissions}`);
  if (!same(manifest.optional_permissions, EXPECTED[target].optional_permissions)) problems.push(`optional permissions differ: ${manifest.optional_permissions}`);
  if (manifest.content_security_policy?.extension_pages !== CSP) problems.push('content security policy differs');
  if (Object.keys(manifest.content_security_policy ?? {}).length !== 1) problems.push('unexpected sandbox policy');
  if (manifest.manifest_version !== 3) problems.push('manifest version is not 3');
  return problems;
}
