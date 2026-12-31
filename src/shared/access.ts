import type { ScopeBreadth, Severity } from './types.ts';

export interface PermissionInfo { name: string; known: boolean; title?: string; category?: string; sensitivity?: Severity; capability?: string }
export interface AccessCatalogue { permissions: Map<string, PermissionInfo>; hosts: Map<string, ScopeBreadth> }

const WIDEST: readonly ScopeBreadth[] = ['all_sites', 'broad_suffix', 'files', 'domain_and_subdomains', 'single_host', 'local', 'browser_pages', 'unrecognized'];
/** The widest scope among patterns. `null` means there are none. */
export function widest(patterns: readonly string[], hosts: AccessCatalogue['hosts']): ScopeBreadth | null {
  const found = new Set(patterns.map((p) => hosts.get(p) ?? 'unrecognized'));
  return WIDEST.find((b) => found.has(b)) ?? null;
}

const CHUNK = 2000;
/** Asks the engine what each permission and site pattern means. */
export async function readCatalogue(call: (request: object) => Promise<unknown>, permissions: string[], hosts: string[]): Promise<AccessCatalogue> {
  const out: AccessCatalogue = { permissions: new Map(), hosts: new Map() };
  for (let i = 0; i < Math.max(permissions.length, hosts.length); i += CHUNK) {
    const part = hosts.slice(i, i + CHUNK);
    const r = (await call({ op: 'explain_access', permissions: permissions.slice(i, i + CHUNK), hosts: part })) as { permissions: PermissionInfo[]; hosts: { breadth: ScopeBreadth }[] };
    for (const p of r.permissions) out.permissions.set(p.name, p);
    r.hosts.forEach((h, n) => { const pattern = part[n]; if (pattern !== undefined) out.hosts.set(pattern, h.breadth); });
  }
  return out;
}

/** Notes about an extension are stored next to finding reviews under this key. */
export const noteKey = (extensionId: string): string => `extension:${extensionId}`;
