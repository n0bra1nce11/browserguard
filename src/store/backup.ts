import { bool, type Check, int, list, nullable, num, obj, one, SchemaError, str, time } from '../shared/schema.ts';
import type { SavedPackage } from '../shared/types.ts';
import { type Dump, MAX_TEXT, STORES } from './store.ts';

export const BACKUP_FORMAT = 'browserguard.backup/1';
export const MAX_BACKUP_BYTES = 128 * 1024 * 1024;
export interface Backup { format: typeof BACKUP_FORMAT; createdAt: number; data: Dump }

const names = (max = 1000) => list(str(2000), max);
const limitation = obj({ code: str(64), detail: str(1000) });
const family = one('chromium', 'firefox');
const permission = one('granted', 'not_granted', 'mandatory', 'unsupported');
const evidenceKind = one('observed', 'declared', 'derived', 'indicator', 'unknown', 'conflicting');
const source = one('browser_api', 'browser_event', 'manifest_import', 'package_import', 'rule_engine', 'policy');
const confidence = one('low', 'medium', 'high');
const severity = one('high', 'medium', 'low', 'info');
const evidence = obj({ kind: evidenceKind, source, statement: str(4000), location: str(2000) }, ['location']);
const extension = obj({
  id: str(300), name: str(300), version: str(100), versionName: nullable(str(300)), description: str(600), enabled: bool, disabledReason: nullable(str(300)), type: str(100), installType: nullable(str(300)),
  permissions: nullable(names()), hostPermissions: nullable(names()), mayDisable: nullable(bool), updateOrigin: nullable(str(500)), homepageOrigin: nullable(str(500)), browserWarnings: nullable(names()), isSelf: bool,
  lastKnown: nullable(obj({ permissions: names(), hostPermissions: names(), at: time })),
});
const changeKind = one('installed', 'removed', 'no_longer_reported', 'enabled', 'disabled', 'version_changed', 'permissions_expanded', 'permissions_reduced');
const finding = obj({
  id: str(100), fingerprint: str(64), ruleId: str(40), rulesetVersion: str(20), title: str(300), severity, nature: one('context_review', 'declared_weakness', 'policy_mismatch', 'change_notice', 'coverage_gap'),
  subject: obj({ kind: one('extension', 'package'), id: str(300), name: str(300) }), evidence: list(evidence, 200), confidence, limitations: names(20), explanation: str(2000), recommendation: str(2000), policyId: str(64), exception: str(500),
}, ['policyId', 'exception']);
const review = one('open', 'reviewing', 'accepted_risk', 'done');
const breadth = one('unrecognized', 'local', 'browser_pages', 'single_host', 'domain_and_subdomains', 'files', 'broad_suffix', 'all_sites');
const scopes = list(obj({ pattern: str(2000), breadth }), 2000);
const manifest = obj({
  manifestVersion: nullable(num), name: nullable(str(300)), version: nullable(str(100)), description: nullable(str(600)), claimedId: nullable(str(300)), hasPublicKey: bool,
  permissions: obj({ required: names(), optional: names() }), hosts: obj({ required: scopes, optional: scopes }),
  contentScripts: list(obj({ matches: scopes, excludeMatches: names(), scripts: names(), styles: names(), allFrames: bool, mainWorld: bool, matchOriginAsFallback: bool, runAt: nullable(str(100)) }), 200),
  background: nullable(obj({ kind: str(40), files: names(), persistent: bool })), webAccessible: list(obj({ resources: names(), matches: scopes, extensionIds: names() }), 200),
  external: nullable(obj({ matches: scopes, extensionIds: names(), anyExtension: bool })),
  csp: nullable(obj({ allowsEval: bool, allowsWasm: bool, allowsInline: bool, remoteScriptOrigins: names(), hasSandboxPolicy: bool })),
  updateOrigin: nullable(str(500)), resourceReferences: names(), unsupportedKeys: names(), evidence: list(evidence, 200), limitations: list(limitation, 500),
});
const reference = obj({ category: one('browser_api', 'dynamic_execution', 'remote_code', 'network', 'url_literal', 'obfuscation'), name: str(500), origin: str(500), line: int, column: int, count: int }, ['origin']);
const packageReport = obj({
  fileName: str(300), format: one('zip', 'crx3', 'manifest'), size: int, sha256: str(64),
  entries: list(obj({ name: str(2000), size: int, compressedSize: int, fileType: str(40), sha256: nullable(str(64)), issues: names(20), status: one('directory', 'analyzed', 'hashed_only', 'no_script', 'refused', 'over_limit', 'damaged', 'skipped', 'not_reached') }), 10_000),
  inflatedBytes: int, manifestPath: nullable(str(2000)), manifest: nullable(manifest),
  scripts: list(obj({ file: str(2000), parsed: bool, minified: bool, references: list(reference, 200), limitations: list(limitation, 20) }), 10_000),
  html: list(obj({ file: str(2000), localScripts: int, inlineScripts: int, eventHandlers: int, remoteScripts: names(100) }), 10_000),
  missingReferences: names(), complete: bool, limitations: list(limitation, 100),
});
const savedPackage = obj({ sha256: str(64), savedAt: time, report: packageReport, findings: list(finding, 200) });
const texts = names();
const condition: Check<unknown> = (v, p) => {
  const type = one('not_approved', 'permission_denied', 'permission_not_expected', 'host_scope_exceeds', 'install_type', 'change')((v as { type?: unknown } | null)?.type, `${p}.type`);
  switch (type) {
    case 'not_approved': return obj({ type: one(type), approvedIds: texts })(v, p);
    case 'permission_denied': return obj({ type: one(type), permissions: texts })(v, p);
    case 'permission_not_expected': return obj({ type: one(type), extensionId: str(300), allowedPermissions: texts })(v, p);
    case 'host_scope_exceeds': return obj({ type: one(type), maxBreadth: breadth })(v, p);
    case 'install_type': return obj({ type: one(type), installTypes: texts })(v, p);
    case 'change': return obj({ type: one(type), kinds: list(changeKind, 8) })(v, p);
  }
};
const policy = obj({
  schema: one('browserguard.policy/1'), id: str(64), name: str(500), description: str(500), enabled: bool, rules: list(obj({ id: str(64), severity, when: condition }), 50),
  exceptions: list(obj({ extensionId: str(300), ruleId: str(64), reason: str(500), fingerprint: str(64) }, ['fingerprint']), 1000),
});
const permissions = obj({ management: permission, notifications: permission, alarms: permission });

const backup = obj({
  format: one(BACKUP_FORMAT), createdAt: time,
  data: obj({
    snapshots: list(obj({
      id: int, at: time, confirmedAt: time, source: one('manual', 'event', 'startup', 'alarm', 'permission', 'monitoring_started'), browser: obj({ family, name: str(100), version: str(100) }),
      permissions, extensions: list(extension, 2000), limitations: list(limitation, 50),
    }), 1000),
    changes: list(obj({
      id: int, at: time, notBefore: nullable(time), browser: family, permission, limitations: names(50), kind: changeKind, extensionId: str(300), name: str(300), fromVersion: nullable(str(100)), toVersion: nullable(str(100)),
      addedPermissions: names(), removedPermissions: names(), addedHosts: names(), removedHosts: names(), source, confidence, statement: str(1000),
    }), 20_000),
    coverage: list(obj({ id: int, kind: one('monitoring', 'gap'), from: time, to: nullable(time), reason: one('not_running', 'permission_missing', 'user') }), 5000),
    findings: list(obj({ id: str(100), finding, firstSeen: time, lastSeen: time, activeSince: time, active: bool }), 50_000),
    reviews: list(obj({ findingId: str(320), status: review, note: str(MAX_TEXT), reason: str(MAX_TEXT), acceptedUntil: nullable(time), fingerprint: nullable(str(64)), updatedAt: time, history: list(obj({ at: time, status: review }), 50) }), 50_000),
    policies: list(policy, 500),
    packages: list(savedPackage, 500),
  }),
});

export const createBackup = (data: Dump, createdAt: number): Backup => ({ format: BACKUP_FORMAT, createdAt, data });

/** Checks an analysis before it is stored, so that stored data always fits into a backup. */
export const checkPackage = (p: SavedPackage): SavedPackage => savedPackage(p, 'analysis') as unknown as SavedPackage;
/** Text of a backup that is known to open again. */
export function writeBackup(data: Dump, createdAt: number): string {
  const text = JSON.stringify(createBackup(data, createdAt));
  try { parseBackup(text); } catch (e) { throw new Error(`The backup was not created, because it could not be restored later. ${e instanceof Error ? e.message : ''}`); }
  return text;
}

/** Reads a backup file. It either returns fully checked data or throws. */
export function parseBackup(text: string): Backup {
  if (text.length > MAX_BACKUP_BYTES) throw new SchemaError('', `the file is larger than ${MAX_BACKUP_BYTES / 1048576} MB`);
  let raw: unknown;
  try { raw = JSON.parse(text); } catch { throw new SchemaError('', 'this is not a JSON file'); }
  const checked = backup(raw, '') as unknown as Backup;
  for (const name of STORES) {
    const keys = checked.data[name].map((item) => ('findingId' in item ? item.findingId : 'sha256' in item ? item.sha256 : item.id));
    if (new Set(keys).size !== keys.length) throw new SchemaError(`data.${name}`, 'an item appears twice');
  }
  return checked;
}
