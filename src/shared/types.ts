export type BrowserFamily = 'chromium' | 'firefox';
export type EvidenceKind = 'observed' | 'declared' | 'derived' | 'indicator' | 'unknown' | 'conflicting';
export type EvidenceSource = 'browser_api' | 'browser_event' | 'manifest_import' | 'package_import' | 'rule_engine' | 'policy';
export type Confidence = 'low' | 'medium' | 'high';
export type Severity = 'high' | 'medium' | 'low' | 'info';
export interface Limitation { code: string; detail: string }
export interface Evidence { kind: EvidenceKind; source: EvidenceSource; statement: string; location?: string }

export interface LastKnownAccess { permissions: string[]; hostPermissions: string[]; at: number }
/** One installed item as the browser reported it. `null` means "not reported", never "none". */
export interface ExtensionRecord {
  id: string;
  name: string;
  version: string;
  versionName: string | null;
  description: string;
  enabled: boolean;
  disabledReason: string | null;
  type: string;
  installType: string | null;
  permissions: string[] | null;
  hostPermissions: string[] | null;
  mayDisable: boolean | null;
  updateOrigin: string | null;
  homepageOrigin: string | null;
  browserWarnings: string[] | null;
  isSelf: boolean;
  lastKnown: LastKnownAccess | null;
}
export type OptionalPermission = 'management' | 'notifications' | 'alarms';
export type PermissionStatus = 'granted' | 'not_granted' | 'mandatory' | 'unsupported';
export type PermissionState = Record<OptionalPermission, PermissionStatus>;
export type CapabilityStatus = 'available' | 'needs_permission' | 'unsupported';
export interface Capability { id: string; label: string; status: CapabilityStatus; note: string }
export type InventoryResult =
  | { status: 'ok'; extensions: ExtensionRecord[]; limitations: Limitation[] }
  | { status: 'permission_missing' | 'api_unavailable' | 'api_error'; message: string };

export type ChangeKind = 'installed' | 'removed' | 'no_longer_reported' | 'enabled' | 'disabled' | 'version_changed' | 'permissions_expanded' | 'permissions_reduced';
export interface Change {
  kind: ChangeKind; extensionId: string; name: string; fromVersion: string | null; toVersion: string | null;
  addedPermissions: string[]; removedPermissions: string[]; addedHosts: string[]; removedHosts: string[];
  source: EvidenceSource; confidence: Confidence; statement: string;
}
/** A change that has just been found. `notBefore` is set if it differs from the previous list. */
export interface FoundChange extends Change { notBefore?: number }
/** A change with the period in which it happened. `notBefore` is the previous confirmed list. */
export interface ChangeRecord extends Change { id: number; at: number; notBefore: number | null; browser: BrowserFamily; permission: PermissionStatus; limitations: string[] }

export type RefreshSource = 'manual' | 'event' | 'startup' | 'alarm' | 'permission' | 'monitoring_started';
export interface SnapshotInput {
  at: number; source: RefreshSource; browser: { family: BrowserFamily; name: string; version: string };
  permissions: PermissionState; extensions: ExtensionRecord[]; limitations: Limitation[];
}
export interface Snapshot extends SnapshotInput { id: number; confirmedAt: number }

export type Nature = 'context_review' | 'declared_weakness' | 'policy_mismatch' | 'change_notice' | 'coverage_gap';
export interface Finding {
  id: string; /** Stands for the evidence. It changes when the evidence changes. */ fingerprint: string; ruleId: string; rulesetVersion: string; title: string; severity: Severity; nature: Nature;
  subject: { kind: 'extension' | 'package'; id: string; name: string };
  evidence: Evidence[]; confidence: Confidence; limitations: string[]; explanation: string; recommendation: string;
  policyId?: string; exception?: string;
}
export interface FindingRecord { id: string; finding: Finding; firstSeen: number; lastSeen: number; /** Start of the current period without interruption. */ activeSince: number; active: boolean }
export type ReviewStatus = 'open' | 'reviewing' | 'accepted_risk' | 'done';
export interface ReviewInput { findingId: string; status: ReviewStatus; note: string; reason: string; acceptedUntil: number | null; /** The evidence that the person saw. */ fingerprint: string | null }
export interface Review extends ReviewInput { updatedAt: number; history: { at: number; status: ReviewStatus }[] }

export type PolicyCondition =
  | { type: 'not_approved'; approvedIds: string[] }
  | { type: 'permission_denied'; permissions: string[] }
  | { type: 'permission_not_expected'; extensionId: string; allowedPermissions: string[] }
  | { type: 'host_scope_exceeds'; maxBreadth: ScopeBreadth }
  | { type: 'install_type'; installTypes: string[] }
  | { type: 'change'; kinds: ChangeKind[] };
export interface Policy {
  schema: 'browserguard.policy/1'; id: string; name: string; description: string; enabled: boolean;
  rules: { id: string; severity: Severity; when: PolicyCondition }[];
  exceptions: { extensionId: string; ruleId: string; reason: string; fingerprint?: string }[];
}
export interface PolicyResult { policyId: string; ruleId: string; mismatches: number; /** Mismatches that an exception covers. */ excepted: number; passes: number; unknown: number }
export interface PolicyProblem { policyId: string; message: string }

export type ScopeBreadth = 'unrecognized' | 'local' | 'browser_pages' | 'single_host' | 'domain_and_subdomains' | 'files' | 'broad_suffix' | 'all_sites';
export interface HostScope { pattern: string; breadth: ScopeBreadth }
export interface CodeReference { category: 'browser_api' | 'dynamic_execution' | 'remote_code' | 'network' | 'url_literal' | 'obfuscation'; name: string; origin?: string; line: number; column: number; count: number }
export interface ManifestReport {
  manifestVersion: number | null; name: string | null; version: string | null; description: string | null; claimedId: string | null; hasPublicKey: boolean;
  permissions: { required: string[]; optional: string[] }; hosts: { required: HostScope[]; optional: HostScope[] };
  contentScripts: { matches: HostScope[]; excludeMatches: string[]; scripts: string[]; styles: string[]; allFrames: boolean; mainWorld: boolean; matchOriginAsFallback: boolean; runAt: string | null }[];
  background: { kind: string; files: string[]; persistent: boolean } | null;
  webAccessible: { resources: string[]; matches: HostScope[]; extensionIds: string[] }[];
  external: { matches: HostScope[]; extensionIds: string[]; anyExtension: boolean } | null;
  csp: { allowsEval: boolean; allowsWasm: boolean; allowsInline: boolean; remoteScriptOrigins: string[]; hasSandboxPolicy: boolean } | null;
  updateOrigin: string | null; resourceReferences: string[]; unsupportedKeys: string[]; evidence: Evidence[]; limitations: Limitation[];
}
export type EntryStatus = 'directory' | 'analyzed' | 'hashed_only' | 'no_script' | 'refused' | 'over_limit' | 'damaged' | 'skipped' | 'not_reached';
export interface PackageReport {
  fileName: string; format: 'zip' | 'crx3' | 'manifest'; size: number; sha256: string;
  entries: { name: string; size: number; compressedSize: number; fileType: string; sha256: string | null; issues: string[]; status: EntryStatus }[];
  inflatedBytes: number; manifestPath: string | null; manifest: ManifestReport | null;
  scripts: { file: string; parsed: boolean; minified: boolean; references: CodeReference[]; limitations: Limitation[] }[];
  html: { file: string; localScripts: number; inlineScripts: number; eventHandlers: number; remoteScripts: string[] }[];
  missingReferences: string[]; complete: boolean; limitations: Limitation[];
}
export interface PackageResult { report: PackageReport; findings: Finding[] }
export interface SavedPackage extends PackageResult { sha256: string; savedAt: number }

export type CoverageReason = 'not_running' | 'permission_missing' | 'user';
export interface CoverageRecord { id: number; kind: 'monitoring' | 'gap'; from: number; to: number | null; reason: CoverageReason }

export interface Preferences { monitoring: boolean; intervalMinutes: number; notify: boolean; theme: 'system' | 'light' | 'dark'; retentionDays: number; maxSnapshots: number }
export interface Attempt { at: number; status: InventoryResult['status'] | 'assessment_failed' | 'skipped'; message: string }
export interface Status {
  browser: { family: BrowserFamily; name: string; version: string };
  permissions: PermissionState; capabilities: Capability[]; prefs: Preferences;
  monitoring: { enabled: boolean; effective: boolean; /** Events start after the background context restarts. */ pending: boolean; scheduled: boolean; since: number | null; reason: CoverageReason | null };
  /** Time of the newest list, and of the last time that all rules were applied. */
  lastList: number | null; lastAssessment: number | null; lastAttempt: Attempt | null;
  counts: { extensions: number; enabled: number; review: number; recentChanges: number };
}
