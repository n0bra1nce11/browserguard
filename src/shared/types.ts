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
