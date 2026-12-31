import type { Change, ChangeKind, ExtensionRecord, SnapshotInput } from '../../src/shared/types.ts';
export const extension = (id: string, over: Partial<ExtensionRecord> = {}): ExtensionRecord => ({
  id, name: `Name ${id}`, version: '1', versionName: null, description: '', enabled: true, disabledReason: null, type: 'extension', installType: 'normal',
  permissions: [], hostPermissions: [], mayDisable: true, updateOrigin: null, homepageOrigin: null, browserWarnings: null, isSelf: false, lastKnown: null, ...over,
});
export const snapshot = (at: number, extensions: ExtensionRecord[]): SnapshotInput => ({
  at, source: 'manual', browser: { family: 'chromium', name: 'Chromium', version: '1' }, permissions: { management: 'granted', notifications: 'not_granted', alarms: 'not_granted' }, extensions, limitations: [],
});
export const change = (kind: ChangeKind, extensionId: string): Change => ({
  kind, extensionId, name: extensionId, fromVersion: null, toVersion: '1', addedPermissions: [], removedPermissions: [], addedHosts: [], removedHosts: [], source: 'browser_api', confidence: 'high', statement: 's',
});
