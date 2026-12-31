import { callEngine, loadEngine } from '../engine/wasm.ts';
import { createAdapter } from '../platform/adapter.ts';
import { webext } from '../platform/webext.ts';
import { isTrustedSender, parseRequest, type Response } from '../shared/messages.ts';

const api = webext();
const adapter = createAdapter(api, __TARGET__);

async function status() {
  await loadEngine(api.runtime.getURL('engine.wasm'));
  return { permissions: await adapter.permissionState(), engine: callEngine({ op: 'info' }) };
}

api.runtime.onMessage.addListener((message, sender, respond) => {
  if (!isTrustedSender(sender, api.runtime.id, api.runtime.getURL(''))) return false;
  const request = parseRequest(message);
  const reply = (r: Response) => { respond(r); };
  if (!request) { reply({ ok: false, code: 'bad_request', message: 'Unknown request.' }); return false; }
  status().then((value) => { reply({ ok: true, value }); }, () => { reply({ ok: false, code: 'failed', message: 'The request failed.' }); });
  return true;
});
