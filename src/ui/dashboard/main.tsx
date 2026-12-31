import { useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { webext } from '../../platform/webext.ts';

function App() {
  const [background, setBackground] = useState('loading');
  const [worker, setWorker] = useState('loading');
  useEffect(() => {
    const api = webext();
    api.runtime.sendMessage({ v: 1, op: 'status' }).then((r) => { setBackground(JSON.stringify(r)); }, () => { setBackground('failed'); });
    const w = new Worker(api.runtime.getURL('engine-worker.js'));
    w.onmessage = (e) => { setWorker(JSON.stringify(e.data)); };
    w.onerror = () => { setWorker('failed'); };
    w.postMessage({ id: 1, request: { op: 'info' } });
    return () => { w.terminate(); };
  }, []);
  return <main><h1>BrowserGuard</h1><pre id="background">{background}</pre><pre id="worker">{worker}</pre></main>;
}
const root = document.getElementById('root');
if (root) createRoot(root).render(<App />);
