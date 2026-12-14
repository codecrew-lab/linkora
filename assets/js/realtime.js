// Realtime "pokes". The server never pushes message content over this channel:
// it only says "something is waiting" (or "the other person is typing"), and the
// app then pulls its encrypted packets with an authenticated sync call.
//
// Two transports: Supabase Realtime Broadcast (production) and Server-Sent
// Events (local preview server). If neither connects, the sync heartbeat in
// engine.js still delivers messages, just less instantly.
import { config } from './config.js';

export function connectRealtime(channel, onEvent, onState) {
  let closed = false;
  let socket = null;
  let source = null;
  let beat = null;
  let retry = null;
  let attempt = 0;
  const base = config.supabaseUrl.replace(/\/$/, '');

  function again() {
    if (closed) return;
    onState('reconnecting');
    clearInterval(beat);
    retry = setTimeout(start, Math.min(30000, 1000 * 2 ** attempt++));
  }

  function startSse() {
    source = new EventSource(`${base}/events?channel=${encodeURIComponent(channel)}`);
    source.onopen = () => { attempt = 0; onState('live'); };
    source.onmessage = (e) => { try { onEvent(JSON.parse(e.data)); } catch { /* ignore malformed */ } };
    source.onerror = () => { if (!closed) onState('reconnecting'); }; // EventSource reconnects by itself
  }

  function startSupabase() {
    let ref = 0;
    const url = `${base.replace(/^http/, 'ws')}/realtime/v1/websocket?apikey=${encodeURIComponent(config.supabaseAnonKey)}&vsn=1.0.0`;
    const topic = `realtime:lk:${channel}`;
    socket = new WebSocket(url);
    const send = (t, event, payload) => socket.readyState === 1 && socket.send(JSON.stringify({ topic: t, event, payload, ref: String(++ref) }));
    socket.onopen = () => {
      send(topic, 'phx_join', { config: { broadcast: { ack: false, self: false }, presence: { key: '' }, private: false } });
      beat = setInterval(() => send('phoenix', 'heartbeat', {}), 25000);
    };
    socket.onmessage = (e) => {
      let m;
      try { m = JSON.parse(e.data); } catch { return; }
      if (m.topic !== topic) return;
      if (m.event === 'phx_reply' && m.payload?.status === 'ok') { attempt = 0; onState('live'); }
      if (m.event === 'broadcast' && m.payload?.event) onEvent({ t: m.payload.event, ...(m.payload.payload || {}) });
    };
    socket.onclose = again;
    socket.onerror = () => socket.close();
  }

  function start() {
    if (closed) return;
    try { (config.realtime === 'sse' ? startSse : startSupabase)(); } catch { again(); }
  }
  start();

  return {
    close() {
      closed = true;
      clearInterval(beat);
      clearTimeout(retry);
      source?.close();
      if (socket) { socket.onclose = null; socket.close(); }
    },
  };
}
