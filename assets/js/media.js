// Attachments and voice: image compression, thumbnails, recording, waveforms.

const BARS = 44;

export function formatBytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(n < 10240 ? 1 : 0)} KB`;
  return `${(n / 1048576).toFixed(1)} MB`;
}
export function formatDuration(sec) {
  const s = Math.max(0, Math.round(sec || 0));
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`;
}

function loadImage(blob) {
  return new Promise((resolve, reject) => {
    const url = URL.createObjectURL(blob);
    const img = new Image();
    img.onload = () => { URL.revokeObjectURL(url); resolve(img); };
    img.onerror = () => { URL.revokeObjectURL(url); reject(new Error('not an image')); };
    img.src = url;
  });
}

function draw(img, max, type, quality) {
  const scale = Math.min(1, max / Math.max(img.naturalWidth, img.naturalHeight));
  const w = Math.max(1, Math.round(img.naturalWidth * scale));
  const h = Math.max(1, Math.round(img.naturalHeight * scale));
  const canvas = document.createElement('canvas');
  canvas.width = w;
  canvas.height = h;
  canvas.getContext('2d').drawImage(img, 0, 0, w, h);
  return { canvas, w, h, blob: () => new Promise((res) => canvas.toBlob(res, type, quality)) };
}

/**
 * Prepare a picked file for sending. Photos are scaled to 1920px and
 * re-encoded (which also strips camera metadata such as location).
 * Returns { type, file, att }.
 */
export async function prepareFile(file) {
  const base = { name: file.name || 'file', mime: file.type || 'application/octet-stream', size: file.size };
  if (/^image\/(jpeg|png|webp)$/.test(file.type)) {
    try {
      const img = await loadImage(file);
      const big = draw(img, 1920, 'image/jpeg', 0.84);
      let blob = await big.blob();
      let mime = 'image/jpeg';
      if (file.type === 'image/png' && file.size < blob.size) { blob = await draw(img, 1920, 'image/png').blob(); mime = 'image/png'; }
      const thumb = draw(img, 28, 'image/jpeg', 0.5).canvas.toDataURL('image/jpeg', 0.5);
      return { type: 'image', file: blob, att: { ...base, mime, size: blob.size, w: big.w, h: big.h, thumb } };
    } catch { /* fall through: send as a document */ }
  }
  if (/^image\/gif$/.test(file.type)) {
    try {
      const img = await loadImage(file);
      return { type: 'image', file, att: { ...base, w: img.naturalWidth, h: img.naturalHeight } };
    } catch { /* document */ }
  }
  return { type: 'file', file, att: base };
}

function resample(peaks, count = BARS) {
  if (!peaks.length) return new Array(count).fill(8);
  const out = [];
  for (let i = 0; i < count; i++) {
    const a = Math.floor((i * peaks.length) / count);
    const b = Math.max(a + 1, Math.floor(((i + 1) * peaks.length) / count));
    out.push(Math.max(...peaks.slice(a, b)));
  }
  const top = Math.max(...out, 1);
  return out.map((v) => Math.max(6, Math.round((v / top) * 100)));
}

/** SVG waveform. `played` (0..1) colours the part already heard. */
export function waveformSvg(wave, played = 0) {
  const bars = wave?.length ? wave : new Array(BARS).fill(10);
  const cut = Math.round(played * bars.length);
  const rects = bars.map((v, i) => {
    const h = Math.max(2, (v / 100) * 28);
    return `<rect class="${i < cut ? 'wf-on' : 'wf-off'}" x="${i * 4}" y="${(28 - h) / 2}" width="2.4" height="${h}" rx="1.2"/>`;
  }).join('');
  return `<svg class="wave" viewBox="0 0 ${bars.length * 4} 28" preserveAspectRatio="none" aria-hidden="true">${rects}</svg>`;
}

const RECORD_TYPES = ['audio/mp4;codecs=mp4a.40.2', 'audio/mp4', 'audio/webm;codecs=opus', 'audio/ogg;codecs=opus', 'audio/webm'];
const WAV_RATE = 16000;        // speech quality, 32 KB per second
const WAV_MAX_SECONDS = 115;   // keeps a converted note inside the attachment limit

/** Re-encode a recording as 16 kHz mono WAV, the one format every browser plays. */
async function toWav(blob) {
  const Ctx = globalThis.AudioContext || globalThis.webkitAudioContext;
  const probe = new Ctx();
  let decoded;
  try { decoded = await probe.decodeAudioData(await blob.arrayBuffer()); } finally { probe.close().catch(() => {}); }
  const frames = Math.max(1, Math.ceil(decoded.duration * WAV_RATE));
  const offline = new OfflineAudioContext(1, frames, WAV_RATE);
  const src = offline.createBufferSource();
  src.buffer = decoded;
  src.connect(offline.destination);
  src.start();
  const pcm = (await offline.startRendering()).getChannelData(0);

  const view = new DataView(new ArrayBuffer(44 + pcm.length * 2));
  const text = (at, s) => { for (let i = 0; i < s.length; i++) view.setUint8(at + i, s.charCodeAt(i)); };
  text(0, 'RIFF'); view.setUint32(4, 36 + pcm.length * 2, true); text(8, 'WAVEfmt ');
  view.setUint32(16, 16, true); view.setUint16(20, 1, true); view.setUint16(22, 1, true);
  view.setUint32(24, WAV_RATE, true); view.setUint32(28, WAV_RATE * 2, true);
  view.setUint16(32, 2, true); view.setUint16(34, 16, true);
  text(36, 'data'); view.setUint32(40, pcm.length * 2, true);
  for (let i = 0; i < pcm.length; i++) {
    const v = Math.max(-1, Math.min(1, pcm[i]));
    view.setInt16(44 + i * 2, v < 0 ? v * 0x8000 : v * 0x7fff, true);
  }
  return new Blob([view], { type: 'audio/wav' });
}

/** Can this device play a recording of this type? */
export function canPlay(mime) {
  if (!mime) return true;
  try { return new Audio().canPlayType(mime) !== ''; } catch { return true; }
}

/** Voice recorder with pause, resume and cancel. onTick(seconds, livePeaks) fires about 12 times a second. */
export class Recorder {
  constructor(onTick) {
    this.onTick = onTick;
    this.peaks = [];
    this.elapsed = 0;
    this.chunks = [];
  }

  static supported() {
    return !!(navigator.mediaDevices?.getUserMedia && globalThis.MediaRecorder);
  }

  async start() {
    this.stream = await navigator.mediaDevices.getUserMedia({ audio: { echoCancellation: true, noiseSuppression: true } });
    // AAC in MP4 plays on every phone and computer, so it is preferred wherever the browser can record it.
    const mime = RECORD_TYPES.find((t) => MediaRecorder.isTypeSupported(t)) || '';
    this.rec = new MediaRecorder(this.stream, mime ? { mimeType: mime, audioBitsPerSecond: 32000 } : undefined);
    this.rec.ondataavailable = (e) => e.data.size && this.chunks.push(e.data);
    this.ctx = new (globalThis.AudioContext || globalThis.webkitAudioContext)();
    if (this.ctx.state === 'suspended') await this.ctx.resume().catch(() => {}); // iPhone starts it paused
    this.analyser = this.ctx.createAnalyser();
    this.analyser.fftSize = 512;
    this.ctx.createMediaStreamSource(this.stream).connect(this.analyser);
    this.buf = new Uint8Array(this.analyser.fftSize);
    this.rec.start(250);
    this.last = performance.now();
    this.timer = setInterval(() => this.tick(), 80);
  }

  tick() {
    const t = performance.now();
    if (this.rec.state === 'recording') {
      this.elapsed += (t - this.last) / 1000;
      this.analyser.getByteTimeDomainData(this.buf);
      let peak = 0;
      for (const v of this.buf) peak = Math.max(peak, Math.abs(v - 128));
      this.peaks.push(peak);
      if (this.elapsed >= 300) this.onLimit?.(); // five-minute cap keeps voice notes inside the attachment limit
    }
    this.last = t;
    this.onTick(this.elapsed, resample(this.peaks.slice(-BARS * 2)));
  }

  get paused() { return this.rec?.state === 'paused'; }
  pause() { if (this.rec.state === 'recording') this.rec.pause(); }
  resume() { if (this.rec.state === 'paused') { this.last = performance.now(); this.rec.resume(); } }

  release() {
    clearInterval(this.timer);
    this.stream?.getTracks().forEach((t) => t.stop());
    this.ctx?.close().catch(() => {});
  }

  cancel() {
    try { if (this.rec && this.rec.state !== 'inactive') this.rec.stop(); } catch { /* already stopped */ }
    this.release();
  }

  /** Stop and return { file, att } ready for Engine.sendMessage. */
  stop() {
    return new Promise((resolve) => {
      this.rec.onstop = async () => {
        this.release();
        let mime = (this.rec.mimeType || 'audio/webm').split(';')[0];
        let file = new Blob(this.chunks, { type: mime });
        // WebM and Ogg do not play on every iPhone. Short notes are converted to WAV, which plays everywhere.
        if (!/mp4|aac|mpeg|wav/.test(mime) && this.elapsed <= WAV_MAX_SECONDS) {
          const wav = await toWav(file).catch(() => null);
          if (wav) { file = wav; mime = 'audio/wav'; }
        }
        resolve({
          type: 'voice', file,
          att: { name: 'Voice message', mime, size: file.size, dur: Math.round(this.elapsed * 10) / 10, wave: resample(this.peaks) },
        });
      };
      this.rec.stop();
    });
  }
}
