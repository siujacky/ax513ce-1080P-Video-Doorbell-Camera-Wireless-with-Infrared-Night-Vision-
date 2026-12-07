// SPDX-License-Identifier: MIT
// luci_camnet_qr.js — Direction B (LuCI Screen -> Camera Lens / Phone)
// Drop-in ~4.5 KB zero-dependency Wi-Fi QR widget for OpenWrt LuCI camnet.js.
// Reads the live CCTV-CamNet SSID & WPA2 key from /etc/config/wireless (via LuCI uci)
// and renders a standard WIFI:T:WPA;S:<SSID>;P:<PASS>;; SVG QR code so freshly-flashed
// cctv-sd (vf-qrsetup), Thingino, OpenIPC, ESP32-CAM, or phones can join immediately.
//
// Usage inside your LuCI camnet.js view:
//   'require uci';
//   // include CamNetQR (below) and call:
//   //   CamNetQR.renderCard(uci, 'CCTV-CamNet') -> Promise<HTMLElement>
//   // or directly:
//   //   CamNetQR.qrSvg(CamNetQR.wifiQrStr(ssid, key, 'WPA'))

const CamNetQR = (() => {
  'use strict';
  const VER = [null,[10,1,16,0,0],[16,1,28,0,0],[26,1,44,0,0],[18,2,32,0,0],[24,2,43,0,0],[16,4,27,0,0],[18,4,31,0,0],[22,2,38,2,39],[22,3,36,2,37],[26,4,43,1,44]];
  const ALIGN = [[],[],[6,18],[6,22],[6,26],[6,30],[6,34],[6,22,38],[6,24,42],[6,26,46],[6,28,50]];
  const GE = new Uint8Array(512), GL = new Uint8Array(256);
  for (let i = 0, x = 1; i < 255; i++) { GE[i] = x; GL[x] = i; x <<= 1; if (x & 256) x ^= 0x11d; }
  for (let i = 255; i < 512; i++) GE[i] = GE[i - 255];
  const gm = (a, b) => (a && b) ? GE[GL[a] + GL[b]] : 0;
  function rsRem(data, n) {
    let g = [1];
    for (let i = 0; i < n; i++) {
      const nx = new Array(g.length + 1).fill(0), r = GE[i];
      for (let j = 0; j < g.length; j++) { nx[j] ^= g[j]; nx[j + 1] ^= gm(g[j], r); }
      g = nx;
    }
    const rem = new Uint8Array(n);
    for (let i = 0; i < data.length; i++) {
      const f = data[i] ^ rem[0];
      for (let j = 0; j < n - 1; j++) rem[j] = rem[j + 1] ^ gm(g[j + 1], f);
      rem[n - 1] = gm(g[n], f);
    }
    return rem;
  }
  const bchF = m => { let r = (m & 7) << 10; for (let i = 4; i >= 0; i--) if (r & (1 << (i + 10))) r ^= 0x537 << i; return (((m & 7) << 10) | r) ^ 0x5412; };
  const bchV = v => { let r = v << 12; for (let i = 5; i >= 0; i--) if (r & (1 << (i + 12))) r ^= 0x1f25 << i; return (v << 12) | r; };
  const utf8 = s => new TextEncoder().encode(String(s));

  function encodeMatrix(text) {
    const bytes = utf8(text); let v = 0;
    for (let i = 1; i <= 10; i++) { const [, b1, d1, b2, d2] = VER[i]; if (4 + (i >= 10 ? 16 : 8) + bytes.length * 8 <= (b1 * d1 + b2 * d2) * 8) { v = i; break; } }
    if (!v) throw new Error('QR payload exceeds V10 ECC-M (213 B)');
    const [ecLen, b1, d1, b2, d2] = VER[v], tot = b1 * d1 + b2 * d2, bits = [];
    const push = (val, n) => { for (let i = n - 1; i >= 0; i--) bits.push((val >> i) & 1); };
    push(4, 4); push(bytes.length, v >= 10 ? 16 : 8); for (let i = 0; i < bytes.length; i++) push(bytes[i], 8);
    push(0, Math.min(4, tot * 8 - bits.length)); while (bits.length & 7) bits.push(0);
    const dcw = new Uint8Array(tot);
    for (let i = 0; i < bits.length / 8; i++) { let b = 0; for (let j = 0; j < 8; j++) b = (b << 1) | bits[i * 8 + j]; dcw[i] = b; }
    for (let i = bits.length / 8, p = 0; i < tot; i++, p ^= 1) dcw[i] = p ? 0x11 : 0xec;
    const dB = [], eB = []; let off = 0;
    for (let i = 0; i < b1; i++, off += d1) { const s = dcw.subarray(off, off + d1); dB.push(s); eB.push(rsRem(s, ecLen)); }
    for (let i = 0; i < b2; i++, off += d2) { const s = dcw.subarray(off, off + d2); dB.push(s); eB.push(rsRem(s, ecLen)); }
    const cw = [], mx = Math.max(d1, d2);
    for (let i = 0; i < mx; i++) for (const b of dB) if (i < b.length) cw.push(b[i]);
    for (let i = 0; i < ecLen; i++) for (const b of eB) cw.push(b[i]);
    const sz = 17 + 4 * v, mod = Array.from({ length: sz }, () => new Uint8Array(sz)), fun = Array.from({ length: sz }, () => new Uint8Array(sz));
    const setF = (r, c, val) => { if (r >= 0 && r < sz && c >= 0 && c < sz) { mod[r][c] = val ? 1 : 0; fun[r][c] = 1; } };
    for (const [fr, fc] of [[0, 0], [0, sz - 7], [sz - 7, 0]])
      for (let dr = -1; dr <= 7; dr++) for (let dc = -1; dc <= 7; dc++) { const d = Math.max(Math.abs(dr - 3), Math.abs(dc - 3)); setF(fr + dr, fc + dc, d !== 2 && d !== 4); }
    for (let i = 8; i < sz - 8; i++) { setF(6, i, !(i & 1)); setF(i, 6, !(i & 1)); }
    for (const r of ALIGN[v]) for (const c of ALIGN[v]) {
      if ((r < 9 && c < 9) || (r < 9 && c > sz - 9) || (r > sz - 9 && c < 9)) continue;
      for (let dr = -2; dr <= 2; dr++) for (let dc = -2; dc <= 2; dc++) setF(r + dr, c + dc, Math.max(Math.abs(dr), Math.abs(dc)) !== 1);
    }
    for (let i = 0; i < 9; i++) if (i !== 6) { setF(8, i, 0); setF(i, 8, 0); }
    for (let i = 0; i < 8; i++) { setF(8, sz - 1 - i, 0); setF(sz - 1 - i, 8, 0); }
    setF(sz - 8, 8, 1);
    if (v >= 7) { const vb = bchV(v); for (let i = 0; i < 18; i++) { const b = (vb >> i) & 1, a = Math.floor(i / 3), c = sz - 11 + (i % 3); setF(a, c, b); setF(c, a, b); } }
    let bi = 0; const tb = cw.length * 8;
    for (let col = sz - 1; col >= 1; col -= 2) {
      if (col === 6) col = 5;
      const up = (((sz - 1 - col) >> 1) & 1) === 0;
      for (let st = 0; st < sz; st++) {
        const r = up ? sz - 1 - st : st;
        for (let k = 0; k < 2; k++) { const c = col - k; if (!fun[r][c]) { mod[r][c] = bi < tb ? ((cw[bi >> 3] >> (7 - (bi & 7))) & 1) : 0; bi++; } }
      }
    }
    const mf = [(r, c) => ((r + c) & 1) === 0, r => (r & 1) === 0, (_, c) => c % 3 === 0, (r, c) => (r + c) % 3 === 0,
      (r, c) => (((r >> 1) + Math.floor(c / 3)) & 1) === 0, (r, c) => ((r * c) & 1) + ((r * c) % 3) === 0,
      (r, c) => ((((r * c) & 1) + ((r * c) % 3)) & 1) === 0, (r, c) => ((((r + c) & 1) + ((r * c) % 3)) & 1) === 0];
    let best = null, bestP = 1e9;
    for (let m = 0; m < 8; m++) {
      const g = mod.map(row => row.slice()), fn = mf[m];
      for (let r = 0; r < sz; r++) for (let c = 0; c < sz; c++) if (!fun[r][c] && fn(r, c)) g[r][c] ^= 1;
      const fb = bchF(m);
      for (let i = 0; i < 6; i++) g[8][i] = (fb >> (14 - i)) & 1;
      g[8][7] = (fb >> 8) & 1; g[8][8] = (fb >> 7) & 1; g[7][8] = (fb >> 6) & 1;
      for (let i = 0; i < 6; i++) g[5 - i][8] = (fb >> (5 - i)) & 1;
      for (let i = 0; i < 8; i++) g[8][sz - 1 - i] = (fb >> i) & 1;
      for (let i = 0; i < 7; i++) g[sz - 1 - i][8] = (fb >> (14 - i)) & 1;
      let pen = 0, dk = 0;
      for (let r = 0; r < sz; r++) {
        let rr = 1, rc = 1;
        for (let c = 0; c < sz; c++) {
          dk += g[r][c];
          if (c > 0) {
            if (g[r][c] === g[r][c - 1]) { if (++rr === 5) pen += 3; else if (rr > 5) pen += 1; } else rr = 1;
            if (g[c][r] === g[c - 1][r]) { if (++rc === 5) pen += 3; else if (rc > 5) pen += 1; } else rc = 1;
          }
          if (r < sz - 1 && c < sz - 1 && g[r][c] === g[r][c + 1] && g[r][c] === g[r + 1][c] && g[r][c] === g[r + 1][c + 1]) pen += 3;
        }
      }
      pen += Math.floor(Math.abs(dk * 20 - sz * sz * 10) / (sz * sz)) * 10;
      if (pen < bestP) { bestP = pen; best = g; }
    }
    return best;
  }

  function qrSvg(text, quiet = 4) {
    const g = encodeMatrix(text), sz = g.length, full = sz + quiet * 2; let d = '';
    for (let r = 0; r < sz; r++) for (let c = 0; c < sz; c++) if (g[r][c]) d += `M${c + quiet},${r + quiet}h1v1h-1z`;
    return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${full} ${full}" shape-rendering="crispEdges" role="img" aria-label="Camera Wi-Fi QR"><rect width="${full}" height="${full}" fill="#fff"/><path d="${d}" fill="#000"/></svg>`;
  }

  const qrEsc = s => String(s || '').replace(/([\\;,:"])/g, '\\$1');
  function wifiQrStr(ssid, key, enc) {
    const open = !key || /^none$/i.test(enc || '');
    return open ? `WIFI:T:nopass;S:${qrEsc(ssid)};;` : `WIFI:T:WPA;S:${qrEsc(ssid)};P:${qrEsc(key)};;`;
  }

  /**
   * LuCI helper: reads live CCTV-CamNet AP credentials from /etc/config/wireless via uci.load('wireless')
   * and returns a DOM card rendering the standard WIFI:T:WPA;S:<SSID>;P:<PASS>;; QR code.
   */
  async function renderCard(uci, targetSsid = 'CCTV-CamNet') {
    await uci.load('wireless');
    const ifaces = uci.sections('wireless', 'wifi-iface');
    const ap = ifaces.find(s => s.mode === 'ap' && s.ssid === targetSsid)
            || ifaces.find(s => s.mode === 'ap' && /camnet|cctv/i.test(s.ssid || ''))
            || ifaces.find(s => s.mode === 'ap');
    const card = document.createElement('div');
    card.className = 'cbi-section';
    if (!ap || !ap.ssid) {
      card.textContent = 'No camera Wi-Fi AP found in /etc/config/wireless.';
      return card;
    }
    const payload = wifiQrStr(ap.ssid, ap.key || '', ap.encryption || '');
    const wrap = document.createElement('div');
    wrap.style.cssText = 'display:flex;flex-direction:column;align-items:center;gap:10px;padding:14px';
    const box = document.createElement('div');
    box.style.cssText = 'width:240px;height:240px;background:#fff;padding:10px;border-radius:10px;box-shadow:0 1px 6px rgba(0,0,0,.15)';
    box.innerHTML = qrSvg(payload);
    const lbl = document.createElement('div');
    lbl.style.cssText = 'font-family:monospace;font-size:13px';
    lbl.textContent = `SSID: ${ap.ssid} (${ap.key ? 'WPA2' : 'Open'}) — Hold camera lens 15–35 cm in front of screen`;
    wrap.appendChild(box);
    wrap.appendChild(lbl);
    card.appendChild(wrap);
    return card;
  }

  return { encodeMatrix, qrSvg, wifiQrStr, renderCard };
})();
if (typeof module !== 'undefined' && module.exports) module.exports = CamNetQR;
