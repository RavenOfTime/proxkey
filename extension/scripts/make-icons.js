#!/usr/bin/env node
// Generates placeholder PNG icons (16/48/128) — a key glyph on a dark rounded
// square. No external deps: raw RGBA -> zlib deflate -> PNG chunks with CRC32.
'use strict';

const zlib = require('zlib');
const fs = require('fs');
const path = require('path');

// --- CRC32 (PNG uses IEEE poly, precomputed table) ---
const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

function chunk(type, data) {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length, 0);
  const typeBuf = Buffer.from(type, 'ascii');
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(Buffer.concat([typeBuf, data])), 0);
  return Buffer.concat([len, typeBuf, data, crcBuf]);
}

function png(width, height, rgba) {
  const sig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8;  // bit depth
  ihdr[9] = 6;  // color type RGBA
  ihdr[10] = 0; // compression
  ihdr[11] = 0; // filter
  ihdr[12] = 0; // interlace
  // raw image data: each scanline prefixed with filter byte 0
  const stride = width * 4;
  const raw = Buffer.alloc((stride + 1) * height);
  for (let y = 0; y < height; y++) {
    raw[y * (stride + 1)] = 0;
    rgba.copy(raw, y * (stride + 1) + 1, y * stride, y * stride + stride);
  }
  const idat = zlib.deflateSync(raw, { level: 9 });
  return Buffer.concat([
    sig,
    chunk('IHDR', ihdr),
    chunk('IDAT', idat),
    chunk('IEND', Buffer.alloc(0)),
  ]);
}

// Colours
const BG = [0x0d, 0x11, 0x17, 0xff];      // #0d1117 GitHub-dark
const KEY = [0xff, 0xc8, 0x53, 0xff];     // warm gold key
const TRANSPARENT = [0, 0, 0, 0];

function inRoundedRect(nx, ny, r) {
  // nx,ny in [0,1]; r = corner radius fraction
  const cx = Math.min(nx, 1 - nx);
  const cy = Math.min(ny, 1 - ny);
  if (cx >= r || cy >= r) return true;
  const dx = r - cx;
  const dy = r - cy;
  return dx * dx + dy * dy <= r * r;
}

function isKey(nx, ny) {
  // Ring (bow) on the left
  const rx = nx - 0.34;
  const ry = ny - 0.5;
  const dist = Math.sqrt(rx * rx + ry * ry);
  if (dist <= 0.23 && dist >= 0.115) return true;
  // Shaft
  if (nx >= 0.5 && nx <= 0.88 && ny >= 0.44 && ny <= 0.56) return true;
  // Teeth (downward)
  if (nx >= 0.68 && nx <= 0.74 && ny >= 0.56 && ny <= 0.7) return true;
  if (nx >= 0.8 && nx <= 0.86 && ny >= 0.56 && ny <= 0.66) return true;
  return false;
}

function render(N) {
  const buf = Buffer.alloc(N * N * 4);
  const r = 0.18;
  for (let y = 0; y < N; y++) {
    for (let x = 0; x < N; x++) {
      const nx = (x + 0.5) / N;
      const ny = (y + 0.5) / N;
      let color;
      if (!inRoundedRect(nx, ny, r)) color = TRANSPARENT;
      else if (isKey(nx, ny)) color = KEY;
      else color = BG;
      const o = (y * N + x) * 4;
      buf[o] = color[0];
      buf[o + 1] = color[1];
      buf[o + 2] = color[2];
      buf[o + 3] = color[3];
    }
  }
  return png(N, N, buf);
}

const outDir = path.join(__dirname, '..', 'icons');
fs.mkdirSync(outDir, { recursive: true });
for (const size of [16, 48, 128]) {
  const file = path.join(outDir, `icon${size}.png`);
  fs.writeFileSync(file, render(size));
  console.log('wrote', file);
}
