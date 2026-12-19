(function (global) {
  'use strict';

  var QR_ECC_PER_BLOCK_M = [-1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26];
  var QR_BLOCKS_M = [-1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16];

  function utf8Bytes(str) {
    var out = [];
    for (var i = 0; i < str.length; i++) {
      var c = str.charCodeAt(i);
      if (c < 0x80) {
        out.push(c);
      } else if (c < 0x800) {
        out.push(0xC0 | (c >> 6), 0x80 | (c & 0x3F));
      } else if (c >= 0xD800 && c <= 0xDBFF && i + 1 < str.length) {
        var c2 = str.charCodeAt(++i);
        var cp = 0x10000 + (((c & 0x3FF) << 10) | (c2 & 0x3FF));
        out.push(0xF0 | (cp >> 18), 0x80 | ((cp >> 12) & 0x3F), 0x80 | ((cp >> 6) & 0x3F), 0x80 | (cp & 0x3F));
      } else {
        out.push(0xE0 | (c >> 12), 0x80 | ((c >> 6) & 0x3F), 0x80 | (c & 0x3F));
      }
    }
    return out;
  }

  function qrRawModules(ver) {
    var r = (16 * ver + 128) * ver + 64;
    if (ver >= 2) {
      var na = Math.floor(ver / 7) + 2;
      r -= (25 * na - 10) * na - 55;
      if (ver >= 7) r -= 36;
    }
    return r;
  }

  function qrDataCodewords(ver) {
    return Math.floor(qrRawModules(ver) / 8) - QR_ECC_PER_BLOCK_M[ver] * QR_BLOCKS_M[ver];
  }

  function gfMul(x, y) {
    var z = 0;
    for (var i = 7; i >= 0; i--) {
      z = (z << 1) ^ ((z >>> 7) * 0x11D);
      z ^= ((y >>> i) & 1) * x;
    }
    return z & 0xFF;
  }

  function rsDivisor(degree) {
    var res = [];
    for (var i = 0; i < degree - 1; i++) res.push(0);
    res.push(1);
    var rootVal = 1;
    for (var k = 0; k < degree; k++) {
      for (var j = 0; j < res.length; j++) {
        res[j] = gfMul(res[j], rootVal);
        if (j + 1 < res.length) res[j] ^= res[j + 1];
      }
      rootVal = gfMul(rootVal, 0x02);
    }
    return res;
  }

  function rsRemainder(data, divisor) {
    var res = divisor.map(function () { return 0; });
    data.forEach(function (b) {
      var factor = b ^ res.shift();
      res.push(0);
      for (var i = 0; i < divisor.length; i++) res[i] ^= gfMul(divisor[i], factor);
    });
    return res;
  }

  function qrAlignPositions(ver) {
    if (ver === 1) return [];
    var n = Math.floor(ver / 7) + 2;
    var step = Math.ceil((ver * 4 + 4) / (n * 2 - 2)) * 2;
    var out = [6];
    for (var pos = ver * 4 + 17 - 7; out.length < n; pos -= step) out.splice(1, 0, pos);
    return out;
  }

  function encode(text) {
    var bytes = utf8Bytes(String(text));
    var ver = 0;
    for (var v = 1; v <= 20; v++) {
      var ccBits = v < 10 ? 8 : 16;
      if (4 + ccBits + bytes.length * 8 <= qrDataCodewords(v) * 8) { ver = v; break; }
    }
    if (!ver) throw new Error('QR payload too long');
    var size = ver * 4 + 17;
    var bits = [];
    var push = function (val, len) { for (var i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1); };
    push(4, 4);
    push(bytes.length, ver < 10 ? 8 : 16);
    bytes.forEach(function (b) { push(b, 8); });
    var capBits = qrDataCodewords(ver) * 8;
    push(0, Math.min(4, capBits - bits.length));
    push(0, (8 - bits.length % 8) % 8);
    for (var pad = 0xEC; bits.length < capBits; pad ^= 0xEC ^ 0x11) push(pad, 8);
    var data = [];
    for (var bi = 0; bi < bits.length; bi += 8) {
      var byteVal = 0;
      for (var bj = 0; bj < 8; bj++) byteVal = (byteVal << 1) | bits[bi + bj];
      data.push(byteVal);
    }
    var numBlocks = QR_BLOCKS_M[ver];
    var eccLen = QR_ECC_PER_BLOCK_M[ver];
    var rawCodewords = Math.floor(qrRawModules(ver) / 8);
    var numShort = numBlocks - rawCodewords % numBlocks;
    var shortLen = Math.floor(rawCodewords / numBlocks);
    var divisor = rsDivisor(eccLen);
    var blocks = [];
    for (var b = 0, k = 0; b < numBlocks; b++) {
      var dat = data.slice(k, k + shortLen - eccLen + (b < numShort ? 0 : 1));
      k += dat.length;
      var ecc = rsRemainder(dat, divisor);
      if (b < numShort) dat.push(0);
      blocks.push(dat.concat(ecc));
    }
    var codewords = [];
    for (var i2 = 0; i2 < blocks[0].length; i2++) {
      for (var j2 = 0; j2 < blocks.length; j2++) {
        if (i2 !== shortLen - eccLen || j2 >= numShort) codewords.push(blocks[j2][i2]);
      }
    }
    var mods = [];
    var isFn = [];
    for (var r = 0; r < size; r++) {
      var mr = [], fr = [];
      for (var c = 0; c < size; c++) { mr.push(false); fr.push(false); }
      mods.push(mr); isFn.push(fr);
    }
    var setFn = function (x, y, dark) { mods[y][x] = dark; isFn[y][x] = true; };
    for (var t = 0; t < size; t++) { setFn(6, t, t % 2 === 0); setFn(t, 6, t % 2 === 0); }
    var finder = function (cx, cy) {
      for (var dy = -4; dy <= 4; dy++) for (var dx = -4; dx <= 4; dx++) {
        var x = cx + dx, y = cy + dy;
        if (x < 0 || x >= size || y < 0 || y >= size) continue;
        var dist = Math.max(Math.abs(dx), Math.abs(dy));
        setFn(x, y, dist !== 2 && dist !== 4);
      }
    };
    finder(3, 3); finder(size - 4, 3); finder(3, size - 4);
    var al = qrAlignPositions(ver);
    for (var ai = 0; ai < al.length; ai++) for (var aj = 0; aj < al.length; aj++) {
      if ((ai === 0 && aj === 0) || (ai === 0 && aj === al.length - 1) || (ai === al.length - 1 && aj === 0)) continue;
      for (var ady = -2; ady <= 2; ady++) for (var adx = -2; adx <= 2; adx++) {
        setFn(al[ai] + adx, al[aj] + ady, Math.max(Math.abs(adx), Math.abs(ady)) !== 1);
      }
    }
    var drawFormat = function (mask) {
      var d = (0 << 3) | mask;
      var rem = d;
      for (var q = 0; q < 10; q++) rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
      var fb = ((d << 10) | rem) ^ 0x5412;
      var bit = function (n) { return ((fb >>> n) & 1) !== 0; };
      for (var a = 0; a <= 5; a++) setFn(8, a, bit(a));
      setFn(8, 7, bit(6)); setFn(8, 8, bit(7)); setFn(7, 8, bit(8));
      for (var a2 = 9; a2 < 15; a2++) setFn(14 - a2, 8, bit(a2));
      for (var a3 = 0; a3 < 8; a3++) setFn(size - 1 - a3, 8, bit(a3));
      for (var a4 = 8; a4 < 15; a4++) setFn(8, size - 15 + a4, bit(a4));
      setFn(8, size - 8, true);
    };
    drawFormat(0);
    if (ver >= 7) {
      var vr = ver;
      for (var q2 = 0; q2 < 12; q2++) vr = (vr << 1) ^ ((vr >>> 11) * 0x1F25);
      var vb = (ver << 12) | vr;
      for (var vi = 0; vi < 18; vi++) {
        var vbit = ((vb >>> vi) & 1) !== 0;
        var va = size - 11 + vi % 3, vbb = Math.floor(vi / 3);
        setFn(va, vbb, vbit); setFn(vbb, va, vbit);
      }
    }
    var idx = 0;
    for (var right = size - 1; right >= 1; right -= 2) {
      if (right === 6) right = 5;
      for (var vert = 0; vert < size; vert++) {
        for (var jj = 0; jj < 2; jj++) {
          var x = right - jj;
          var upward = ((right + 1) & 2) === 0;
          var y = upward ? size - 1 - vert : vert;
          if (!isFn[y][x] && idx < codewords.length * 8) {
            mods[y][x] = ((codewords[idx >>> 3] >>> (7 - (idx & 7))) & 1) !== 0;
            idx++;
          }
        }
      }
    }
    var maskFns = [
      function (x, y) { return (x + y) % 2 === 0; },
      function (x, y) { return y % 2 === 0; },
      function (x) { return x % 3 === 0; },
      function (x, y) { return (x + y) % 3 === 0; },
      function (x, y) { return (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0; },
      function (x, y) { return x * y % 2 + x * y % 3 === 0; },
      function (x, y) { return (x * y % 2 + x * y % 3) % 2 === 0; },
      function (x, y) { return ((x + y) % 2 + x * y % 3) % 2 === 0; }
    ];
    var applyMask = function (m) {
      for (var yy = 0; yy < size; yy++) for (var xx = 0; xx < size; xx++) {
        if (!isFn[yy][xx] && maskFns[m](xx, yy)) mods[yy][xx] = !mods[yy][xx];
      }
    };
    var penalty = function () {
      var p = 0, dark = 0;
      var line = function (get) {
        var s = 0, run = 1, seq = [];
        for (var z = 0; z < size; z++) seq.push(get(z) ? 1 : 0);
        for (var z2 = 1; z2 < size; z2++) {
          if (seq[z2] === seq[z2 - 1]) { run++; if (run === 5) s += 3; else if (run > 5) s++; }
          else run = 1;
        }
        var str2 = seq.join('');
        ['10111010000', '00001011101'].forEach(function (pt) {
          var from = 0, at;
          while ((at = str2.indexOf(pt, from)) >= 0) { s += 40; from = at + 1; }
        });
        return s;
      };
      for (var yy = 0; yy < size; yy++) p += line(function (z) { return mods[yy][z]; });
      for (var xx = 0; xx < size; xx++) p += line(function (z) { return mods[z][xx]; });
      for (var y3 = 0; y3 < size - 1; y3++) for (var x3 = 0; x3 < size - 1; x3++) {
        var c0 = mods[y3][x3];
        if (c0 === mods[y3][x3 + 1] && c0 === mods[y3 + 1][x3] && c0 === mods[y3 + 1][x3 + 1]) p += 3;
      }
      for (var y4 = 0; y4 < size; y4++) for (var x4 = 0; x4 < size; x4++) if (mods[y4][x4]) dark++;
      var total = size * size;
      var kk = Math.ceil(Math.abs(dark * 20 - total * 10) / total) - 1;
      return p + Math.max(0, kk) * 10;
    };
    var best = 0, bestScore = Infinity;
    for (var m = 0; m < 8; m++) {
      applyMask(m); drawFormat(m);
      var sc = penalty();
      if (sc < bestScore) { bestScore = sc; best = m; }
      applyMask(m);
    }
    applyMask(best); drawFormat(best);
    return { version: ver, size: size, modules: mods };
  }

  function renderToCanvas(canvas, text, opts) {
    if (!canvas || !text) return;
    opts = opts || {};
    var qr = encode(text);
    var cssSize = opts.size || 184;
    var fg = opts.fg || '#0f172a';
    var bg = opts.bg || '#ffffff';
    var dpr = Math.max(2, window.devicePixelRatio || 2);
    canvas.width = Math.round(cssSize * dpr);
    canvas.height = Math.round(cssSize * dpr);
    canvas.style.width = cssSize + 'px';
    canvas.style.height = cssSize + 'px';
    var ctx = canvas.getContext('2d');
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    var border = 3;
    var total = qr.size + border * 2;
    var cell = cssSize / total;
    ctx.fillStyle = bg;
    ctx.fillRect(0, 0, cssSize, cssSize);
    ctx.fillStyle = fg;
    for (var y = 0; y < qr.size; y++) {
      for (var x = 0; x < qr.size; x++) {
        if (qr.modules[y][x]) {
          ctx.fillRect(
            Math.floor((x + border) * cell),
            Math.floor((y + border) * cell),
            Math.ceil(cell),
            Math.ceil(cell)
          );
        }
      }
    }
  }

  global.FWPTQr = { encode: encode, renderToCanvas: renderToCanvas };
})(window);
