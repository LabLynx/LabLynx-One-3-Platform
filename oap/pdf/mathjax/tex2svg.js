// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 LabLynx, Inc.
//
// TeX to SVG for the record PDF (oap/pdf/math.py). Run by Node.js, never served to a browser.
//
//   node tex2svg.js < request.json > answer.json
//
// The request is {"records": [[{"tex": "...", "display": true|false}, ...], ...], "width": <px>}: one list of formulas
// per record. The answer is {"version": "3.2.2", "records": [[svg or null, ...], ...]}: each formula as the <svg> element
// MathJax draws (glyphs as paths, no fonts), or null when MathJax cannot read it (the PDF then prints the TeX as text).
// Equation numbers (tags: 'ams', as New's view mode draws them) start again at 1 for each record.
//
// MathJax 3.2.2 (Apache-2.0) is read only from ./mathjax-3.2.2 beside this file: node-main with the tex-full input
// (TeX with every extension, AMS included) and the SVG output. Nothing is fetched; math.py checks every file against
// vendor.json before it runs this.
'use strict';
const path = require('path');

const ROOT = path.join(__dirname, 'mathjax-3.2.2');
const EM = 16, EX = 8;                       // the CSS pixel sizes MathJax lays out with; math.py scales from these

function readAll(stream) {
  return new Promise((resolve, reject) => {
    const parts = [];
    stream.on('data', (c) => parts.push(c));
    stream.on('end', () => resolve(Buffer.concat(parts).toString('utf8')));
    stream.on('error', reject);
  });
}

async function main() {
  const req = JSON.parse(await readAll(process.stdin) || '{}');
  const width = Number(req.width) > 0 ? Number(req.width) : 800;
  const MJ = require(path.join(ROOT, 'es5', 'node-main.js'));
  const MathJax = await MJ.init({
    loader: { paths: { mathjax: path.join(ROOT, 'es5') }, load: ['input/tex-full', 'output/svg'] },
    tex: { tags: 'ams', formatError: (jax, err) => { throw err; } },
    svg: { fontCache: 'local' },
    startup: { typeset: false },
  });
  const adaptor = MathJax.startup.adaptor;
  const out = [];
  for (const formulas of (req.records || [])) {
    MathJax.texReset();
    const row = [];
    for (const f of (formulas || [])) {
      try {
        const node = MathJax.tex2svg(String(f.tex || ''), { display: !!f.display, em: EM, ex: EX, containerWidth: width });
        const svg = adaptor.firstChild(node);
        let html = adaptor.outerHTML(svg);
        const full = adaptor.getAttribute(node, 'width') === 'full';
        if (full) html = html.replace('<svg ', '<svg data-full-width="true" ');
        row.push(html);
      } catch (e) {
        row.push(null);
      }
    }
    out.push(row);
  }
  process.stdout.write(JSON.stringify({ version: MathJax.version, em: EM, ex: EX, records: out }));
}

main().catch((e) => { process.stderr.write(String(e && e.stack || e) + '\n'); process.exit(1); });
