#!/usr/bin/env node
'use strict';

/* eslint-disable no-console */
const { performance } = require('perf_hooks');
const sanitizeHtml = require('../index.js');

const results = [];

function check(name, condition, detail) {
  results.push({
    name,
    ok: Boolean(condition),
    detail: detail === undefined ? '' : String(detail)
  });
  console.log(`${condition ? 'PASS' : 'FAIL'}  ${name}${detail === undefined ? '' : ` -- ${detail}`}`);
}

const tableFourByTwo = [
  '<table><tbody>',
  ...Array.from({ length: 4 }, (_, row) => {
    const cells = Array.from({ length: 2 }, (_, column) => `<td>cell-${row + 1}-${column + 1}</td>`).join('');
    return `<tr>${cells}</tr>`;
  }),
  '</tbody></table>'
].join('');

const tableFourByEight = [
  '<table>',
  ...Array.from({ length: 4 }, (_, row) => {
    const cells = Array.from({ length: 8 }, (_, column) => `<td>r${row + 1}c${column + 1}</td>`).join('');
    return `<tr>${cells}</tr>`;
  }),
  '</table>'
].join('');

const svgIcon = '<svg viewBox="0 0 24 24" width="24" height="24" xmlns="http://www.w3.org/2000/svg"><path d="M4 4h16v16H4z" fill="none" stroke="currentColor" stroke-width="2"/></svg>';
const styledParagraph = '<p style="color:#ff0000;font-weight:700;text-align:center">红字居中</p>';

const vectors = {
  styleUrl: '<span style="background:url(javascript:alert(1))">x</span>',
  styleExpr: '<span style="width:expression(alert(1))">x</span>',
  xlink: '<svg><a xlink:href="javascript:alert(1)"><path d="M0 0"/></a></svg>',
  protoRel: '<a href="//evil.example/x">y</a>',
  dataHref: '<a href="data:text/html;base64,PHNjcmlwdD4=">d</a>',
  onAttr: '<p onclick="alert(1)">o</p>',
  svgAnim: '<svg><animate onbegin="alert(1)" attributeName="x"/></svg>',
  foreign: '<svg><foreignObject><body xmlns="http://www.w3.org/1999/xhtml"><script>alert(1)</script></body></foreignObject></svg>',
  tabScheme: '<a href="jav&#x09;ascript:alert(1)">t</a>',
  comment: '<!--><img src=x onerror=alert(1)>-->'
};

const pasteOptions = {
  allowedTags: [
    'p', 'br', 'b', 'strong', 'i', 'em', 'u', 'span', 'div', 'a',
    'table', 'thead', 'tbody', 'tfoot', 'tr', 'th', 'td', 'caption', 'colgroup', 'col',
    'svg', 'path', 'g', 'defs', 'use', 'circle', 'rect', 'line', 'polyline', 'polygon',
    'ellipse', 'clipPath', 'linearGradient', 'radialGradient', 'stop', 'title', 'desc'
  ],
  allowedAttributes: {
    a: [ 'href', 'target', 'rel' ],
    '*': [ 'style', 'class', 'title', 'role', 'aria-label' ],
    table: [ 'border', 'cellpadding', 'cellspacing', 'width', 'height', 'align' ],
    td: [ 'colspan', 'rowspan', 'width', 'height', 'align', 'valign' ],
    th: [ 'colspan', 'rowspan', 'width', 'height', 'align', 'valign' ],
    col: [ 'span', 'width' ],
    svg: [ 'viewBox', 'width', 'height', 'xmlns', 'xmlns:xlink', 'class', 'style', 'role', 'aria-label' ],
    path: [ 'd', 'fill', 'stroke', 'stroke-width', 'stroke-linecap', 'stroke-linejoin', 'opacity', 'transform', 'class', 'style' ],
    g: [ 'fill', 'stroke', 'stroke-width', 'transform', 'class', 'style' ]
  },
  allowedStyles: {
    '*': {
      color: [ /^(?:#[0-9a-f]{3,8}|[a-z]{1,20}|rgb\([^)]*\)|rgba\([^)]*\)|hsl\([^)]*\)|hsla\([^)]*\))$/i ],
      'font-weight': [ /^(?:normal|bold|lighter|bolder|[1-9]00)$/ ],
      'text-align': [ /^(?:left|right|center|justify|start|end)$/i ]
    }
  },
  allowedSchemes: [ 'http', 'https', 'mailto' ],
  allowedSchemesAppliedToAttributes: [ 'href', 'src', 'cite', 'xlink:href' ]
};

const recklessOptions = {
  allowedTags: [
    'p', 'b', 'i', 'a', 'ul', 'li', 'pre', 'code', 'table', 'thead', 'tbody', 'tr', 'th', 'td',
    'span', 'svg', 'path', 'animate', 'foreignObject', 'body'
  ],
  allowedAttributes: {
    a: [ 'href' ],
    span: [ 'style' ],
    svg: [ 'viewBox' ],
    path: [ 'd', 'fill', 'stroke' ],
    '*': [ 'style', 'onclick', 'onbegin' ]
  },
  allowedSchemes: [ 'http', 'https', 'mailto' ]
};

function countTag(html, tag) {
  return (html.match(new RegExp(`<${tag}(?:\\s|>|/)`, 'gi')) || []).length;
}

function scanLeaks(html) {
  const rules = [
    [ 'javascript-url', /javascript:/i ],
    [ 'css-expression', /expression\s*\(/i ],
    [ 'onclick', /onclick\s*=/i ],
    [ 'onbegin', /onbegin\s*=/i ],
    [ 'foreign-object', /<\/?foreignobject(?:\s|>|\/)/i ],
    [ 'script-tag', /<script(?:\s|>)/i ]
  ];
  return rules.filter(([ , pattern ]) => pattern.test(html)).map(([ name ]) => name);
}

function assertCleanVectors(label, options) {
  const leaked = [];
  for (const [ name, input ] of Object.entries(vectors)) {
    const output = sanitizeHtml(input, options);
    const leaks = scanLeaks(output);
    if (leaks.length) {
      leaked.push(`${name}:${leaks.join('+')}=>${output}`);
    }
  }
  check(`${label}: all attack vectors removed`, leaked.length === 0, leaked.join('\n'));
}

function assertPasteFidelity(label, options) {
  const tableOutput = sanitizeHtml(tableFourByTwo, options);
  check(`${label}: four table rows survive`, countTag(tableOutput, 'tr') === 4, `tr=${countTag(tableOutput, 'tr')}`);
  check(`${label}: eight table cells survive`, countTag(tableOutput, 'td') === 8, `td=${countTag(tableOutput, 'td')}`);
  check(`${label}: table cell text survives`, tableOutput.includes('cell-4-2') && tableOutput.includes('cell-1-1'), tableOutput);

  const wideTableOutput = sanitizeHtml(tableFourByEight, options);
  check(`${label}: 4x8 grid has 32 cells`, countTag(wideTableOutput, 'tr') === 4 && countTag(wideTableOutput, 'td') === 32,
    `tr=${countTag(wideTableOutput, 'tr')} td=${countTag(wideTableOutput, 'td')}`);

  const svgOutput = sanitizeHtml(svgIcon, options);
  check(`${label}: canonical viewBox is preserved`, /<svg[^>]*\sviewBox="0 0 24 24"/.test(svgOutput), svgOutput);
  check(`${label}: lowercased viewbox is not emitted`, !/\sviewbox=/.test(svgOutput), svgOutput);
  check(`${label}: SVG path survives`, svgOutput.includes('<path') && svgOutput.includes('d="M4 4h16v16H4z"'), svgOutput);

  const styleOutput = sanitizeHtml(styledParagraph, options);
  for (const declaration of [ 'color:#ff0000', 'font-weight:700', 'text-align:center' ]) {
    check(`${label}: keeps ${declaration}`, styleOutput.includes(declaration), styleOutput);
  }
  check(`${label}: keeps red paragraph text`, styleOutput.includes('红字居中'), styleOutput);
}

assertPasteFidelity('paste policy', pasteOptions);
assertCleanVectors('paste policy', pasteOptions);

assertPasteFidelity('reckless whitelist', recklessOptions);
assertCleanVectors('reckless whitelist', recklessOptions);

const legacyTable = '<table><thead><tr><th>a</th><th>b</th></tr></thead><tbody><tr><td>1</td><td>2</td></tr><tr><td>3</td><td>4</td></tr></tbody></table>';
const legacyStrict = sanitizeHtml(legacyTable, {
  allowedTags: [ 'p', 'b', 'i', 'a', 'ul', 'li', 'pre', 'code' ],
  allowedAttributes: { a: [ 'href' ] },
  allowedSchemes: [ 'http', 'https', 'mailto' ]
});
check('legacy strict policy still collapses table text to ab1234', legacyStrict === 'ab1234', legacyStrict);

let big = '';
for (let index = 0; index < 9600; index += 1) {
  big += `<p style="color:#333"><b>粗</b><i>斜</i><a href="https://e.example/${index}">链</a>正文${index}</p>`;
}
check('benchmark input is exactly 823380 characters', big.length === 823380, String(big.length));

function measureBenchmark(options, runs, warmupRuns) {
  for (let run = 0; run < warmupRuns; run += 1) {
    sanitizeHtml(big, options);
  }
  const timings = [];
  let output = '';
  for (let run = 0; run < runs; run += 1) {
    const started = performance.now();
    output = sanitizeHtml(big, options);
    timings.push(performance.now() - started);
  }
  const sorted = timings.slice().sort((a, b) => a - b);
  return {
    timings,
    output,
    min: sorted[0],
    median: sorted[Math.floor(sorted.length / 2)],
    p95: sorted[Math.min(sorted.length - 1, Math.ceil(sorted.length * 0.95) - 1)]
  };
}

const benchmarkRuns = Number(process.env.ACCEPT_BENCH_RUNS || 15);
const benchmarkWarmup = Number(process.env.ACCEPT_BENCH_WARMUP || 5);
const skipPerformanceThresholds = process.env.ACCEPT_SKIP_PERF === '1';
const pasteBenchmark = measureBenchmark(pasteOptions, benchmarkRuns, benchmarkWarmup);
const ratio = pasteBenchmark.output.length / big.length;
console.log(`BENCH paste runs=${benchmarkRuns} warmup=${benchmarkWarmup} min=${pasteBenchmark.min.toFixed(2)}ms median=${pasteBenchmark.median.toFixed(2)}ms p95=${pasteBenchmark.p95.toFixed(2)}ms times=[${pasteBenchmark.timings.map((n) => n.toFixed(1)).join(', ')}]`);
console.log(`BENCH size input=${big.length} output=${pasteBenchmark.output.length} ratio=${ratio.toFixed(4)} rss=${Math.round(process.memoryUsage().rss / 1048576)}MB`);
check('benchmark output ratio is within 0.95..1.05', ratio >= 0.95 && ratio <= 1.05, ratio.toFixed(4));
if (skipPerformanceThresholds) {
  console.log('SKIP  benchmark timing thresholds (ACCEPT_SKIP_PERF=1)');
} else {
  check('benchmark best run reaches 60ms target', pasteBenchmark.min <= 60, `min=${pasteBenchmark.min.toFixed(2)}ms`);
  check('benchmark median is under hard 70ms limit', pasteBenchmark.median <= 70, `median=${pasteBenchmark.median.toFixed(2)}ms`);
}

const recklessBenchmark = measureBenchmark(recklessOptions, 9, 3);
const recklessRatio = recklessBenchmark.output.length / big.length;
console.log(`BENCH reckless min=${recklessBenchmark.min.toFixed(2)}ms median=${recklessBenchmark.median.toFixed(2)}ms times=[${recklessBenchmark.timings.map((n) => n.toFixed(1)).join(', ')}] output=${recklessBenchmark.output.length} ratio=${recklessRatio.toFixed(4)}`);
check('reckless benchmark keeps near-input volume after safe CSS filtering', recklessRatio >= 0.95 && recklessRatio <= 1.05, recklessRatio.toFixed(4));
if (!skipPerformanceThresholds) {
  check('reckless benchmark best run is under 70ms', recklessBenchmark.min <= 70, `min=${recklessBenchmark.min.toFixed(2)}ms`);
}

const failed = results.filter((result) => !result.ok);
console.log(`\nACCEPTANCE ${results.length - failed.length}/${results.length} checks passed`);
if (failed.length) {
  console.error(`ACCEPTANCE FAILED: ${failed.map((result) => result.name).join(' | ')}`);
  process.exit(1);
}
console.log('ACCEPTANCE OK');
