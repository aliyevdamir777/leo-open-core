// SPDX-License-Identifier: MIT
import fs from 'node:fs';
import { runChaosAudit } from './chaos-runner.js';
import { scanDomXRay } from './dom-xray.js';
import { buildSarifReport } from './sarif-exporter.js';

const targetUrl = process.env.INPUT_TARGET_URL || 'http://localhost:3000';
const sarifOutput = process.env.INPUT_SARIF_OUTPUT || 'ghost-qa-report.sarif';
const htmlFile = process.env.INPUT_HTML_FILE || '';

console.log(`Running Ghost-QA audit & ddmin reducer for ${targetUrl}...`);

const htmlContent = htmlFile && fs.existsSync(htmlFile) ? fs.readFileSync(htmlFile, 'utf8') : '';
const xray = scanDomXRay({ html: htmlContent });
const sarif = buildSarifReport({ targetUri: htmlFile || 'index.html', issues: xray.issues });
fs.writeFileSync(sarifOutput, JSON.stringify(sarif, null, 2), 'utf8');

const defaultStressSteps = [
  { action: 'fill', selector: 'input[name="amount"]', value: '-999999999999' },
  { action: 'click', selector: '#promo-banner' },
  { action: 'fill', selector: 'input[name="note"]', value: 'A'.repeat(5000) },
  { action: 'click', selector: 'button[type="submit"]' }
];

const report = await runChaosAudit({
  steps: defaultStressSteps,
  pageUrl: targetUrl,
  testCrashFn: (seq) => seq.some((s) => s.value === '-999999999999') && seq.some((s) => s.selector === 'button[type="submit"]')
});

console.log(`SARIF v2.1.0 written: ${sarifOutput} (findings: ${xray.issues.length})`);
console.log(`Crashed: ${report.crashed} | Minimal steps: ${report.minimalLength}`);
if (report.crashed) {
  console.log('\n--- Generated Playwright Spec ---\n' + report.playwrightCode);
}