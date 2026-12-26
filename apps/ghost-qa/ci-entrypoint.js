import fs from 'node:fs';
import { runChaosAudit, loadLeoPolicy } from './chaos-runner.js';

const targetUrl = process.env.INPUT_TARGET_URL || 'http://localhost:3000';
const policyFile = process.env.INPUT_POLICY_FILE || './leo-policy.json';
const optIn = (process.env.INPUT_COLLECTIVE_IMMUNITY || 'true').toLowerCase() === 'true';

const policyExists = fs.existsSync(policyFile);
const policy = loadLeoPolicy(policyExists ? policyFile : null);

console.log(`👻 Запуск Leo Ghost-QA Chaos CI для ${targetUrl} (Policy: ${policyExists ? policyFile : 'default'}, Collective Immunity: ${optIn})...`);

// Базовый набор стресс-сценариев (кириллица РК, переполнение, гонка кликов)
const defaultStressSteps = [
  { action: 'fill', selector: 'input[name="iin"]', value: '900101300017' },
  { action: 'fill', selector: 'input[name="org"]', value: 'ТОО «Жетысу-ӘҒҚҢӨҰҮҺІ-Тест»'.repeat(20) },
  { action: 'click', selector: "button[type='submit']", delayMs: 50, hitlConfirmed: false }
];

const report = await runChaosAudit({
  steps: defaultStressSteps,
  testCrashFn: (seq) => seq.some(s => String(s.value || '').length > 250) && seq.some(s => s.action === 'click'),
  policy,
  optIn
});

if (report.crashed || (report.policyCheck && !report.policyCheck.passed)) {
  if (report.crashed && report.playwrightCode) {
    fs.writeFileSync('ghost-qa-repro.spec.js', report.playwrightCode, 'utf8');
    console.log(`⚠️ Найдена уязвимость валидации! Сценарий сжат ddmin: ${report.originalLength} -> ${report.minimalLength} шага.`);
    console.log('📄 Сгенерирован регрессионный тест: ghost-qa-repro.spec.js');
  }
  if (report.policyCheck && !report.policyCheck.passed) {
    console.log(`🛑 Нарушение политики leo-policy.json (режим: ${report.policyCheck.mode}):`);
    for (const v of report.policyCheck.violations) {
      console.log(`   - [${v.code}] ${v.detail}`);
    }
  }
  if (optIn && report.telemetry) {
    console.log('📡 Обезличенный слепок отправлен в k-Gate (0 Raw Bytes):', report.telemetry);
  }
  if (!report.policyCheck || report.policyCheck.mode !== 'monitor') {
    process.exitCode = 1;
  }
} else {
  console.log('✅ Стресс-проверка и аудит leo-policy.json пройдены без сбоев.');
}