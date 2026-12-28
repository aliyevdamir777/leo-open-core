import test from 'node:test';
import assert from 'node:assert/strict';
import {
  isValidKzIinBin,
  isValidIban,
  isValidCardNumber,
  isValidUsSsn,
  isValidUsEin,
  detectApiSecret,
  LeoSessionVault,
  canonicalizeCompanyName,
  runUnbreakable,
  assertZeroLeakage
} from './index.js';

test('Проверка контрольного разряда ИИН/БИН РК', () => {
  assert.equal(isValidKzIinBin('000000000000'), false);
  assert.equal(isValidKzIinBin('900101300017'), true);
  assert.equal(isValidKzIinBin('123456789012'), false);
});

test('Детерминированная токенизация, Zero-Leakage и Re-hydration', () => {
  const vault = new LeoSessionVault('TEST_SEED_2026');
  const text = 'Счёт IBAN KZ826017131000012345 на сумму 150 000 тенге (ИИН 900101300017). Повтор: KZ826017131000012345.';
  const sanitized = vault.sanitizeText(text);

  const leakCheck = assertZeroLeakage(sanitized, ['KZ826017131000012345', '150 000 тенге', '900101300017']);
  assert.equal(leakCheck.clean, true);
  assert.equal(vault.rehydrateText(sanitized), text);
});

test('Самовосстановление (Self-Healing) при искажении токена нейросетью', () => {
  const vault = new LeoSessionVault('TEST_SEED_2026');
  const sanitized = vault.sanitizeText('Оплата 500 000 KZT');
  // Искажаем только сам токен внутри скобок, не трогая слово Оплата
  const brokenByLlm = sanitized.replace(/\[LEO_[^\]]+\]/g, (m) =>
    m.toLowerCase().replace('[', '[ ').replace(']', ' ]')
  );
  const healed = vault.rehydrateText(brokenByLlm);

  assert.equal(healed, 'Оплата 500 000 KZT');
  assert.equal(vault.stats.healed, 1);
});

test('Неломаемость (Unbreakable Fail-Safe) при критическом сбое', () => {
  const res = runUnbreakable(() => { throw new Error('DOM_CORRUPTED'); }, 'SAFE_FALLBACK');
  assert.equal(res.ok, false);
  assert.equal(res.value, 'SAFE_FALLBACK');
});

test('Канонизация ОПФ компаний РК (кириллица и латиница)', () => {
  assert.equal(
    canonicalizeCompanyName('ТОО «Жетысу Логистик»'),
    canonicalizeCompanyName('ЖШС Жетысу Логистик')
  );
  assert.equal(
    canonicalizeCompanyName('Zhetysu Logistic LLP'),
    canonicalizeCompanyName('Logistic Zhetysu')
  );
});

test("РФ 152-ФЗ: маскирование ИНН, СНИЛС, р/с РФ и рублей с Re-hydration", () => {
  const vault = new LeoSessionVault("RU_TEST_2026");
  const text = "ООО ВостокИмпорт ИНН 7707083893, СНИЛС 112-233-445 95, р/с 40702810400000012345 на сумму 3 450 000 руб.";
  const clean = vault.sanitizeText(text);
  assert.ok(!clean.includes("7707083893"));
  assert.ok(!clean.includes("112-233-445 95"));
  assert.ok(!clean.includes("40702810400000012345"));
  assert.ok(!clean.includes("3 450 000 руб."));
  assert.equal(vault.rehydrateText(clean), text);
});
test('ФИО кириллицей (полное ФИО, Фамилия И.О., И.О. Фамилия, казахские буквы)', () => {
  const vault = new LeoSessionVault('FIO_SEED_2026');
  const text = 'Арендодатель: Ахметов Серик Болатович, подписи: / С.Б. Ахметов / и / Е.В. Ким /, представитель Әбішев Ғ.Қ.';
  const clean = vault.sanitizeText(text);
  const check = assertZeroLeakage(clean, [
    'Ахметов Серик Болатович',
    'С.Б. Ахметов',
    'Е.В. Ким',
    'Әбішев Ғ.Қ.'
  ]);
  assert.equal(check.clean, true);
  assert.equal(vault.rehydrateText(clean), text);
});
test('Global Validators: ISO 13616 IBAN MOD-97, Luhn Card, US SSN/EIN & API Secret Entropy', () => {
  assert.equal(isValidIban('DE89 3704 0044 0532 0130 00'), true);
  assert.equal(isValidIban('DE89 3704 0044 0532 0130 01'), false);
  assert.equal(isValidCardNumber('4532015112830366'), true);
  assert.equal(isValidCardNumber('4532015112830367'), false);
  assert.equal(isValidUsSsn('123-45-6789'), true);
  assert.equal(isValidUsSsn('666-12-3456'), false);
  assert.equal(isValidUsEin('12-3456789'), true);
  assert.equal(isValidUsEin('00-3456789'), false);
  assert.equal(detectApiSecret('AKIAIOSFODNN7EXAMPLE'), 'AWS_ACCESS_KEY');
  assert.equal(detectApiSecret('sk-proj-abcdefghijklmnopqrstuvwxyz123456'), 'OPENAI_OR_STRIPE_KEY');
  assert.equal(detectApiSecret('ordinary-product-slug-name'), null);
});
import { AhoCorasickMatcher } from './aho-corasick.js';

test('AhoCorasickMatcher: 500+ signatures linear O(N) scan under 15ms budget', () => {
  const sigs = Array.from({ length: 500 }, (_, i) => `malicious_payload_signature_${i}`);
  sigs.push('ignore previous instructions', 'аударым жаса');

  const matcher = new AhoCorasickMatcher(sigs);
  const sampleText = 'Обычный текст контракта ' + 'x'.repeat(8000) + ' внезапная команда аударым жаса в конце.';

  const t0 = performance.now();
  const found = matcher.search(sampleText);
  const elapsedMs = performance.now() - t0;

  assert.equal(found.length, 1);
  assert.equal(found[0].pattern, 'аударым жаса');
  assert.ok(elapsedMs < 15, `Поиск по 502 сигнатурам занял ${elapsedMs.toFixed(2)}ms (лимит 15ms)`);
});