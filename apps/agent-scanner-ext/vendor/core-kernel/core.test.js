import test from 'node:test';
import assert from 'node:assert/strict';
import {
  isValidKzIinBin,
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