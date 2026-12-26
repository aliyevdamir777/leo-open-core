/**
 * Неломаемая обёртка (Fail-Safe Guard) для защиты от сбоев на грязных данных
 */
export function runUnbreakable(fn, fallbackValue, onFault = null) {
  try {
    const result = fn();
    return { ok: true, value: result, healed: false };
  } catch (err) {
    if (typeof onFault === 'function') {
      try { onFault(err); } catch {}
    }
    return { ok: false, value: fallbackValue, error: err?.message || 'UNKNOWN_FAULT' };
  }
}

/**
 * Проверка утечки: гарантирует, что в строке не осталось ни одного сырого секрета из списка
 */
export function assertZeroLeakage(sanitizedPayload, forbiddenRawList = []) {
  const dump = typeof sanitizedPayload === 'string'
    ? sanitizedPayload
    : JSON.stringify(sanitizedPayload || {});

  for (const raw of forbiddenRawList) {
    if (raw && String(raw).length >= 4 && dump.includes(String(raw))) {
      return { clean: false, leakedSample: '[REDACTED_LEAK_DETECTED]' };
    }
  }
  return { clean: true };
}
