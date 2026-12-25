import { isValidKzIinBin, isValidRuInn, isValidRuSnils, isValidRuBankAccount } from "./validators.js";

const OPF_STOP_WORDS = new Set([
  "тоо", "жшс", "ип", "ао", "ак", "оао", "ооо", "зао", "пао", "кх", "фх",
  "llp", "llc", "inc", "ltd", "corp", "co", "jsc", "plc"
]);

export function fnv1aHash(str, seed = "LEO_DEFAULT_SEED") {
  const input = `${seed}::${str}`;
  let hash = 0x811c9dc5;
  for (let i = 0; i < input.length; i++) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193);
  }
  return (hash >>> 0).toString(16).toUpperCase().padStart(8, "0");
}

export function canonicalizeCompanyName(name) {
  return String(name || "")
    .toLowerCase()
    .replace(/[«»"'().,\-_/\\]/g, " ")
    .split(/\s+/)
    .filter((word) => word && !OPF_STOP_WORDS.has(word))
    .sort()
    .join("_");
}

export class LeoSessionVault {
  constructor(sessionSeed = crypto.randomUUID()) {
    this.sessionSeed = sessionSeed;
    this.forwardMap = new Map();
    this.reverseMap = new Map();
    this.stats = { id: 0, iban: 0, amount: 0, company: 0, person: 0, doc: 0, date: 0, healed: 0 };
  }

  tokenizeEntity(rawValue, prefix, statKey, canonicalKey = rawValue.trim()) {
    const lookup = `${prefix}:${canonicalKey}`;
    if (this.forwardMap.has(lookup)) return this.forwardMap.get(lookup);
    const shortHash = fnv1aHash(canonicalKey, this.sessionSeed).slice(0, 6);
    const token = `[${prefix}_${shortHash}]`;
    this.forwardMap.set(lookup, token);
    this.reverseMap.set(token, rawValue);
    if (this.stats[statKey] !== undefined) this.stats[statKey] += 1;
    return token;
  }

  sanitizeText(text) {
    let out = String(text || "");

    // 1. Номера договоров, счетов, инвойсов (№ 142-KZ, № 88-РФ, № 123/26)
    out = out.replace(/(?:№|#)\s?[A-Za-zА-Яа-яЁё0-9\-/]{1,25}/g, (m) =>
      this.tokenizeEntity(m, "LEO_DOC_NUM", "doc")
    );

    // 2. Даты (ДД.ММ.ГГГГ и ГГГГ-ММ-ДД)
    out = out.replace(/(?<!\d)(?:0[1-9]|[12]\d|3[01])\.(?:0[1-9]|1[0-2])\.(?:19|20)\d{2}(?!\d)/g, (m) =>
      this.tokenizeEntity(m, "LEO_DATE", "date")
    );
    out = out.replace(/(?<!\d)(?:19|20)\d{2}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])(?!\d)/g, (m) =>
      this.tokenizeEntity(m, "LEO_DATE", "date")
    );

    // 3. Названия компаний с ОПФ (РК, РФ, Мир)
    const orgRx = /(?:ТОО|ЖШС|ООО|ПАО|ЗАО|ОАО|АО|ИП)\s*(?:[«"'„][^»"'“\n]{2,60}[»"'“]|[А-ЯЁӘҒҚҢӨҰҮҺІ][а-яёәғқңөұүһіА-ЯЁӘҒҚҢӨҰҮҺІ0-9\-]{2,40}(?:\s+[А-ЯЁӘҒҚҢӨҰҮҺІ][а-яёәғқңөұүһіА-ЯЁӘҒҚҢӨҰҮҺІ0-9\-]{2,40}){0,2})/g;
    out = out.replace(orgRx, (m) => {
      const canon = canonicalizeCompanyName(m) || m.trim().toLowerCase();
      return this.tokenizeEntity(m, "LEO_ORG", "company", canon);
    });

    // 4. ФИО с инициалами (Иванов И.И., Сериков А.Б.) и полные ФИО (без \b для кириллицы!)
    const fioInitRx = /(?<![а-яА-ЯёЁәғқңөұүһіӘҒҚҢӨҰҮҺІ])[А-ЯЁӘҒҚҢӨҰҮҺІ][а-яёәғқңөұүһі]{1,25}\s+[А-ЯЁӘҒҚҢӨҰҮҺІ]\.\s?[А-ЯЁӘҒҚҢӨҰҮҺІ]\./g;
    out = out.replace(fioInitRx, (m) => this.tokenizeEntity(m, "LEO_PERSON", "person", m.replace(/\s+/g, " ").trim()));

    const fioFullRx = /(?<![а-яА-ЯёЁәғқңөұүһіӘҒҚҢӨҰҮҺІ])[А-ЯЁӘҒҚҢӨҰҮҺІ][а-яёәғқңөұүһі]{1,25}\s+[А-ЯЁӘҒҚҢӨҰҮҺІ][а-яёәғқңөұүһі]{1,25}\s+[А-ЯЁӘҒҚҢӨҰҮҺІ][а-яёәғқңөұүһі]{2,25}(?:вич|вна|улы|қызы|оглы|кызы)(?![а-яА-ЯёЁәғқңөұүһіӘҒҚҢӨҰҮҺІ])/g;
    out = out.replace(fioFullRx, (m) => this.tokenizeEntity(m, "LEO_PERSON", "person", m.replace(/\s+/g, " ").trim()));

    // 5. Банковские счета: IBAN РК и 20-значные р/с РФ
    out = out.replace(/\bKZ\d{2}[A-Z0-9]{16}\b/g, (m) => this.tokenizeEntity(m, "LEO_IBAN", "iban"));
    out = out.replace(/\b\d{20}\b/g, (m) => isValidRuBankAccount(m) ? this.tokenizeEntity(m, "LEO_RU_ACC", "iban") : m);

    // 6. СНИЛС РФ (XXX-XXX-XXX YY)
    out = out.replace(/\b\d{3}-\d{3}-\d{3}\s?\d{2}\b/g, (m) => isValidRuSnils(m) ? this.tokenizeEntity(m, "LEO_RU_SNILS", "id") : m);

    // 7. ИИН/БИН РК (12 цифр) и ИНН РФ (10 или 12 цифр)
    out = out.replace(/\b\d{12}\b/g, (m) => {
      if (isValidKzIinBin(m)) return this.tokenizeEntity(m, "LEO_KZ_ID", "id");
      if (isValidRuInn(m)) return this.tokenizeEntity(m, "LEO_RU_INN", "id");
      return m;
    });
    out = out.replace(/\b\d{10}\b/g, (m) => isValidRuInn(m) ? this.tokenizeEntity(m, "LEO_RU_INN", "id") : m);

    // 8. Денежные суммы (РК, РФ, Мир)
    out = out.replace(
      /(?<!\d)\d{1,3}(?:[\s\u00A0]\d{3})*(?:[.,]\d{1,2})?\s?(?:тенге|тг\.?|рублей|рубля|руб\.?|KZT|USD|CNY|EUR|RUB|₽|\$)(?![а-яА-ЯёЁa-zA-Z0-9])/gi,
      (m) => this.tokenizeEntity(m, "LEO_AMOUNT", "amount")
    );

    return out;
  }

  rehydrateText(sanitizedText) {
    let restored = String(sanitizedText || "");
    for (const [token, raw] of this.reverseMap.entries()) {
      if (restored.includes(token)) restored = restored.split(token).join(raw);
      const inner = token.slice(1, -1);
      const fuzzyRx = new RegExp(`\\[\\s*${inner.replace(/_/g, "[_\\\\s-]+")}\\s*\\]`, "gi");
      if (fuzzyRx.test(restored)) {
        restored = restored.replace(fuzzyRx, raw);
        this.stats.healed += 1;
      }
    }
    return restored;
  }

  clear() {
    this.forwardMap.clear();
    this.reverseMap.clear();
    this.stats = { id: 0, iban: 0, amount: 0, company: 0, person: 0, doc: 0, date: 0, healed: 0 };
  }
}