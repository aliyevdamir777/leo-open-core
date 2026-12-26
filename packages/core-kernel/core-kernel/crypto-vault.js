import { isValidKzIinBin, isValidRuInn, isValidRuSnils, isValidRuBankAccount, isValidKzIban, isValidCardNumber } from "./validators.js";

const OPF_STOP_WORDS = new Set(["тоо","жшс","ип","ао","ак","оао","ооо","зао","пао","кх","llp","ltd","inc","corp","co","jsc","plc"]);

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
    .filter(w => w && !OPF_STOP_WORDS.has(w))
    .sort()
    .join("_");
}

export class LeoSessionVault {
  constructor(sessionSeed = crypto.randomUUID()) {
    this.sessionSeed = sessionSeed;
    this.forwardMap = new Map();
    this.reverseMap = new Map();
    this.stats = { id: 0, iban: 0, amount: 0, company: 0, person: 0, doc: 0, contact: 0, total: 0 };
  }

  tokenizeEntity(rawValue, prefix, statKey, canonicalKey = rawValue.trim()) {
    const lookup = `${prefix}:${canonicalKey}`;
    if (this.forwardMap.has(lookup)) return this.forwardMap.get(lookup);
    const shortHash = fnv1aHash(canonicalKey, this.sessionSeed).slice(0, 6);
    const token = `[${prefix}_${shortHash}]`;
    this.forwardMap.set(lookup, token);
    this.reverseMap.set(token, rawValue);
    if (this.stats[statKey] !== undefined) this.stats[statKey] += 1;
    this.stats.total += 1;
    return token;
  }

  sanitizeText(text) {
    let out = String(text || "").replace(/[\u200B-\u200F\u202A-\u202E\uFEFF]/g, "");

    // 1. Номера договоров и удостоверений (даты оставляем открытыми для анализа сроков в LLM)
    out = out.replace(/(?:№|#)\s*[A-Za-zА-Яа-яЁё0-9\-/]{1,25}/g, m => this.tokenizeEntity(m, "LEO_DOC_NUM", "doc"));

    // 2. Адреса (РК и РФ, включая многословные названия улиц/проспектов)
    const addrRx = /(?<!\d{4}\s)(?<![а-яёәғқңөұүһіА-ЯЁӘҒҚҢӨҰҮҺІ])(?:г\.|город|р-н|обл\.|область)\s*[А-ЯЁӘҒҚҢӨҰҮҺІ][а-яёәғқңөұүһіА-ЯЁӘҒҚҢӨҰҮҺІ0-9\-]{1,35}|(?<![а-яёәғқңөұүһіА-ЯЁӘҒҚҢӨҰҮҺІ])(?:ул\.|улица|пр\.|пр-т|проспект|мкр\.|микрорайон|пер\.|бул\.|шоссе)\s*[А-ЯЁӘҒҚҢӨҰҮҺІ0-9][а-яёәғқңөұүһіА-ЯЁӘҒҚҢӨҰҮҺІ0-9\-\s]{1,45}?(?=[,.\n]|$)|(?<![а-яёәғқңөұүһіА-ЯЁӘҒҚҢӨҰҮҺІ])(?:д\.|дом|корп\.|стр\.|кв\.|оф\.)\s*\d+[а-яА-Яa-zA-Z0-9\-/]*/gi;
    out = out.replace(addrRx, m => this.tokenizeEntity(m, "LEO_ADDRESS", "contact"));

    // 3. Телефоны (РК + РФ)
    const phoneRx = /(?<!\d)(?:\+7|8)[\s\-]*\(?\d{3}\)?[\s\-]*\d{3}[\s\-]*\d{2}[\s\-]*\d{2}(?!\d)/g;
    out = out.replace(phoneRx, m => this.tokenizeEntity(m, "LEO_PHONE", "contact", m.replace(/\D/g, "")));

    // 4. Юрлица (РК + РФ)
    const orgRx = /(?:ТОО|ЖШС|ООО|ПАО|ЗАО|ОАО|АО|ИП)\s*(?:[«"„][^»"“\n]{2,60}[»"“]|[А-ЯЁӘҒҚҢӨҰҮҺІ][а-яёәғқңөұүһіА-ЯЁӘҒҚҢӨҰҮҺІ0-9\-]{2,40}(?:\s+[А-ЯЁӘҒҚҢӨҰҮҺІ][а-яёәғқңөұүһіА-ЯЁӘҒҚҢӨҰҮҺІ0-9\-]{2,40}){0,2})/g;
    out = out.replace(orgRx, m => this.tokenizeEntity(m, "LEO_ORG", "company", canonicalizeCompanyName(m) || m));

    // 5. ФИО кириллицей (Фамилия Имя Отчество и Фамилия И.О.)
    const fioFullRx = /(?<![а-яёәғқңөұүһіА-ЯЁӘҒҚҢӨҰҮҺІ])[А-ЯЁӘҒҚҢӨҰҮҺІ][а-яёәғқңөұүһі]{2,25}\s+[А-ЯЁӘҒҚҢӨҰҮҺІ][а-яёәғқңөұүһі]{2,25}\s+[А-ЯЁӘҒҚҢӨҰҮҺІ][а-яёәғқңөұүһі]{3,28}(?:вич|вна|улы|қызы|оглы|кызы)(?![а-яёәғқңөұүһіА-ЯЁӘҒҚҢӨҰҮҺІ])/g;
    out = out.replace(fioFullRx, m => this.tokenizeEntity(m, "LEO_PERSON", "person"));
    const fioShortRx = /(?<![а-яёәғқңөұүһіА-ЯЁӘҒҚҢӨҰҮҺІ])[А-ЯЁӘҒҚҢӨҰҮҺІ][а-яёәғқңөұүһі]{2,25}\s+[А-ЯЁӘҒҚҢӨҰҮҺІ]\.\s*[А-ЯЁӘҒҚҢӨҰҮҺІ]\./g;
    out = out.replace(fioShortRx, m => this.tokenizeEntity(m, "LEO_PERSON", "person"));
    const fioInitialsFirstRx = /(?<![а-яёәғқңөұүһіА-ЯЁӘҒҚҢӨҰҮҺІ])[А-ЯЁӘҒҚҢӨҰҮҺІ]\.\s*[А-ЯЁӘҒҚҢӨҰҮҺІ]\.\s*[А-ЯЁӘҒҚҢӨҰҮҺІ][а-яёәғқңөұүһі]{2,25}(?![а-яёәғқңөұүһіА-ЯЁӘҒҚҢӨҰҮҺІ])/g;
    out = out.replace(fioInitialsFirstRx, m => this.tokenizeEntity(m, "LEO_PERSON", "person"));

    // 6. Контекстная страховка для ИИН/БИН/ИНН с явной меткой (даже если контрольная цифра тестовая)
    out = out.replace(/(ИИН|БИН|ИНН)\s*[:№\-]?\s*(\d{10,12})\b/gi, (m, label, num) => `${label} ${this.tokenizeEntity(num, "LEO_TAX_ID", "id")}`);

    // 7. Банковские счета, СНИЛС, ИИН/БИН/ИНН без метки (по контрольной сумме) и суммы
    out = out.replace(/\bKZ\d{2}(?:[\s\-]?[A-Z0-9]{4}){4}\b/g, m => isValidKzIban(m) ? this.tokenizeEntity(m, "LEO_IBAN", "iban", m.replace(/\s+/g, "")) : m);
    out = out.replace(/\b(?:\d{4}[\s\-]?){3}\d{4}\b/g, m => isValidCardNumber(m) ? this.tokenizeEntity(m, "LEO_CARD", "iban", m.replace(/\D/g, "")) : m);
    out = out.replace(/\b\d{20}\b/g, m => isValidRuBankAccount(m) ? this.tokenizeEntity(m, "LEO_BANK_ACC", "iban") : m);
    out = out.replace(/\b\d{3}-\d{3}-\d{3}[\s-]\d{2}\b/g, m => isValidRuSnils(m) ? this.tokenizeEntity(m, "LEO_SNILS", "id") : m);
    out = out.replace(/\b\d{12}\b/g, m => isValidKzIinBin(m) ? this.tokenizeEntity(m, "LEO_KZ_ID", "id") : (isValidRuInn(m) ? this.tokenizeEntity(m, "LEO_RU_INN", "id") : m));
    out = out.replace(/\b\d{10}\b/g, m => isValidRuInn(m) ? this.tokenizeEntity(m, "LEO_RU_INN", "id") : m);
    out = out.replace(/(?<!\d)\d{1,3}(?:[\s\u00A0]\d{3})*(?:[.,]\d{1,2})?\s?(?:тенге|тг\.?|KZT|руб\.?|RUB|USD|CNY|EUR|\$|€|₽)(?![a-zA-Zа-яА-ЯёЁ0-9])/gi, m => this.tokenizeEntity(m, "LEO_AMOUNT", "amount"));

    // 8. Дата рождения только при наличии явной метки (152-ФЗ / РК № 94-V)
    out = out.replace(/((?:дата\s+рождения|д\.?\s*р\.?|г\.?\s*р\.?|туған\s+күні)\s*[:\-]?\s*)((?:\d{1,2}[./\-]\d{1,2}[./\-]\d{2,4}|[«"]?\d{1,2}[»"]?\s+[а-яёәғқңөұүһі]+\s+\d{4})(?:\s*г\.?)?)/gi, (m, label, dt) => `${label}${this.tokenizeEntity(dt, "LEO_BIRTH_DATE", "id")}`);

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
        this.stats.healed = (this.stats.healed || 0) + 1;
      }
    }
    return restored;
  }

  clear() {
    this.forwardMap.clear();
    this.reverseMap.clear();
    this.stats = { id: 0, iban: 0, amount: 0, company: 0, person: 0, doc: 0, contact: 0, total: 0 };
  }
}