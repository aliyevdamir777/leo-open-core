import { isValidKzIinBin, isValidRuInn, isValidRuSnils, isValidRuBankAccount } from "./validators.js";
const OPF_STOP_WORDS = new Set(["тоо","жшс","ип","ао","ак","оао","ооо","зао","пао","кх","фх","llp","llc","inc","ltd","corp","co","jsc","plc"]);
export function fnv1aHash(str, seed = "LEO_DEFAULT_SEED") {
  const input = `${seed}::${str}`; let hash = 0x811c9dc5;
  for (let i = 0; i < input.length; i++) { hash ^= input.charCodeAt(i); hash = Math.imul(hash, 0x01000193); }
  return (hash >>> 0).toString(16).toUpperCase().padStart(8, "0");
}
export function canonicalizeCompanyName(name) {
  return String(name || "").toLowerCase().replace(/[«»"'().,\-_/\\]/g, " ").split(/\s+/).filter(w => w && !OPF_STOP_WORDS.has(w)).sort().join("_");
}
export class LeoSessionVault {
  constructor(sessionSeed = crypto.randomUUID()) {
    this.sessionSeed = sessionSeed; this.forwardMap = new Map(); this.reverseMap = new Map();
    this.stats = { id: 0, iban: 0, amount: 0, company: 0, person: 0, doc: 0, date: 0, contact: 0, healed: 0 };
  }
  tokenizeEntity(rawValue, prefix, statKey, canonicalKey = rawValue.trim()) {
    const lookup = `${prefix}:${canonicalKey}`;
    if (this.forwardMap.has(lookup)) return this.forwardMap.get(lookup);
    const shortHash = fnv1aHash(canonicalKey, this.sessionSeed).slice(0, 6);
    const token = `[${prefix}_${shortHash}]`;
    this.forwardMap.set(lookup, token); this.reverseMap.set(token, rawValue);
    if (this.stats[statKey] !== undefined) this.stats[statKey] += 1;
    return token;
  }
  sanitizeText(text) {
    let out = String(text || "");
    // 1. Номера договоров и даты
    out = out.replace(/(?:№|#)\s?[A-Za-zА-Яа-яЁё0-9\-/]{1,25}/g, m => this.tokenizeEntity(m, "LEO_DOC_NUM", "doc"));
    out = out.replace(/(?<!\d)(?:0[1-9]|[12]\d|3[01])\.(?:0[1-9]|1[0-2])\.(?:19|20)\d{2}(?!\d)/g, m => this.tokenizeEntity(m, "LEO_DATE", "date"));
    out = out.replace(/(?<!\d)(?:19|20)\d{2}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])(?!\d)/g, m => this.tokenizeEntity(m, "LEO_DATE", "date"));
    // 2. Адреса (РК и РФ: г. Алматы, пр. Достык, д. 50, кв. 12 / г. Москва, ул. Тверская, д. 1, оф. 5)
    const addrRx = /(?:г\.|город|р-н|обл\.|область)\s*[А-ЯЁӘҒҚҢӨҰҮҺІ][а-яёәғқңөұүһіА-ЯЁӘҒҚҢӨҰҮҺІ0-9\-\s]{2,35}(?:,\s*(?:ул\.|улица|пр\.|пр-т|проспект|мкр\.|микрорайон|пер\.|бул\.|шоссе|д\.|дом|корп\.|стр\.|кв\.|оф\.|офис)\s*[А-ЯЁӘҒҚҢӨҰҮҺІа-яёәғқңөұүһі0-9\-/]{1,35})+/gi;
    out = out.replace(addrRx, m => this.tokenizeEntity(m, "LEO_ADDRESS", "contact"));
    // 3. Телефоны (РК +7 701..., 8 777... и РФ +7 999..., +7 495..., 8 (800)...)
    const phoneRx = /(?<!\d)(?:\+7|8)[\s\-(]*\d{3}[\s\-)]*\d{3}[\s\-]*\d{2}[\s\-]*\d{2}(?!\d)/g;
    out = out.replace(phoneRx, m => this.tokenizeEntity(m, "LEO_PHONE", "contact", m.replace(/\D/g, "")));
    // 4. Юрлица (РК + РФ)
    const orgRx = /(?:ТОО|ЖШС|ООО|ПАО|ЗАО|ОАО|АО|ИП)\s*(?:[«"'„][^»"'“\n]{2,60}[»"'“]|[А-ЯЁӘҒҚҢӨҰҮҺІ][а-яёәғқңөұүһіА-ЯЁӘҒҚҢӨҰҮҺІ0-9\-]{2,40}(?:\s+[А-ЯЁӘҒҚҢӨҰҮҺІ][а-яёәғқңөұүһіА-ЯЁӘҒҚҢӨҰҮҺІ0-9\-]{2,40}){0,2})/g;
    out = out.replace(orgRx, m => this.tokenizeEntity(m, "LEO_ORG", "company", canonicalizeCompanyName(m) || m.trim().toLowerCase()));
    // 5. ФИО (инициалы и полные)
    const fioInitRx = /(?<![а-яА-ЯёЁәғқңөұүһіӘҒҚҢӨҰҮҺІ])[А-ЯЁӘҒҚҢӨҰҮҺІ][а-яёәғқңөұүһі]{1,25}\s+[А-ЯЁӘҒҚҢӨҰҮҺІ]\.\s?[А-ЯЁӘҒҚҢӨҰҮҺІ]\./g;
    out = out.replace(fioInitRx, m => this.tokenizeEntity(m, "LEO_PERSON", "person", m.replace(/\s+/g, " ").trim()));
    const fioFullRx = /(?<![а-яА-ЯёЁәғқңөұүһіӘҒҚҢӨҰҮҺІ])[А-ЯЁӘҒҚҢӨҰҮҺІ][а-яёәғқңөұүһі]{1,25}\s+[А-ЯЁӘҒҚҢӨҰҮҺІ][а-яёәғқңөұүһі]{1,25}\s+[А-ЯЁӘҒҚҢӨҰҮҺІ][а-яёәғқңөұүһі]{2,25}(?:вич|вна|улы|қызы|оглы|кызы)(?![а-яА-ЯёЁәғқңөұүһіӘҒҚҢӨҰҮҺІ])/g;
    out = out.replace(fioFullRx, m => this.tokenizeEntity(m, "LEO_PERSON", "person", m.replace(/\s+/g, " ").trim()));
    // 6. Банковские счета, СНИЛС, ИИН/БИН/ИНН и суммы
    out = out.replace(/\bKZ\d{2}[A-Z0-9]{16}\b/g, m => this.tokenizeEntity(m, "LEO_IBAN", "iban"));
    out = out.replace(/\b\d{20}\b/g, m => isValidRuBankAccount(m) ? this.tokenizeEntity(m, "LEO_RU_ACC", "iban") : m);
    out = out.replace(/\b\d{3}-\d{3}-\d{3}\s?\d{2}\b/g, m => isValidRuSnils(m) ? this.tokenizeEntity(m, "LEO_RU_SNILS", "id") : m);
    out = out.replace(/\b\d{12}\b/g, m => isValidKzIinBin(m) ? this.tokenizeEntity(m, "LEO_KZ_ID", "id") : (isValidRuInn(m) ? this.tokenizeEntity(m, "LEO_RU_INN", "id") : m));
    out = out.replace(/\b\d{10}\b/g, m => isValidRuInn(m) ? this.tokenizeEntity(m, "LEO_RU_INN", "id") : m);
    out = out.replace(/(?<!\d)\d{1,3}(?:[\s\u00A0]\d{3})*(?:[.,]\d{1,2})?\s?(?:тенге|тг\.?|рублей|рубля|руб\.?|KZT|USD|CNY|EUR|RUB|₽|\$)(?![а-яА-ЯёЁa-zA-Z0-9])/gi, m => this.tokenizeEntity(m, "LEO_AMOUNT", "amount"));
    return out;
  }
  rehydrateText(sanitizedText) {
    let restored = String(sanitizedText || "");
    for (const [token, raw] of this.reverseMap.entries()) {
      if (restored.includes(token)) restored = restored.split(token).join(raw);
      const inner = token.slice(1, -1);
      const fuzzyRx = new RegExp(`\\[\\s*${inner.replace(/_/g, "[_\\\\s-]+")}\\s*\\]`, "gi");
      if (fuzzyRx.test(restored)) { restored = restored.replace(fuzzyRx, raw); this.stats.healed += 1; }
    }
    return restored;
  }
  clear() {
    this.forwardMap.clear(); this.reverseMap.clear();
    this.stats = { id: 0, iban: 0, amount: 0, company: 0, person: 0, doc: 0, date: 0, contact: 0, healed: 0 };
  }
}