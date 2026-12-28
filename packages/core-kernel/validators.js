export function isValidKzIinBin(digits) {
  const clean = String(digits || "").replace(/\D/g, "");
  if (clean.length !== 12 || /^0{12}$/.test(clean)) return false;
  const n = clean.split("").map(Number);
  const w1 = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
  const w2 = [3, 4, 5, 6, 7, 8, 9, 10, 11, 1, 2];
  let control = n.slice(0, 11).reduce((acc, d, i) => acc + d * w1[i], 0) % 11;
  if (control === 10) control = n.slice(0, 11).reduce((acc, d, i) => acc + d * w2[i], 0) % 11;
  return control < 10 && control === n[11];
}

export function isValidRuInn(digits) {
  const clean = String(digits || "").replace(/\D/g, "");
  if (/^0+$/.test(clean)) return false;
  const n = clean.split("").map(Number);
  if (clean.length === 10) {
    const w = [2, 4, 10, 3, 5, 9, 4, 6, 8];
    const c = (n.slice(0, 9).reduce((a, d, i) => a + d * w[i], 0) % 11) % 10;
    return c === n[9];
  }
  if (clean.length === 12) {
    const w1 = [7, 2, 4, 10, 3, 5, 9, 4, 6, 8];
    const w2 = [3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8];
    const c1 = (n.slice(0, 10).reduce((a, d, i) => a + d * w1[i], 0) % 11) % 10;
    const c2 = (n.slice(0, 11).reduce((a, d, i) => a + d * w2[i], 0) % 11) % 10;
    return c1 === n[10] && c2 === n[11];
  }
  return false;
}

export function isValidRuSnils(snils) {
  const clean = String(snils || "").replace(/\D/g, "");
  if (clean.length !== 11 || Number(clean.slice(0, 9)) <= 1001998) return false;
  const digits = clean.slice(0, 9).split("").map(Number);
  const check = Number(clean.slice(9, 11));
  let sum = digits.reduce((acc, d, i) => acc + d * (9 - i), 0);
  if (sum > 101) sum = sum % 101;
  if (sum === 100 || sum === 101) sum = 0;
  return sum === check;
}

const IBAN_LENGTHS = {
  AD: 24, AE: 23, AL: 28, AT: 20, AZ: 28, BA: 20, BE: 16, BG: 22, BH: 22, BR: 29,
  BY: 28, CH: 21, CR: 22, CY: 28, CZ: 24, DE: 22, DK: 18, DO: 28, EE: 20, EG: 29,
  ES: 24, FI: 18, FO: 18, FR: 27, GB: 22, GE: 22, GI: 23, GL: 18, GR: 27, GT: 28,
  HR: 21, HU: 28, IE: 22, IL: 23, IQ: 23, IS: 26, IT: 27, JO: 30, KW: 30, KZ: 20,
  LB: 28, LC: 32, LI: 21, LT: 20, LU: 20, LV: 21, MC: 27, MD: 24, ME: 22, MK: 19,
  MR: 27, MT: 31, MU: 30, NL: 18, NO: 15, PK: 24, PL: 28, PS: 29, PT: 25, QA: 29,
  RO: 24, RS: 22, SA: 24, SE: 24, SI: 19, SK: 24, SM: 27, TN: 24, TR: 26, UA: 29,
  VA: 22, VG: 24, XK: 20
};

export function isValidIban(iban) {
  const clean = String(iban || "").replace(/\s+/g, "").toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(clean)) return false;
  const country = clean.slice(0, 2);
  const expectedLen = IBAN_LENGTHS[country];
  if (expectedLen && clean.length !== expectedLen) return false;
  const rearranged = clean.slice(4) + clean.slice(0, 4);
  const numeric = rearranged.replace(/[A-Z]/g, (ch) => String(ch.charCodeAt(0) - 55));
  let remainder = 0;
  for (let i = 0; i < numeric.length; i += 7) {
    remainder = Number(String(remainder) + numeric.slice(i, i + 7)) % 97;
  }
  return remainder === 1;
}

export function isValidKzIban(iban) {
  const clean = String(iban || "").replace(/\s+/g, "").toUpperCase();
  return /^KZ\d{2}[A-Z0-9]{16}$/.test(clean);
}

export function isValidRuBankAccount(acc) {
  const clean = String(acc || "").replace(/\D/g, "");
  return /^(407|408|406|405|301)\d{17}$/.test(clean);
}

export function isValidCardNumber(card) {
  const digits = String(card || "").replace(/\D/g, "");
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0, dbl = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = Number(digits[i]);
    if (dbl) { d *= 2; if (d > 9) d -= 9; }
    sum += d; dbl = !dbl;
  }
  return sum % 10 === 0;
}

export function isValidUsSsn(ssn) {
  const raw = String(ssn || "").trim();
  if (!/^\d{3}-?\d{2}-?\d{4}$/.test(raw)) return false;
  const clean = raw.replace(/\D/g, "");
  const area = Number(clean.slice(0, 3));
  const group = Number(clean.slice(3, 5));
  const serial = Number(clean.slice(5, 9));
  if (area === 0 || area === 666 || area >= 900) return false;
  if (group === 0 || serial === 0) return false;
  return true;
}

const VALID_EIN_PREFIXES = new Set([
  "01","02","03","04","05","06","10","11","12","13","14","15","16","20","21","22","23","24","25","26","27",
  "30","31","32","33","34","35","36","37","38","39","40","41","42","43","44","45","46","47","48",
  "50","51","52","53","54","55","56","57","58","59","60","61","62","63","64","65","66","67","68",
  "71","72","73","74","75","76","77","80","81","82","83","84","85","86","87","88","90","91","92","93","94","95","98","99"
]);

export function isValidUsEin(ein) {
  const raw = String(ein || "").trim();
  if (!/^\d{2}-\d{7}$/.test(raw)) return false;
  return VALID_EIN_PREFIXES.has(raw.slice(0, 2));
}

export function shannonEntropy(str) {
  const s = String(str || "");
  if (!s.length) return 0;
  const freq = new Map();
  for (const ch of s) freq.set(ch, (freq.get(ch) || 0) + 1);
  let entropy = 0;
  for (const count of freq.values()) {
    const p = count / s.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

export function detectApiSecret(token) {
  const s = String(token || "").trim();
  if (s.length < 20) return null;
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(s)) return null;
  if (/[\\/]/.test(s) && !/^eyJ/.test(s)) return null;
  if (/^sk-(proj-|live-|test-)?[A-Za-z0-9_-]{20,}$/.test(s)) return "OPENAI_OR_STRIPE_KEY";
  if (/^AKIA[0-9A-Z]{16}$/.test(s)) return "AWS_ACCESS_KEY";
  if (/^(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}$/.test(s) || /^github_pat_[A-Za-z0-9_]{30,}$/.test(s)) return "GITHUB_TOKEN";
  if (/^xox[baprs]-[0-9A-Za-z-]{20,}$/.test(s)) return "SLACK_TOKEN";
  if (/^eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}$/.test(s)) return "JWT_TOKEN";
  if (/^[A-Za-z0-9+/=_-]{32,}$/.test(s) && shannonEntropy(s) >= 3.8) return "HIGH_ENTROPY_SECRET";
  return null;
}