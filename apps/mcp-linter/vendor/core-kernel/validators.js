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