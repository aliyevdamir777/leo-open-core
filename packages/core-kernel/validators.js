export function isValidKzIinBin(digits) {
  const clean = String(digits || '').replace(/\D/g, '');
  if (clean.length !== 12 || /^0{12}$/.test(clean)) return false;

  const n = clean.split('').map(Number);
  const w1 = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
  const w2 = [3, 4, 5, 6, 7, 8, 9, 10, 11, 1, 2];

  let control = n.slice(0, 11).reduce((acc, d, i) => acc + d * w1[i], 0) % 11;
  if (control === 10) {
    control = n.slice(0, 11).reduce((acc, d, i) => acc + d * w2[i], 0) % 11;
  }

  return control < 10 && control === n[11];
}

export function isValidKzIban(iban) {
  const clean = String(iban || '').replace(/\s+/g, '').toUpperCase();
  return /^KZ\d{2}[A-Z0-9]{16}$/.test(clean);
}

export function isValidCardNumber(card) {
  const digits = String(card || '').replace(/\D/g, '');
  if (digits.length < 13 || digits.length > 19) return false;

  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let digit = Number(digits[i]);
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}
