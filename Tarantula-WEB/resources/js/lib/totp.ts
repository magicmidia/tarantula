const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function generateTotpSecret(): string {
  const bytes = window.crypto.getRandomValues(new Uint8Array(20));
  let bits = 0;
  let value = 0;
  let output = '';
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += alphabet[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) output += alphabet[(value << (5 - bits)) & 31];
  bytes.fill(0);
  return output;
}

export function totpProvisioningUri(username: string, secret: string): string {
  return `otpauth://totp/Tarantula:${encodeURIComponent(username)}?secret=${secret}&issuer=Tarantula&algorithm=SHA1&digits=6&period=30`;
}
