export const MIN_PASSWORD_LENGTH = 12;
export const MAX_PASSWORD_BYTES = 72;

const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export function isValidEmail(email: string): boolean {
  return EMAIL_PATTERN.test(email.trim());
}

export function passwordCharacterCount(password: string): number {
  return Array.from(password).length;
}

export function validateNewPassword(
  password: string,
): "short_password" | "password_too_long" | null {
  if (passwordCharacterCount(password) < MIN_PASSWORD_LENGTH) {
    return "short_password";
  }
  if (new TextEncoder().encode(password).length > MAX_PASSWORD_BYTES) {
    return "password_too_long";
  }
  return null;
}

export function generateRandomPassword(length = 16): string {
  const effectiveLength = Math.max(length, MIN_PASSWORD_LENGTH);
  const chars = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const bytes = new Uint8Array(effectiveLength);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => chars[b % chars.length]).join("");
}
