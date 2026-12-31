// Control, zero-width and direction-changing characters are removed from untrusted text.
const HIDDEN = /[\p{Cc}\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\ufff9-\ufffb]|[\u{e0000}-\u{e007f}]/gu;

export function cleanText(value: unknown, max = 256): string {
  if (typeof value !== 'string') return '';
  const text = value.slice(0, max * 4).replace(/[\n\r\t]/g, ' ').replace(HIDDEN, '');
  const chars = [...text];
  return chars.length > max ? `${chars.slice(0, max).join('')}…` : text;
}

/** Keeps scheme and host only. Paths, queries and credentials can hold secrets. */
export function originOf(value: unknown): string | null {
  if (typeof value !== 'string' || value === '' || value.length > 8192) return null;
  try {
    const url = new URL(value);
    return url.hostname ? `${url.protocol}//${url.hostname}` : null;
  } catch {
    return null;
  }
}
