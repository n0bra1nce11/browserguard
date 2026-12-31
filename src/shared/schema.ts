// A small strict validator for files that a person imports. It builds clean copies, so
// unknown fields and prototype tricks cannot pass through.
export type Check<T> = (value: unknown, path: string) => T;
export class SchemaError extends Error { constructor(path: string, problem: string) { super(`${path || 'file'}: ${problem}`); this.name = 'SchemaError'; } }

export const str = (max = 1000): Check<string> => (v, p) => { if (typeof v !== 'string' || v.length > max) throw new SchemaError(p, 'expected text'); return v; };
export const num: Check<number> = (v, p) => { if (typeof v !== 'number' || !Number.isFinite(v)) throw new SchemaError(p, 'expected a number'); return v; };
/** A point in time that a date can show. */
export const time: Check<number> = (v, p) => { if (typeof v !== 'number' || !(v >= 0 && v <= 8.64e15)) throw new SchemaError(p, 'expected a time'); return v; };
export const int: Check<number> = (v, p) => { if (!Number.isSafeInteger(v) || (v as number) < 0) throw new SchemaError(p, 'expected a whole number'); return v as number; };
export const bool: Check<boolean> = (v, p) => { if (typeof v !== 'boolean') throw new SchemaError(p, 'expected true or false'); return v; };
export const one = <T extends string>(...options: T[]): Check<T> => (v, p) => { if (!options.includes(v as T)) throw new SchemaError(p, 'unexpected value'); return v as T; };
export const nullable = <T>(check: Check<T>): Check<T | null> => (v, p) => (v === null ? null : check(v, p));
export const list = <T>(check: Check<T>, max: number): Check<T[]> => (v, p) => {
  if (!Array.isArray(v) || v.length > max) throw new SchemaError(p, `expected a list with up to ${max} items`);
  return v.map((item, i) => check(item, `${p}[${i}]`));
};
type Shape = Record<string, Check<unknown>>;
type Out<S extends Shape> = { [K in keyof S]: S[K] extends Check<infer T> ? T : never };
/** `optional` names may be absent. Every other field must be present, and no others may be. */
export const obj = <S extends Shape>(shape: S, optional: readonly string[] = []): Check<Out<S>> => (v, p) => {
  if (typeof v !== 'object' || v === null || Array.isArray(v)) throw new SchemaError(p, 'expected an object');
  for (const key of Object.keys(v)) if (!Object.hasOwn(shape, key)) throw new SchemaError(p, `unknown field "${key.slice(0, 40)}"`);
  const out: Record<string, unknown> = {};
  for (const [key, check] of Object.entries(shape)) {
    if (Object.hasOwn(v, key)) out[key] = check((v as Record<string, unknown>)[key], p ? `${p}.${key}` : key);
    else if (!optional.includes(key)) throw new SchemaError(p, `missing field "${key}"`);
  }
  return out as Out<S>;
};
