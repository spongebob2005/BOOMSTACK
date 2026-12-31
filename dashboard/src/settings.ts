// Settings come from environment variables; docs/dashboard.md lists them.
export const mongoUrl = (): string => process.env.MONGODB_URL ?? "mongodb://127.0.0.1:27017/boomstack";

export function wholeNumber(name: string, fallback: number, least: number, most: number): number {
  const value = Number(process.env[name] ?? fallback);
  if (!Number.isInteger(value) || value < least || value > most) throw new Error(`${name} must be a whole number from ${least} to ${most}`);
  return value;
}
