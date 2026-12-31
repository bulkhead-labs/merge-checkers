/**
 * Seeds for a random-step test: the fixed seeds plus any from `MC_WALK_SEEDS`
 * ("A-B" or one number "N"), minus duplicates. It only ever adds: the fixed
 * seeds are always kept, unparseable values add nothing, and no other variable
 * is read. `make pr-ready` passes the seeds derived from the head commit here.
 */
export function withExtraSeeds(fixed: readonly number[]): number[] {
  const { process } = globalThis as { process?: { env: Record<string, string | undefined> } };
  const raw = (process?.env.MC_WALK_SEEDS ?? "").trim();
  const parts = raw.split("-");
  let extra: number[] = [];
  if (parts.length === 1 || parts.length === 2) {
    const numbers = parts.map((part) => (/^\d+$/.test(part) ? Number(part) : NaN));
    const [from, to] = numbers.length === 1 ? [numbers[0]!, numbers[0]!] : numbers;
    if (Number.isSafeInteger(from) && Number.isSafeInteger(to) && from! >= 1 && to! >= from!) {
      extra = Array.from({ length: to! - from! + 1 }, (_, index) => from! + index);
    }
  }
  const fixedSet = new Set(fixed);
  return [...fixed, ...extra.filter((seed) => !fixedSet.has(seed))];
}
