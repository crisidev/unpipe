// JSON that keeps Maps and bigints, tagged as {$map: [...]} and {$big: "…"}:
// what the CLI caches and records (record.ts gzips it) and what the server
// hands the page (the saved machine's baseline). No Node: the page reads it too.

export const toTagged = (value: unknown): string =>
  JSON.stringify(value, (_k, v) => (typeof v === "bigint" ? { $big: v.toString() } : v instanceof Map ? { $map: [...v] } : v));

export const fromTagged = (text: string): any =>
  JSON.parse(text, (_k, v) =>
    v && typeof v === "object" && !Array.isArray(v) ? ("$big" in v ? BigInt(v.$big) : "$map" in v ? new Map(v.$map) : v) : v,
  );
