/** Group display labels, not driver identities or samples. Keep input order. */
export function groupDriverLabels<T extends { name: string }>(
  records: readonly T[],
): { label: string; records: T[] }[] {
  const groups = new Map<string, { label: string; records: T[] }>();
  for (const record of records) {
    const key = record.name.trim().toLowerCase();
    const group = groups.get(key);
    if (group) group.records.push(record);
    else groups.set(key, { label: record.name, records: [record] });
  }
  return [...groups.values()];
}

export const sampleCountLabel = (count: number) =>
  `${count} ${count === 1 ? 'sample' : 'samples'}`;
