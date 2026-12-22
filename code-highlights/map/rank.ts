/**
 * PageRank over a directed graph (edge a -> b means "a depends on b", so b gains rank).
 * Deterministic, iteration-capped.
 */
export function pageRank(nodes: string[], edges: Array<[string, string]>, damping = 0.85, iters = 40): Map<string, number> {
  const n = nodes.length;
  const rank = new Map<string, number>();
  if (n === 0) return rank;
  const out = new Map<string, string[]>();
  for (const v of nodes) { rank.set(v, 1 / n); out.set(v, []); }
  for (const [a, b] of edges) if (out.has(a) && rank.has(b) && a !== b) out.get(a)!.push(b);
  for (let it = 0; it < iters; it++) {
    const next = new Map<string, number>();
    for (const v of nodes) next.set(v, (1 - damping) / n);
    let dangling = 0;
    for (const v of nodes) {
      const targets = out.get(v)!;
      const r = rank.get(v)!;
      if (targets.length === 0) { dangling += r; continue; }
      const share = (damping * r) / targets.length;
      for (const t of targets) next.set(t, next.get(t)! + share);
    }
    const d = (damping * dangling) / n;
    for (const v of nodes) next.set(v, next.get(v)! + d);
    rank.clear();
    for (const [k, v] of next) rank.set(k, v);
  }
  // normalise to [0, 1]
  const max = Math.max(...rank.values());
  for (const [k, v] of rank) rank.set(k, max > 0 ? v / max : 0);
  return rank;
}
