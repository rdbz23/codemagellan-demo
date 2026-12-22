/** Risk, warning and info findings from the resolved graph. */
import { cleanText as clean, cmp } from '../safety.js';
import { type SinkCategory } from '../surface.js';
import { NodeInfo } from './flow.js';
import { AgentFinding, DataLeg, END, Exposure, MAX_FINDINGS, RGraph, RNode, RTool, START, State, UNKNOWN } from './model.js';
import { Ctx } from './text.js';
import { interrupts } from './tools.js';
import { bodyText } from './values.js';

export const DANGER: Array<[SinkCategory, string]> = [
  ['command', 'run shell commands'], ['code-eval', 'run arbitrary code'], ['file-write', 'write or delete files'],
  ['sql', 'run SQL built from strings'], ['deserialization', 'load unsafe serialized data'],
];
export const RANK = { risk: 0, warning: 1, info: 2 } as const;

export function buildFindings(S: State, infos: Map<RNode, NodeInfo>, commandNodes: Set<RNode>, platform: boolean): AgentFinding[] {
  const out: AgentFinding[] = [];
  const q = (s: string) => `"${clean(s === START ? 'START' : s === END ? 'END' : s, 60)}"`;
  const add = (severity: AgentFinding['severity'], rule: string, message: string, ctx: Ctx, line: number, who: { tool?: string; agent?: string; files?: string[]; grants?: string[] } = {}) => {
    if (out.length < MAX_FINDINGS * 4) {
      out.push({ rule, severity, message: clean(message, 600), file: ctx.file, line: line + 1,
        ...(who.tool ? { tool: clean(who.tool, 80) } : {}), ...(who.agent ? { agent: clean(who.agent, 80) } : {}), ...(who.files ? { files: who.files, grants: who.grants } : {}) });
    }
  };
  // interrupt_before only pauses a graph that can resume, so it counts with a checkpointer (or on LangGraph Platform).
  const paused = (before: string[], node: string, checkpointer: boolean) => (before.includes(node) || before.includes('*')) && (checkpointer || platform);
  // A review node: every way into the tool node goes through a function that calls interrupt().
  const reviewed = (g: RGraph, node: string) => {
    const into = g.edges.filter((e) => e.to === node || e.to === UNKNOWN);
    return into.length > 0 && into.every((e) => {
      const fn = e.to === node && g.nodes.has(e.from) ? infos.get(g.nodes.get(e.from)!)?.fn : null;
      return !!fn && interrupts(bodyText(fn.ctx, fn.v.start, fn.v.end));
    });
  };
  const approved = (t: Pick<RTool, 'approval' | 'name'>, e: Exposure) => t.approval || (e.kind === 'node' ? paused(e.graph.before, e.node, e.graph.checkpointer) || reviewed(e.graph, e.node)
    : e.kind === 'agent' && (paused(e.agent.before, 'tools', e.agent.checkpointer) || e.agent.hitl.includes(t.name)));

  for (const t of S.tools) {
    // The model only names a tool it is bound to; what runs it is where a person can stop it.
    const run = t.exposures.filter((e) => e.kind !== 'bind');
    t.approved = t.approval || (run.length > 0 && run.every((e) => approved(t, e)));
    const programs = t.programs ?? [];
    const danger = DANGER.filter(([c]) => t.caps.has(c)).map(([c, w]) => (c === 'command' && programs.length ? `run ${programs.map(q).join(', ')} commands` : w));
    const net = t.caps.has('outgoing-request');
    if (t.hidden) add('warning', 'tool-poisoning', `The description of tool ${q(t.name)} contains ${t.hidden}: the model reads it, the user does not.`, t.ctx, t.line, { tool: t.name, files: [t.ctx.file], grants: [t.hidden] });
    const args = (dangerous: boolean) => [...new Set(t.uses.filter((u) => (u.cat === 'outgoing-request') !== dangerous).map((u) => u.arg))];
    const fed = args(true);
    const url = args(false);
    if (!danger.length && !net) continue;
    const what = danger.length ? danger.join(' and ')
      : url.length ? `send network requests to an address it chooses (${url.slice(0, 3).map(q).join(', ')})` : 'make outgoing network requests';
    if (!t.exposures.length) {
      if (danger.length) add('info', 'agent-tool-unused', `Tool ${q(t.name)} can ${what}, but no graph or agent using it was found.`, t.ctx, t.line);
      continue;
    }
    // A server's tools are its purpose: what counts is an argument of the model reaching the dangerous call.
    const server = t.exposures.find((e) => e.kind === 'server');
    if (server && !t.approval && t.uses.length) {
      const commands = t.uses.filter((u) => u.cat === 'command');
      const fixed = commands.every((u) => u.program) ? [...new Set(commands.map((u) => u.program!))] : [];
      const can = DANGER.filter(([c]) => t.uses.some((u) => u.cat === c)).map(([c, w]) => (c === 'command' && fixed.length ? (fixed.includes('a fixed program') ? 'pass arguments to a fixed program' : `run ${fixed.map(q).join(', ')} commands`) : w));
      const grants = [...can, ...fed, ...url].map((w) => clean(`${w}: ${server.label}`, 300));
      const offers = `MCP server ${q(server.label)} offers tool ${q(t.name)}, which lets any connected model`;
      // Beta: on servers it had never seen, the scan told a real danger from a server that limits it too rarely to fail a build.
      add('warning', can.length ? 'mcp-tool-unapproved' : 'mcp-tool-url',
        `${offers} ${can.length ? `${can.join(' and ')}, with ${fed.slice(0, 3).map(q).join(', ')} chosen by the model` : what}; the server does not ask the user first.`,
        t.ctx, t.line, { tool: t.name, files: [...t.files].sort(cmp), grants });
    }
    const inApp = t.exposures.filter((e) => e.kind !== 'server');
    if (!inApp.length) continue;
    const executors = inApp.filter((e) => e.kind !== 'bind');
    const where = (e: Exposure) => (e.kind === 'node' ? `reachable from graph ${q(e.graph.variable)}, node ${q(e.node)}`
      : e.kind === 'agent' ? `reachable from agent ${q(e.agent.variable)}` : `bound to the model in ${q(e.label)}`);
    const pool = executors.length ? executors : inApp;
    const open = pool.filter((e) => !approved(t, e));
    if (open.length) {
      const more = open.length > 1 ? ` and ${open.length - 1} more` : '';
      const step = executors.length ? 'no human approval step (interrupt_before) before it' : 'no human approval step seen';
      const chosen = danger.length && fed.length ? `, with ${fed.slice(0, 3).map(q).join(', ')} chosen by the model` : '';
      add(danger.length ? 'risk' : 'warning', danger.length ? 'agent-tool-unapproved' : 'agent-tool-network',
        `Tool ${q(t.name)} lets the model ${what}${chosen} (${where(open[0])}${more}); ${step}.`, t.ctx, t.line, { tool: t.name, files: [...t.files].sort(cmp),
          grants: open.flatMap((e) => [...danger, ...fed].map((w) => clean(`${w}: ${where(e)}`, 300))) });
    } else {
      add('info', 'agent-tool-approved', `Tool ${q(t.name)} can ${what} (${where(pool[0])}); it is behind a human approval step.`, t.ctx, t.line);
    }
  }

  for (const u of S.unread) {
    const e = u.exposure;
    const names = u.names.filter((name) => !approved({ approval: false, name }, e));
    if (!names.length) continue;
    const who = e.kind === 'node' ? `Graph ${q(e.graph.variable)}, node ${q(e.node)}` : e.kind === 'agent' ? `Agent ${q(e.agent.variable)}` : `The model in ${q((e as { label: string }).label)}`;
    add('warning', 'agent-tool-unread', `${who} can call tools whose code could not be read: ${names.slice(0, 5).map(q).join(', ')}${names.length > 5 ? ` and ${names.length - 5} more` : ''}. What they do was not checked.`,
      u.ctx, u.line, { files: [u.ctx.file], grants: names.map((n) => clean(`${n}: ${who}`, 300)) });
  }

  // Lethal trifecta: one agent can read private data, take in outside content and send data out, with no approval
  // step on the way. Text planted in the outside content can then make it leak the private data.
  const agents = new Map<unknown, { label: string; name: string; ctx: Ctx; line: number; tools: RTool[] }>();
  for (const t of S.tools) {
    if (!t.legs.size) continue;
    for (const e of t.exposures) {
      if (e.kind === 'bind' || e.kind === 'server' || approved(t, e)) continue;
      const owner = e.kind === 'node' ? e.graph : e.agent;
      const a = agents.get(owner) ?? (e.kind === 'node'
        ? { label: `Graph ${q(e.graph.variable)}`, name: e.graph.compiledAs ?? e.graph.variable, ctx: e.graph.ctx, line: e.graph.line, tools: [] }
        : { label: `Agent ${q(e.agent.variable)}`, name: e.agent.variable, ctx: e.agent.ctx, line: e.agent.line, tools: [] });
      if (!a.tools.includes(t)) a.tools.push(t);
      agents.set(owner, a);
    }
  }
  for (const a of agents.values()) {
    const by = (l: DataLeg) => a.tools.filter((t) => t.legs.has(l)).map((t) => t.name);
    if (!by('private').length || !by('untrusted').length || !by('sends').length) continue;
    const cut = (['untrusted', 'private'] as DataLeg[]).reduce((best, l) => (by(l).length < by(best).length ? l : best), 'sends' as DataLeg);
    const list = (l: DataLeg) => by(l).slice(0, 4).map(q).join(', ');
    add('risk', 'agent-lethal-trifecta', `${a.label} can read private data (${list('private')}), take in outside content (${list('untrusted')}) `
      + `and send data out (${list('sends')}) with no human approval step: text planted in the outside content can make it leak the `
      + `private data. Simplest cut: an approval step before ${list(cut)}.`, a.ctx, a.line, { agent: a.name, files: [...new Set(a.tools.flatMap((t) => [...t.files]))].sort(cmp),
        grants: a.tools.flatMap((t) => [...t.legs].map((l) => clean(`${l}: ${t.name}`, 300))) });
  }

  for (const g of S.graphs) {
    const ctx = g.ctx;
    const gq = q(g.variable);
    const nodes = [...g.nodes.values()];
    add('info', 'agent-graph', `Graph ${gq} has ${nodes.length} nodes and ${g.edges.length} edges.`, ctx, g.line);
    if (g.compiled && !platform) {
      if (!g.checkpointer && (g.before.length || g.after.length)) {
        add('warning', 'agent-graph-wiring', `Graph ${gq} sets interrupt_before/after but has no checkpointer; it cannot pause and resume without one.`, ctx, g.compileLine);
      } else if (!g.checkpointer) {
        add('info', 'agent-graph', `Graph ${gq} is compiled without a checkpointer: no memory between runs and no resume after an interrupt.`, ctx, g.compileLine);
      }
    }
    if (g.dynamic || !nodes.length) continue;
    const special = (n: string) => n === START || n === END || n === UNKNOWN;
    const reported = new Set<string>();
    for (const e of g.edges) {
      if (e.command) continue;
      for (const [end, dir] of [[e.from, 'from'], [e.to, 'to']] as const) {
        if (special(end) || g.nodes.has(end) || reported.has(end)) continue;
        reported.add(end);
        add('warning', 'agent-graph-wiring', `Edge ${dir} ${q(end)} in graph ${gq}: no node named ${q(end)} was added.`, ctx, e.line);
      }
    }
    if (!g.edges.some((e) => e.from === START)) add('warning', 'agent-graph-wiring', `Graph ${gq} has no entry point: no edge from START and no set_entry_point.`, ctx, g.line);
    const openTargets = g.edges.some((e) => e.to === UNKNOWN) || nodes.some((n) => commandNodes.has(n));
    for (const n of nodes) {
      if (!openTargets && !g.edges.some((e) => e.to === n.name && e.from !== n.name)) {
        add('warning', 'agent-graph-wiring', `Node ${q(n.name)} in graph ${gq} is never reached: no edge leads to it and it is not an entry point.`, ctx, n.line);
      }
    }
    // Loops made only of plain edges: every edge fires each time, so nothing can stop them.
    const adj = new Map<string, string[]>();
    for (const e of g.edges) if (!e.conditional && g.nodes.has(e.from) && g.nodes.has(e.to)) adj.set(e.from, [...(adj.get(e.from) ?? []), e.to]);
    for (const comp of sccs([...g.nodes.keys()], adj)) {
      if (comp.length < 2 && !(adj.get(comp[0]) ?? []).includes(comp[0])) continue;
      const names = comp.reverse().slice(0, 5).map(q).join(' -> ');
      const first = g.nodes.get(comp[0])!;
      add('warning', 'agent-graph-wiring', `Nodes ${names} in graph ${gq} form a loop with no conditional edge; it never ends on its own (only at the recursion limit).`, ctx, first.line);
    }
  }

  const reachable = S.tools.filter((t) => t.exposures.length).length;
  if (S.tools.length) add('info', 'agent-tools', `${S.tools.length} tools found, ${reachable} reachable by a model.`, S.tools[0].ctx, S.tools[0].line);

  return out.sort((a, b) => RANK[a.severity] - RANK[b.severity] || (cmp(a.file, b.file) || a.line - b.line));
}

/** Strongly connected components (Tarjan); graphs are capped at MAX_NODES so recursion stays shallow. */
export function sccs(nodes: string[], adj: Map<string, string[]>): string[][] {
  let next = 0;
  const index = new Map<string, number>();
  const low = new Map<string, number>();
  const on = new Set<string>();
  const stack: string[] = [];
  const out: string[][] = [];
  const visit = (v: string) => {
    index.set(v, next); low.set(v, next); next++;
    stack.push(v); on.add(v);
    for (const w of adj.get(v) ?? []) {
      if (!index.has(w)) { visit(w); low.set(v, Math.min(low.get(v)!, low.get(w)!)); } else if (on.has(w)) low.set(v, Math.min(low.get(v)!, index.get(w)!));
    }
    if (low.get(v) === index.get(v)) {
      const comp: string[] = [];
      let w: string;
      do { w = stack.pop()!; on.delete(w); comp.push(w); } while (w !== v);
      out.push(comp);
    }
  };
  for (const v of nodes) if (!index.has(v)) visit(v);
  return out;
}
