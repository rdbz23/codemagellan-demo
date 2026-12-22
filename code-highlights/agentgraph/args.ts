/** Follows the arguments a model chooses to the calls where they matter, through helpers, files and modules. */
import { moduleName } from '../project.js';
import { type SinkCategory } from '../surface.js';
import { type Expr, type Func, type Stmt, dotted, unitOf } from './syntax.js';
import type { Ctx } from './text.js';
import { INTERPRETER } from './tools.js';
import { closest, hasWord } from './values.js';

/** An argument that decides what a dangerous call or a request does; `program` when the command itself is fixed in the code. */
export interface Use { arg: string; cat: SinkCategory; program?: string }
/** What a value is for: a file name tames a path, a fixed host tames an address, neither tames a command. */
type Goal = 'any' | 'path' | 'host';
const GOALS: Goal[] = ['any', 'path', 'host'];
const goalOf = (cat: SinkCategory): Goal => (cat === 'file-write' ? 'path' : cat === 'outgoing-request' ? 'host' : 'any');
type PerGoal = Record<Goal, Set<string>>;
const perGoal = (): PerGoal => ({ any: new Set(), path: new Set(), host: new Set() });
/** A function in terms of its own parameters: what they decide, which reach the result, which it refuses when unsuitable. */
interface Summary { uses: Use[]; returns: PerGoal; /** By position or key, when it returns a tuple or an object. */ parts: Map<string, PerGoal>; refuses: PerGoal; tests: PerGoal }
interface Place { f: Func; ctx: Ctx }
type Call = Extract<Expr, { k: 'call' }>;

/** Parameters the framework fills in, numbers, or a choice among values written in the signature. */
const NOT_FREE = /^:\s*(?:Optional\[)?(?:int|float|bool|number|boolean)\b|^:\s*(?:\w+\.)?(?:Context|RunnableConfig|ToolRuntime|InjectedState|RequestHandlerExtra)\b|\bInjected|\bLiteral\[|^:\s*["'][^"']*["'](?:\s*\||\s*$)/;
const FIXED = 'a fixed program';
const MAX_DEPTH = 8;

const PY_RUN = /^subprocess\.(?:run|Popen|call|check_call|check_output)$|^asyncio\.create_subprocess_exec$|^asyncio\.subprocess\.create_subprocess_exec$/;
const PY_SHELL = /^os\.(?:system|popen)$|^subprocess\.get(?:status)?output$|^(?:asyncio\.)?create_subprocess_shell$/;
const JS_RUN = /^child_process\.(?:spawn|spawnSync|execFile|execFileSync|fork)$|^execa(?:\.execa)?$/;
const JS_SHELL = /^child_process\.(?:exec|execSync)$|^execa\.execaCommand$/;
const PY_EVAL = /^(?:eval|exec)$|(?:PythonREPL|repl)\.run$/;
const JS_EVAL = /^(?:eval|Function|vm\.run\w+|vm\.Script)$/;
const UNPICKLE = /^(?:c?pickle|dill|marshal|joblib)\.loads?$|^yaml\.(?:unsafe_load|unsafe_load_all)$/;
const PY_WRITES = /^(?:os\.(?:remove|unlink|rmdir|removedirs|rename|replace)|shutil\.(?:copy\w*|move|rmtree))$/;
const JS_WRITES = /^fs(?:\.promises)?\.(?:writeFile|appendFile|rm|unlink|rmdir|copyFile|rename)(?:Sync)?$|^fs\.createWriteStream$/;
const PATH_WRITES = /^(?:write_text|write_bytes|unlink|rmdir)$/;
const REQUESTS = /^(?:requests|httpx|axios)\.(?:get|post|put|patch|delete|head|options|request|stream)$|^axios$|^(?:urllib\.request\.)?urlopen$|^https?\.(?:get|request)$|^fetch$|^node-fetch$|^undici\.(?:fetch|request)$/;
const VERB = /^(?:get|post|put|patch|delete|head|request|stream|goto)$/;
const HTTP_CLIENT = /^(?:httpx\.(?:Async)?Client|requests\.Session|requests\.session|aiohttp\.ClientSession|axios\.create|got\.extend)$/;
const DATABASE = /(?:^|\.|_)(?:db|database|conn|connection|pool|cursor|cur|session|engine|prisma|sql)$/i;
/** Results that no longer let the model choose: numbers, hashes, plain file names, encoded parts. */
const TAMES: Record<Goal, RegExp> = {
  any: /(?:^|\.)(?:int|float|bool|len|Number|parseInt|parseFloat|Boolean|isinstance|quote_identifier|shlex\.quote|hexdigest|uuid4|uuid5|randomUUID)$/,
  path: /(?:^|\.)(?:basename|secure_filename|sha\d+|md5|hash|createHash|digest|safe_filename|read_text|read|readFile|readFileSync|load|loads|parse|stringify|dumps)$/,
  host: /(?:^|\.)(?:quote|quote_plus|urlencode|encodeURIComponent|dumps|stringify)$/,
};

/** Library calls whose result is still what the caller gave: text, list and path helpers. */
const PASSES = new RegExp(`(?:^|\\.)(?:${['str', 'String', 'list', 'tuple', 'dict', 'set', 'sorted', 'reversed', 'Array\\.from', 'format', 'join', 'strip', 'lstrip', 'rstrip', 'trim\\w*',
  'lower', 'upper', 'toLowerCase', 'toUpperCase', 'toString', 'replace', 'replaceAll', 'removeprefix', 'removesuffix', 'split', 'splitlines', 'slice', 'substring', 'concat', 'filter', 'map', 'flat\\w*',
  'items', 'values', 'keys', 'copy', 'encode', 'decode', 'dedent', 'model_dump', 'text', 'Path', 'PurePath', 'joinpath', 'resolve', 'absolute', 'expanduser', 'expandvars', 'abspath', 'realpath', 'normpath',
  'normalize', 'with_suffix', 'with_name', 'fspath', 'fileURLToPath', 'dirname', 'cast'].join('|')})$`);

export function argumentUses(all: Ctx[]): (ctx: Ctx, line: number, self?: string) => Use[] {
  const modules = new Map<string, Ctx[]>();
  for (const c of all) modules.set(moduleName(c.path), [...(modules.get(moduleName(c.path)) ?? []), c]);
  const byName = new Map<Ctx, Map<string, Func>>();
  const own = (ctx: Ctx, name: string, cls?: string | null): Func | undefined => {
    let map = byName.get(ctx);
    if (!map) {
      byName.set(ctx, map = new Map());
      for (const f of unitOf(ctx).funcs) { map.set(`${f.cls ?? ''}.${f.name}`, f); if (f.cls && !map.has(`*.${f.name}`)) map.set(`*.${f.name}`, f); }
    }
    return cls === undefined ? map.get(`.${name}`) : map.get(`${cls ?? ''}.${name}`) ?? map.get(`*.${name}`);
  };
  /** The repo function a dotted name refers to from `ctx`. */
  const resolve = (ctx: Ctx, name: string, cls: string | null): Place | null => {
    const parts = name.split('.');
    const last = parts.pop()!;
    if (parts.length === 1 && /^(?:self|this|cls)$/.test(parts[0])) { const f = own(ctx, last, cls); return f ? { f, ctx } : null; }
    if (!parts.length) { const f = own(ctx, last); if (f) return { f, ctx }; }
    const full = unitOf(ctx).aliases.get(parts[0] ?? last);
    if (!full) return null;
    const path = [...full.split(/[./\\]+/).filter((x) => x && !/^[jt]sx?$|^mjs$/.test(x)), ...(parts.length ? [...parts.slice(1), last] : [])];
    const fn = path.pop()!;
    const from = path.pop() ?? '';
    const at = closest(ctx, (modules.get(from) ?? []).filter((c) => c.py === ctx.py && own(c, fn)), (c) => c)
      // `from pkg import f`, re-exported by pkg/__init__.py or index.ts
      ?? (hasWord(ctx.imports, fn) ? closest(ctx, all.filter((c) => c !== ctx && c.py === ctx.py && c.fns.has(fn) && own(c, fn)), (c) => c) : null);
    return at ? { f: own(at, fn)!, ctx: at } : null;
  };
  /** The library name of a call: `run(` after `from subprocess import run` is `subprocess.run`. */
  const library = (ctx: Ctx, name: string): string => {
    const [head, ...rest] = name.split('.');
    return [unitOf(ctx).aliases.get(head) ?? head, ...rest].join('.');
  };

  const done = new Map<Func, Summary>();
  const summary = ({ f, ctx }: Place, depth: number): Summary => {
    const known = done.get(f);
    if (known) return known;
    const empty: Summary = { uses: [], returns: perGoal(), parts: new Map(), refuses: perGoal(), tests: perGoal() };
    done.set(f, empty); // a call back into itself adds nothing
    if (depth > MAX_DEPTH || (ctx.budget -= 200 + f.body.length * 40) < 0) return empty;
    const s = analyse(f, ctx, depth);
    done.set(f, s);
    return s;
  };

  function analyse(f: Func, ctx: Ctx, depth: number): Summary {
    const env: Record<Goal, Map<string, Set<string>>> = { any: new Map(), path: new Map(), host: new Map() };
    /** The expression a name was last given, to read a command list or a client built earlier. */
    const given = new Map<string, Expr>();
    const uses = new Map<string, Use>();
    const parts = new Map<string, PerGoal>();
    const returns = perGoal(), refuses = perGoal(), tests = perGoal();
    const fields = (type: string) => { const c = /^:\s*(?:Optional\[)?(\w+)/.exec(type)?.[1]; return c ? unitOf(ctx).fields.get(c) : undefined; };
    const whole = new Map(f.params.filter((p) => !p.key).map((p) => [p.name, p]));
    for (const p of f.params) if (!NOT_FREE.test(p.type)) for (const g of GOALS) env[g].set(p.name, new Set([p.name]));
    /** Origins checked so far, for the rest of the function or for one block. */
    const checked = perGoal();
    let blocks: Array<{ end: number; set: PerGoal }> = [];
    const live = (g: Goal, o: Iterable<string>) => [...o].filter((x) => {
      const root = x.split('.')[0];
      return ![checked, ...blocks.map((b) => b.set)].some((c) => c[g].has(x) || c[g].has(root));
    });

    const callee = (e: Call) => dotted(e.f) ?? (e.f.k === 'member' ? `?.${e.f.p}` : '');
    const place = (e: Call): Place | null => { const n = dotted(e.f); return n ? resolve(ctx, n, f.cls) : null; };
    /** The caller's expression for a callee's origin `param` or `param.field`. */
    const passed = (e: Call, target: Func, origin: string): Expr | null => {
      const [name, field] = origin.split('.');
      const p = target.params.find((x) => x.name === name);
      if (!p) return null;
      let v = e.a.find((x) => x.name === name)?.e ?? e.a.filter((x) => !x.name)[p.slot]?.e ?? null;
      if (v?.k === 'spread') return v.e;
      if (v?.k === 'name' && given.get(v.n)?.k === 'dict') v = given.get(v.n)!;
      const key = p.key ?? field;
      if (!v || !key) return v?.k === 'dict' ? null : v;
      if (v.k === 'dict') return v.e.find(([k]) => k === key)?.[1] ?? null;
      return { k: 'member', o: v, p: key };
    };

    /** The arguments a value comes from, as far as they matter for `goal`. */
    const from = (e: Expr, goal: Goal): string[] => {
      switch (e.k) {
        case 'name': return live(goal, env[goal].get(e.n) ?? []);
        case 'member': {
          const n = dotted(e);
          const known = n ? env[goal].get(n) : undefined;
          if (known) return live(goal, known);
          if (e.o.k === 'name' && whole.has(e.o.n) && env[goal].has(e.o.n)) {
            const type = fields(whole.get(e.o.n)!.type)?.get(e.p);
            return type && NOT_FREE.test(type) ? [] : live(goal, [`${e.o.n}.${e.p}`]);
          }
          if (goal === 'path' && /^(?:name|stem|suffix)$/.test(e.p)) return []; // Path(x).name
          return from(e.o, goal);
        }
        case 'index': return from(e.o, goal); // a table read with the argument as key
        case 'join': {
          if (goal !== 'host') return e.i.flatMap((x) => from(x, goal));
          let i = 0;
          const first = e.i[0];
          if (first?.k === 'lit') { const rest = first.v.replace(/^\s*(?:https?|wss?):\/\//i, ''); if (rest) return []; i = 1; }
          const next = e.i[i + 1];
          return e.i[i] && !(next?.k === 'lit' && /^\.\w/.test(next.v)) ? from(e.i[i], goal) : [];
        }
        case 'call': {
          const name = callee(e);
          if (TAMES.any.test(name) || TAMES[goal].test(name) || (goal === 'path' && cleans(e))) return [];
          const method = e.f.k === 'member' ? e.f.p : '';
          if (method === 'get' && e.f.k === 'member') return [...from(e.f.o, goal), ...(e.a[1] ? from(e.a[1].e, goal) : [])]; // the key only picks an entry
          const each = e.a[0]?.e;
          if (/^(?:map|flatMap)$/.test(method) && each?.k === 'fn' && !each.f.body.some((s) => s.s === 'return' && mentions(s.e, each.f.params.map((p) => p.name)))) return [];
          const at = place(e);
          if (at) return [...summary(at, depth + 1).returns[goal]].flatMap((o) => { const v = passed(e, at.f, o); return v ? from(v, goal) : []; });
          if (goal === 'host') { const base = e.a[0]?.e; return base && /(?:^|\.)(?:URL|str|urljoin|strip|AnyUrl)$/.test(name) ? from(e.f.k === 'member' && name.endsWith('strip') ? e.f.o : base, goal) : e.f.k === 'member' ? from(e.f.o, goal) : []; }
          return PASSES.test(name) ? [...(e.f.k === 'member' ? from(e.f.o, goal) : []), ...e.a.flatMap((x) => from(x.e, goal))] : []; // unknown code: no claim
        }
        case 'list': case 'any': return e.i.flatMap((x) => from(x, goal));
        case 'dict': return e.e.flatMap(([, x]) => from(x, goal));
        case 'spread': return from(e.e, goal);
        case 'fn': return [];
        default: return []; // literals, comparisons, negations
      }
    };
    /** `x.replace(/[^a-z]/g, "")`, `re.sub(r"[^\w]", "", x)`. */
    const cleans = (e: Call) => /(?:^|\.)(?:replace|replaceAll|sub)$/.test(callee(e)) && e.a.some((x) => (x.e.k === 'regex' && /^\/\[\^|[\\/]/.test(x.e.v.slice(1)) && x.e.v.includes('[')) || (x.e.k === 'lit' && /^\[\^/.test(x.e.v)));

    /** What a condition checks about its arguments, whichever way it is written. */
    const inspect = (e: Expr, into: PerGoal): void => {
      const mark = (x: Expr, ...goals: Goal[]) => { for (const g of goals) for (const o of env[g].size ? raw(x, g) : []) into[g].add(o); };
      if (e.k === 'not') return inspect(e.e, into);
      if (e.k === 'any') return e.i.forEach((x) => inspect(x, into));
      if (e.k === 'compare') {
        if (/^(?:not )?in$/.test(e.op)) { if (e.l.k === 'lit') mark(e.r, 'path'); else mark(e.l, ...GOALS); return; } // "/" in name; x in ALLOWED
        if (e.r.k === 'lit' && !e.r.v && !/^\d/.test(e.r.v)) { inspect(e.l, into); return; }
        if (/^[!=]==?$/.test(e.op)) { mark(e.l, ...(e.r.k === 'lit' ? GOALS : ['path', 'host'] as Goal[])); if (e.r.k !== 'lit') mark(e.r, 'path', 'host'); return; }
        inspect(e.l, into); inspect(e.r, into);
        return;
      }
      if (e.k !== 'call') return;
      const name = callee(e), on = e.f.k === 'member' ? e.f.o : null, arg = e.a[0]?.e;
      const last = name.split('.').pop()!;
      if (/^(?:includes|has)$/.test(last) && on && arg) { if (arg.k === 'lit') mark(on, 'path'); else mark(arg, ...GOALS); return; }
      if (last === 'test' && on?.k === 'regex' && arg) return mark(arg, ...(/^\/\^.*\$\//.test(on.v) ? GOALS : ['path'] as Goal[]));
      if (last === 'test' && on && arg) return mark(arg, ...GOALS);
      // Only a pattern that runs to the end of the text limits it; a compiled one is taken to.
      if (/^(?:match|fullmatch)$/.test(last) && (last === 'fullmatch' || !e.a.some((x) => (x.e.k === 'lit' || x.e.k === 'regex') && !/\$|\\Z/.test(x.e.v)))) return [on, ...e.a.map((x) => x.e)].forEach((x) => x && mark(x, ...GOALS));
      if (/^(?:startswith|startsWith|is_relative_to)$/.test(last) && on) return mark(on, 'path', 'host');
      if (/^(?:is_private|is_global|isPrivate\w*|is_loopback)$/.test(last)) return e.a.forEach((x) => mark(x.e, 'host'));
      const at = place(e);
      if (!at) return;
      const s = summary(at, depth + 1);
      for (const g of GOALS) for (const o of [...s.tests[g], ...s.refuses[g]]) { const v = passed(e, at.f, o); if (v) for (const x of raw(v, g)) into[g].add(x); }
    };
    /** `from`, blind to earlier checks and to what tames a value: which arguments does this look at? */
    const raw = (e: Expr, g: Goal): string[] => {
      if (e.k === 'name') return [...(env[g].get(e.n) ?? [])];
      if (e.k === 'member') { const n = dotted(e); const known = n ? env[g].get(n) : undefined; return known ? [...known] : e.o.k === 'name' && whole.has(e.o.n) && env[g].has(e.o.n) ? [`${e.o.n}.${e.p}`] : raw(e.o, g); }
      if (e.k === 'call') return [...(e.f.k === 'member' ? raw(e.f.o, g) : []), ...e.a.flatMap((x) => raw(x.e, g))];
      return e.k === 'join' || e.k === 'list' || e.k === 'any' ? e.i.flatMap((x) => raw(x, g)) : [];
    };

    const use = (args: string[], cat: SinkCategory, program?: string) => { for (const arg of args) { const k = `${arg} ${cat}`; if (!uses.has(k) || !program) uses.set(k, { arg, cat, program }); } };
    /** Records what decides a command started without a shell: its program, or only the arguments of a program fixed in the code. */
    const command = (e: Expr | undefined, seen = 0): void => {
      if (!e || seen > 5) return;
      if (e.k === 'name' && given.has(e.n)) { const args = from(e, 'any'); command(given.get(e.n), seen + 1); return use(args, 'command', FIXED); }
      if (e.k === 'spread') return command(e.e, seen + 1);
      const parts = e.k === 'list' || e.k === 'join' ? e.i : null;
      if (!parts) return use(from(e, 'any'), 'command', e.k === 'call' && place(e) ? FIXED : undefined); // built by a helper, or the model's own
      const [first, ...rest] = parts;
      if (!first) return;
      const name = first.k === 'lit' ? first.v : dotted(first) ?? '';
      // An interpreter is as free as what it is told to run: `python -m http.server` is fixed, `sh -c <cmd>` is not.
      const open = e.k === 'list' && (INTERPRETER.test(name) || name === 'sys.executable') && (!rest[0] || (rest[0].k === 'lit' && /^-?\/?c$/.test(rest[0].v)));
      if (first.k === 'list' || first.k === 'join' || first.k === 'spread' || (e.k === 'join' && first.k === 'name')) command(first, seen + 1);
      else use(from(first, 'any'), 'command', first.k === 'call' && place(first) ? FIXED : undefined);
      const script = e.k === 'list' && (INTERPRETER.test(name) || name === 'sys.executable') ? rest.shift() : undefined;
      if (script) use(from(script, 'any'), 'command'); // the model picks what the interpreter runs
      use(rest.flatMap((x) => from(x, 'any')), 'command', open ? undefined : first.k === 'lit' && e.k === 'list' ? name : FIXED);
    };
    const option = (e: Call, name: string) => e.a.find((x) => x.name === name)?.e ?? e.a.flatMap((x) => (x.e.k === 'dict' ? x.e.e : [])).find(([k]) => k === name)?.[1];
    const isOn = (e: Call, name: string) => { const v = option(e, name); return v?.k === 'name' && /^true$/i.test(v.n); };

    const visit = (e: Expr): void => {
      if (e.k === 'fn') return e.f.body.forEach((s) => step(s)); // a callback runs here
      if (e.k === 'call') { visit(e.f); e.a.forEach((x) => visit(x.e)); sink(e); return; }
      if (e.k === 'member' || e.k === 'index') return visit(e.o);
      if (e.k === 'join' || e.k === 'list' || e.k === 'any') return e.i.forEach(visit);
      if (e.k === 'dict') return e.e.forEach(([, x]) => visit(x));
      if (e.k === 'spread' || e.k === 'not') return visit(e.e);
      if (e.k === 'compare') { visit(e.l); visit(e.r); }
    };
    /** The call an object comes from: `sqlite3.connect` for `c` after `c = sqlite3.connect(...)`. */
    const builtBy = (e: Expr): string => { const from = e.k === 'name' ? given.get(e.n) : e; return from?.k === 'call' ? library(ctx, callee(from)) : ''; };
    const sink = (e: Call): void => {
      const local = callee(e);
      const at = place(e);
      if (at) {
        const s = summary(at, depth + 1);
        for (const u of s.uses) { const v = passed(e, at.f, u.arg); if (v && u.cat === 'command' && !u.program) command(v); else if (v) use(from(v, goalOf(u.cat)), u.cat, u.program); }
        for (const g of GOALS) for (const o of s.refuses[g]) { const v = passed(e, at.f, o); if (v) raw(v, g).forEach((x) => checked[g].add(x)); }
        return;
      }
      const name = library(ctx, local);
      const a = e.a.filter((x) => !x.name).map((x) => x.e);
      // asyncio.to_thread(subprocess.run, cmd)
      if (/(?:^|\.)(?:to_thread|run_in_executor|run_sync)$/.test(name) && a.length > 1) { const i = a.findIndex((x) => dotted(x) !== null && x.k !== 'lit' && !/^(?:None|loop)$/.test(dotted(x)!)); if (i >= 0) return sink({ ...e, f: a[i], a: e.a.slice(i + 1) }); }
      const line = option(e, 'args') ?? a[0];
      if ((ctx.py ? PY_SHELL : JS_SHELL).test(name) || ((ctx.py ? PY_RUN : JS_RUN).test(name) && isOn(e, 'shell'))) return use(from(ctx.py || JS_SHELL.test(name) ? line ?? { k: 'lit', v: '' } : { k: 'list', i: a.filter((x) => x.k !== 'dict') }, 'any'), 'command');
      if ((ctx.py ? PY_RUN : JS_RUN).test(name)) return command(ctx.py && !name.endsWith('_exec') ? line : { k: 'list', i: a.flatMap((x) => (x.k === 'dict' || x.k === 'fn' ? [] : a.indexOf(x) ? [{ k: 'spread' as const, e: x }] : [x])) });
      if ((ctx.py ? PY_EVAL : JS_EVAL).test(name) && a[0]) return use(from(a[0], 'any'), 'code-eval');
      if (UNPICKLE.test(name) && a[0]) return use(from(a[0], 'any'), 'deserialization');
      if (ctx.py ? PY_WRITES.test(name) : JS_WRITES.test(name)) return use((/copy|move|rename|replace/i.test(name) ? a.slice(1, 2) : a.slice(0, 1)).flatMap((x) => from(x, 'path')), 'file-write');
      const method = e.f.k === 'member' ? e.f.p : '';
      const on = e.f.k === 'member' ? e.f.o : null;
      if (/^(?:append|extend|insert|push|unshift)$/.test(method) && on?.k === 'name') for (const g of GOALS) env[g].set(on.n, new Set([...(env[g].get(on.n) ?? []), ...a.flatMap((x) => from(x, g))]));
      if (method === 'relative_to' && on) raw(on, 'path').forEach((x) => checked.path.add(x)); // raises when the path is outside
      if (ctx.py) {
        const mode = option(e, 'mode') ?? (method === 'open' && !/^(?:aiofiles|io|codecs|gzip|zipfile)\./.test(name) ? a[0] : a[1]);
        if (/(?:^|\.)(?:open|ZipFile)$/.test(name) && mode?.k === 'lit' && /^[rbt+]*[wax]/.test(mode.v)) return use(from(on && method === 'open' && !/^(?:aiofiles|io|codecs|gzip)\./.test(name) ? on : a[0] ?? { k: 'lit', v: '' }, 'path'), 'file-write');
        if (PATH_WRITES.test(method) && on) return use(from(on, 'path'), 'file-write');
      }
      // The text of the query: values bound after it are safe.
      if (/^(?:execute|executemany|executescript|query|raw|\$queryRawUnsafe|\$executeRawUnsafe|run|all|prepare)$/.test(method) && on && a[0]) {
        const db = DATABASE.test(dotted(on) ?? '') || /(?:cursor|connect)$/.test(builtBy(on));
        const text = a[0].k === 'call' && /(?:^|\.)text$/.test(callee(a[0])) ? a[0].a[0]?.e ?? a[0] : a[0];
        const said = text.k === 'name' ? given.get(text.n) ?? text : text;
        const isSql = /\b(?:select|insert|update|delete|create|drop|alter|pragma|with|use|explain)\b/i.test(words(said)) || (text.k === 'name' && /sql|query|stmt|statement/i.test(text.n)) || (text.k === 'member' && /sql|query/i.test(text.p));
        if (db && isSql && text.k !== 'dict') return use(from(text, 'any'), 'sql');
      }
      const url = option(e, 'url') ?? (/(?:^|\.)(?:request|stream)$/.test(name) && ctx.py && a.length > 1 ? a[1] : a[0]);
      if (!url) return;
      const client = on?.k === 'name' ? given.get(on.n) : on;
      const made = client?.k === 'call' ? library(ctx, callee(client)) : '';
      if (REQUESTS.test(name) || method === 'goto' || (VERB.test(method) && HTTP_CLIENT.test(made) && !option(client as Call, 'base_url') && !option(client as Call, 'baseURL'))) use(from(url, 'host'), 'outgoing-request');
    };

    const step = (s: Stmt): void => {
      if (s.s === 'if') return; // handled by the caller, which knows where the block ends
      visit(s.e);
      if (s.s === 'return') { for (const g of GOALS) for (const o of from(s.e, g)) returns[g].add(o); for (const [key, x] of s.e.k === 'list' ? s.e.i.map((x, i): [string, Expr] => [String(i), x]) : s.e.k === 'dict' ? s.e.e : []) { const part = parts.get(key) ?? perGoal(); parts.set(key, part); for (const g of GOALS) for (const o of from(x, g)) part[g].add(o); } inspect(s.e, tests); }
      if (s.s !== 'set') return;
      const at = s.e.k === 'call' ? place(s.e) : null;
      const split = at ? summary(at, depth + 1).parts : null;
      /** What a part of the helper's result comes from here. */
      const carried = (part: PerGoal, g: Goal) => [...part[g]].flatMap((o) => { const v = passed(s.e as Call, at!.f, o); return v ? from(v, g) : []; });
      for (const [i, to] of s.to.entries()) {
        for (const g of GOALS) {
          const part = s.to.length > 1 || to.key ? split?.get(to.key ?? String(i)) : undefined;
          const value = part ? carried(part, g)
            : to.key ? from({ k: 'member', o: s.e, p: to.key }, g) : from(s.e.k === 'list' && s.to.length > 1 ? s.e.i[i] ?? s.e : s.e, g);
          const was = s.add ? env[g].get(to.name) ?? [] : [];
          env[g].set(to.name, new Set([...was, ...value]));
          if (!to.key && s.to.length === 1) for (const [k, x] of split ?? []) env[g].set(`${to.name}.${k}`, new Set(carried(x, g)));
          if (!to.key && s.e.k === 'dict') for (const [k, x] of s.e.e) env[g].set(`${to.name}.${k}`, new Set(from(x, g)));
        }
        if (!s.add) given.set(to.name, s.e);
      }
    };
    f.body.forEach((s, i) => {
      blocks = blocks.filter((b) => b.end > i);
      if (s.s !== 'if') return step(s);
      visit(s.cond);
      const seen = perGoal();
      inspect(s.cond, seen);
      if (s.leaves) for (const g of GOALS) for (const o of seen[g]) { checked[g].add(o); refuses[g].add(o); }
      else blocks.push({ end: s.end, set: seen });
    });
    return { uses: [...uses.values()], returns, parts, refuses, tests };
  }

  return (ctx, line, self) => {
    const unit = unitOf(ctx);
    /** Named as the schema names it. */
    const named = (at: Place) => summary(at, 0).uses.map((u) => ({ ...u, arg: at.f.params.find((p) => p.name === u.arg)?.key ?? u.arg.split('.').pop()! }));
    const cls = unit.funcs.filter((f) => f.cls === self && /^(?:_run|_arun|_call)$/.test(f.name));
    if (cls.length) return cls.flatMap((f) => named({ f, ctx }));
    const here = unit.funcs.find((f) => f.name === self && f.line === line);
    const at = here ? { f: here, ctx } : self ? resolve(ctx, self, null) : null;
    if (at) return named(at);
    const call = unit.calls.filter((c) => c.line <= line).sort((a, b) => b.line - a.line)[0];
    const values = call?.a.flatMap(({ e }) => (e.k === 'dict' ? e.e.filter(([k]) => /^(?:func|execute|handler)$/.test(k)).map(([, x]) => x) : [e])) ?? [];
    for (const e of values.reverse()) {
      const f = e.k === 'fn' ? { f: e.f, ctx } : e.k === 'name' ? resolve(ctx, e.n, null) : null;
      if (f) return named(f);
    }
    return [];
  };
}

/** Whether an expression reads one of these names. */
const mentions = (e: Expr, names: string[]): boolean => (e.k === 'name' ? names.includes(e.n) : Object.values(e).flat(2).some((x) => !!x && typeof x === 'object' && ('k' in x ? mentions(x as Expr, names) : 'e' in x && mentions((x as { e: Expr }).e, names))));
/** The literal text of an expression. */
const words = (e: Expr): string => (e.k === 'lit' ? e.v : e.k === 'join' || e.k === 'any' ? e.i.map(words).join(' ') : '');
