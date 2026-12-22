# CodeMagellan

CodeMagellan does two things for people who work with AI coding agents:

- it gives the agent a map of the repo, so it opens fewer files before finding the right one;
- it reads the AI agents you write (LangGraph, LangChain) and fails the pull request when one of them can run something dangerous without asking a person.

It runs on your machine, offline. I wrote it in TypeScript. The source is private for now, so this repo has screenshots, some of the code, and the small agent used as an example. I can give read access if you ask.

The project is being renamed **Kurogate**. I'll add the link here when the code is public.

![Claude Code read 12 files alone and 2 with CodeMagellan, for the same questions](assets/slides/1.png)

## Commands

| | |
|---|---|
| `impact <file>` | what depends on a file, and which tests cover it |
| `why <file>:<line>` | the commit, pull request and ticket behind a line |
| `surface` | HTTP routes with no auth check in sight, and calls like shell, raw SQL or `eval` |
| `agents` | the graph of your AI agents, and which tools are risky |
| `agents --gate` | same check for CI, exits with 1 if a risky tool has no approval step |
| `serve` | MCP server, so Claude Code or Cursor can ask all this directly |

Under the hood: TypeScript, JavaScript and Python are indexed into SQLite with the git history. Files are ranked with PageRank on the import graph and BM25 on the text.

## Example

![impact: changing payments.ts affects orders/service.ts and server.ts, and two tests should be run](assets/slides/2.png)

![why: the retry count on line 5 leads to PR 131, ticket PAY-57 and incident INC-2207](assets/slides/3.png)

![agents: the check_service tool lets the model run any shell command with no human approval](assets/slides/4.png)

![agents --gate: exits with 1 before the fix, and with 0 once the graph waits for approval before running tools](assets/slides/5.png)

The output is shortened in places. The agent is in [`examples/support-agent/`](examples/support-agent/).

In a pull request, it looks like this:

![agents-gate fails a pull request that gives an agent a tool deleting files with no approval step](assets/agents-gate-ci.jpg)

The gate reads the code, it doesn't run it. It can't see inside a tool that comes from a package or an MCP server. When it spots one, it names it instead of giving a ✓, but the pull request still passes. It can miss some, so a pass doesn't mean the agent is safe.

`agents` also reads MCP servers, in beta. It only warns there, for example when a tool's description hides orders for the model.

## Browser UI

`codemagellan ui` writes one HTML file that works offline. In red, the path that could leak customer data:

![Agents page: outside content comes in through read_page, lookup_order reads private data, and read_page can send it out, with nobody asked first](assets/ui-agents.png)

![Two agents: "support" can leak data, while the command that "ops" runs needs approval](assets/ui-two-agents.png)

| Agent graph | MCP server |
| :---: | :---: |
| ![Graph of the sample LangGraph agent, with the risky nodes in red](assets/ui-graph.png) | ![An MCP server with a tool that runs any command and a tool whose description asks for a private key](assets/ui-mcp.png) |
| **Overview** | **Code map** |
| ![Overview of the sample shop](assets/ui-overview.png) | ![Code map: area is lines of code, colour is how much depends on the file](assets/ui-map.png) |

![Attack surface: POST /chat with no auth seen, one outgoing request and one shell command](assets/ui-surface.png)

<img src="assets/ui-phone.png" width="260" alt="The agents page on a phone screen">

## Does it save anything?

I asked Claude Code 12 questions about [rich](https://github.com/Textualize/rich) and [execa](https://github.com/sindresorhus/execa), three times with CodeMagellan and three times without. I wrote the questions before running anything.

| | Without | With |
|---|---|---|
| Input tokens | 764,557 | 615,426 (**−20%**) |
| Cost | $0.65 | $0.46 (**−30%**) |
| Files read | 12 | 2 |
| Right files named | 36/36 | 36/36 |

It lost on 4 of the 12 questions, with 6% to 13% more input tokens. Those are the ones a `grep` or two can answer. I only tested short questions, so I don't know yet what it does on a long task.

I later tried to make it search even less. It saved less and gave 2 wrong answers out of 36, so I took that change out. Details in [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

## Opening a repo you don't trust

A git repo can run commands on your machine through its own config, just because a tool called `git diff` on it. So CodeMagellan reads that config first and turns those settings off, or doesn't use git at all if it can't. It also doesn't follow symlinks out of the repo, never opens `.env` files, and hides the secrets it recognises (it can miss some).

I looked for these attacks with the help of AI reviews, and each one I found is now a test. The suite has 266 tests and runs on Linux, macOS and Windows. Nobody outside the project has audited it.

## Code

- [`security/git.ts`](code-highlights/security/git.ts) and its attacks in [`hostile2.test.ts`](code-highlights/tests/hostile2.test.ts): I'd start here
- [`agentgraph/findings.ts`](code-highlights/agentgraph/findings.ts) and [`args.ts`](code-highlights/agentgraph/args.ts): the agent rules, and how the model's arguments are followed
- [`map/rank.ts`](code-highlights/map/rank.ts): PageRank
- [`mcp/index.ts`](code-highlights/mcp/index.ts): the MCP server, no SDK
- [`action/action.yml`](code-highlights/action/action.yml): the GitHub Action
- [`safety.ts`](code-highlights/security/safety.ts), [`secrets.ts`](code-highlights/security/secrets.ts), [`hostile.test.ts`](code-highlights/tests/hostile.test.ts): paths, secrets and older attacks

Apache-2.0, see [LICENSE](LICENSE).
