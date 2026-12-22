# Benchmarks

The scripts and raw results are in the private repo.

## Claude Code on rich and execa

12 questions like "where is this done", six per repo, written before any run. Claude Sonnet in Claude Code with Read, Grep and Glob, three runs per question on each side, 72 sessions, 2026-12-22.

| | Without | With CodeMagellan | |
|---|---|---|---|
| Input tokens | 764,557 | 615,426 | **−20%** |
| Output tokens | 21,294 | 13,368 | −37% |
| Cost | $0.654 | $0.457 | **−30%** |
| Turns | 115 | 86 | −25% |
| Files read | 12 | 2 | −83% |
| Right files named | 36/36 | 36/36 | |

Input tokens include cache writes and reads. The cost is the one Claude Code reports.

| Question | Input tokens | Cost |
|---|---|---|
| early-error-name | −54% | −60% |
| too-much-output | −39% | −65% |
| template-spaces | −35% | −52% |
| download-speed | −27% | −32% |
| colour-env | −26% | −14% |
| missing-folder | −22% | −19% |
| wide-chars | −17% | −22% |
| table-shrink | −15% | −12% |
| verbose-time | +6% | −10% |
| live-too-tall | +9% | −5% |
| second-kill | +11% | +10% |
| filesize-name | +13% | +16% |

It loses when one or two `grep` calls are enough: the agent takes as many steps, and pays for the tool definitions on top.

This is a small test. If I redraw the 12 questions at random, 95% of the results fall between −31% and −7% for input tokens, and between −45% and −11% for cost. The questions were also easy for both sides, so it doesn't show better answers.

## A change I took out

In 14 of the 36 sessions, the agent still searched after the first answer. I made that answer longer, with the code of the matching functions, and told the agent it didn't need to search again. Then I ran 72 new sessions on 12 new questions about jinja and got.

| | Without | With the change | |
|---|---|---|---|
| Input tokens | 745,744 | 653,104 | −12% |
| Cost | $0.710 | $0.604 | −15% |
| Right files named | 36/36 | 34/36 | 2 wrong |

Agents did stop earlier. But twice the right file wasn't in the first answer, and the agent didn't go looking for it. I went back to the previous version, the one measured above.

## The first version cost more

On a small app of mine (5 questions, 30 sessions per round, 2026-12-16), compared with Claude Code alone:

| Round | | Input tokens | Cost |
|---|---|---|---|
| 1 | 13 tools | +30% | +22% |
| 2 | 5 tools by default | +5% | −12% |
| 3 | answers in plain text, not JSON | −17% | −32% |

Claude Code sends every tool definition with every request. With 13 tools that was about 2,000 tokens each time, more than the map saved.

## Finding the right file, without a model

30 real bug fixes from fastify, hono and pytest. From the description of the bug, is every file of the fix in the top 5?

| Method | All in top 5 | Right file first |
|---|---|---|
| grep, one search per word | 16/30 | 6/30 |
| BM25 on whole files | 24/30 | 17/30 |
| Embeddings (gte-modernbert-base) | 24/30 | 17/30 |
| CodeMagellan | 24/30 | 19/30 |

I tuned the ranking on these same 30 bugs, so take this one with caution.
