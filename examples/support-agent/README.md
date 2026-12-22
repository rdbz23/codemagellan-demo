# Example: a LangGraph support agent

The agent used in the screenshots. It has four problems on purpose:

- `check_service` puts text from the model in a shell command, and nobody is asked first.
- `read_page` opens any address the model picks.
- With `lookup_order`, that makes a leak possible: a web page with hidden instructions can make the agent look up an order and send it out in the next address. The `/chat` route has no auth either.
- `survey` is in the graph but nothing leads to it.

CodeMagellan reads this code, it never runs it.

```bash
codemagellan agents --root examples/support-agent
```
