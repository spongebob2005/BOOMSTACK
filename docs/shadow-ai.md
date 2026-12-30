# Shadow AI: guarding calls to AI services

People use AI services that nobody approved, and paste things into them that should not leave the
machine. BOOM STACK does not try to stop them. It checks each call and puts guardrails on a risky
one, so that the service stays usable and the data stays here.

```text
app ──> gateway on this machine ──> check ──> guardrails ──> check again ──> AI service
app <── values put back <── harmful parts removed <───────────────────────── answer
```

The check happens before a call leaves the machine. Checking after the service has answered would
be too late for the data in the question.

## Use the gateway

```bash
boomstack ai serve
```

It listens on `http://127.0.0.1:8377` and prints a base URL for each service it can forward to. Set
that as the base URL of your app; the app keeps its own API key. For the official Python SDKs:

```python
OpenAI(base_url="http://127.0.0.1:8377/openai/v1")
Anthropic(base_url="http://127.0.0.1:8377/anthropic")
```

It forwards chat calls in the OpenAI style (`/v1/chat/completions`) and the Anthropic style
(`/v1/messages`), streamed or not, and lists of models. Everything else, such as file uploads and the
OpenAI Responses API, is refused, because the checks cannot read it yet.

To see what would happen to a call without sending it:

```bash
echo "Mail asha.rao@college.example, password: hunter2xyz" | boomstack ai check -
boomstack ai check call.json --service anthropic --json
```

## Levels and guardrails

| Level | When | What happens by default |
|---|---|---|
| Trusted | An approved service, and nothing sensitive was found | Forwarded as it is |
| Suspicious | A service nobody approved, or something sensitive in the call | `redact` |
| Threat | Several of these together, or a private key | `redact`, `strip_files`, `strip_tools`, `check_answer` |
| Blocked | No guardrail can help | Refused with HTTP 403 and the reason |

- **`redact`** replaces secrets, personal data and text marked confidential by placeholders such as
  `[EMAIL_1]`. The answer gets the values back on this machine.
- **`strip_files`** removes images, documents and recordings, which cannot be checked.
- **`strip_tools`** takes away the tools, so the service cannot ask the app to run anything.
- **`check_answer`** removes commands that download and run code, run hidden code or wipe a disk,
  pictures loaded from the internet, and links to bare IP addresses or imitated AI services.

A call is blocked if the policy blocks the service, its address does not use HTTPS or imitates a
known service, the call cannot be read, a check fails, the audit log cannot be written, or something
sensitive is still there after redaction.

The level is scored like a package: the same severity weights and cut-offs, one score per family of
findings, families combined. A low score is trusted, medium and high are suspicious, critical is a
threat.

Values are not put back everywhere in an answer. They never go into a web address, because an app
that shows a picture from `https://example.net/?q=...` would send them there. Secrets are also kept
out of tool calls, which an app runs without anyone reading them.

## Policy

Copy [`ai_policy.toml`](../src/boomstack/shadow_ai/ai_policy.toml), change it and pass it with
`--policy`. In it you approve or block services, choose the guardrails of each level, refuse a level
altogether with `block = true`, and add services of your own, such as a model on this machine. No
service is approved by default. A mistake in the file is an error, and a higher level cannot have
fewer guardrails than a lower one.

## Find use that bypasses the gateway

```bash
boomstack ai audit /var/log/dnsmasq.log
```

This lists the AI services in a network log, with the clients if the log is from dnsmasq or Squid or has
one JSON object per line. Other text logs work too, but show only the host. It also reports host names
that imitate an AI service.

## Exit codes

| Code | `ai check` | `ai audit` |
|---|---|---|
| 0 | Forwarded as it is | No AI service, or only approved ones |
| 1 | The audit event could not be written | The same |
| 2 | Usage error or invalid policy | The same |
| 3 | Forwarded with guardrails | Services nobody approved |
| 4 | Blocked | Blocked services or imitations |

## Audit log

Events go to `~/.boomstack/events.log` with the schema `boomstack.ai-audit/v1`: the service, the
level, the action, which kinds of findings there were and how many, and the guardrails. Prompts,
answers, API keys, matched values and the places they were found are never written.

## Limits

- Only apps that use the gateway's address are protected. BOOM STACK does not intercept or decrypt
  the traffic of other apps, so a chat in the browser is only visible in network logs.
- Patterns find what has a shape or a name beside it. They miss people's names, postal addresses,
  values spelled out in words and anything encoded or split up. In [an evaluation](ai-evaluation.md)
  on made-up records of others, 97% and 90% of the values they look for were removed, but only 25%
  and 19% of all identifiers. [The benchmark](ai-benchmark.md) shows known gaps.
- Images and documents sent to an approved service are not looked into. The finding says so.
- `check_answer` looks at one command at a time. It misses a download on one line that is run on
  the next.
- Some models refuse a chat if its earlier messages change. Redaction gives the same result on every
  turn, but editing the policy in the middle of such a chat can end it.
- The weights and thresholds are placeholders that have not been calibrated.
