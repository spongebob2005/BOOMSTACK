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
sensitive is still there after redaction. It is also blocked if a field name differs from a known one
only in upper and lower case, such as `Model`, because some services would read it as the known one.

The level is scored like a package: the same severity weights and cut-offs, one score per family of
findings, families combined. A low score is trusted, medium and high are suspicious, critical is a
threat.

Values are not put back everywhere in an answer. They never go into a web address, because an app
that shows a picture from `https://example.net/?q=...` would send them there. Secrets are also kept
out of tool calls, which an app runs without anyone reading them.

## Reroute risky calls to a local AI

Instead of guarding a level, the policy can send its calls to an AI of your own. The data then
stays with you, so nothing has to be taken out of the question. For Ollama on the same machine:

```toml
approved = ["ollama", "ollama-anthropic"]

[levels.threat]
reroute = ["ollama", "ollama-anthropic"]

[[service]]
id = "ollama"
name = "Ollama on this machine"
api = "http://127.0.0.1:11434"
format = "openai"
model = "llama3.1:8b"

[[service]]
id = "ollama-anthropic"
name = "Ollama on this machine"
api = "http://127.0.0.1:11434"
format = "anthropic"
model = "llama3.1:8b"
```

A call is only rerouted to a service of its own format, which is why there are two; Ollama and vLLM
understand both. A call without a match is blocked. Guardrails can be added next to `reroute`, for
example `guardrails = ["check_answer"]`.

- The local AI gets the call with its own `model`, and without the app's API key and account headers.
- If the local AI does not answer, the app gets an error. The call never falls back to the service it
  was meant for.
- The reply has the header `X-Boomstack-Rerouted` with the id of the service that answered.
- The service must be approved, have a `model`, and use HTTPS unless it is on this machine. Services on
  the built-in list are refused, and so are Ollama's `:cloud` models, which run on ollama.com.

## Introduce a policy step by step

`enforcement` in the policy says how far the levels are put into effect:

| Stage | The call | Who is told |
|---|---|---|
| `log` | Sent on unchanged | The audit log and the gateway's terminal say what would have been done |
| `warn` | Sent on unchanged | The same, a `WARNING` in the terminal, and the header `X-Boomstack-Warning` for the app |
| `block` (default) | Guarded, rerouted or refused, as its level says | |

**In `log` and `warn`, sensitive data does leave the machine.** These stages show what a policy would do
before it can get in anyone's way. Three things are refused in every stage: blocked services, addresses
that are unencrypted or imitate a service, and calls that cannot be read, checked or recorded.

## Policy

Copy [`ai_policy.toml`](../src/boomstack/shadow_ai/ai_policy.toml), change it and pass it with
`--policy`. In it you approve or block services, choose the guardrails of each level, refuse a level
altogether with `block = true`, and add services of your own, such as a model on this machine. No
service is approved by default. A mistake in the file is an error, and a higher level cannot be weaker
than a lower one: `reroute` counts as stronger than guardrails, and `block` as stronger than both.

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
| 3 | Guarded or rerouted, or would be once the policy is enforced | Services nobody approved |
| 4 | Blocked | Blocked services or imitations |

## Audit log

Events go to `~/.boomstack/events.log` with the schema `boomstack.ai-audit/v1`: the service, the
level, the action, who got the call (`sent_to`), which kinds of findings there were and how many, and the
guardrails. For a call through the gateway it also has the app, the size of the call in bytes and, if the
service gave them, the tokens of question and answer. Before the policy is enforced, `would` holds what would have been done. Prompts,
answers, API keys, matched values and the places they were found are never written.

The app is what it calls itself: the header `X-Boomstack-App`, or else the start of its `User-Agent`, such
as `OpenAI/Python`. Nothing proves that name. To tell your own programs apart, set the header:

```python
OpenAI(
    base_url="http://127.0.0.1:8377/openai/v1", default_headers={"X-Boomstack-App": "invoice-bot"}
)
```

The gateway does not send this header on.

To see the logs of several machines on one page, use the [dashboard](dashboard.md).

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
- Rerouting trusts the address in the policy. If a local server passes calls on to somewhere else, the
  gateway cannot see it. For Ollama, `OLLAMA_NO_CLOUD=1` turns its cloud features off.
- A local AI that asks for an API key of its own cannot be used for rerouting yet.
- Reroute was tested with a real Ollama (0.40.26 with `llama3.2:3b`), not yet with vLLM.
- Some models refuse a chat if its earlier messages change. Redaction gives the same result on every
  turn, but editing the policy in the middle of such a chat can end it.
- The weights and thresholds are placeholders that have not been calibrated.
