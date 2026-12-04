# AI privacy and providers

AI is optional and always last. DeployReady's static findings are the result; the model only adds **unverified notes** and a plain-language summary. It never clears, downgrades or scores a finding.

## What is sent

| Setting | What leaves your machine |
|---|---|
| Default | Findings **metadata only**: rule ids, titles, severities, categories, file paths, OWASP/CWE ids, and scan counts. **No source code.** Everything passes through secret redaction first. |
| `--ai-review-snippets` (opt-in, off by default) | The above, plus **one redacted line** (the flagged line only, never a file or surrounding code) for up to 15 findings that have a file and a line, most severe first. |

Before every send a one-line notice says exactly what goes where, for example:

```
AI review sends to llm.example.com: findings metadata only (rule ids, titles, file paths, severities); no source code.
AI review sends to 127.0.0.1:11434: findings metadata plus 3 redacted flagged line(s) (--ai-review-snippets; ...)
```

Consent is unchanged: an external provider needs a prompt answer, or `--allow-external-ai` / `"allowExternalAi": true`. `--yes`, `--json` and CI never imply it.

### How snippets are redacted

On top of the general redaction (provider-shaped keys, private keys, secret-named assignments), each flagged line gets a second pass that replaces with placeholders:

- secrets and credentials: `«REDACTED»`, URL credentials `scheme://«CREDENTIALS»@host`
- email addresses: `«EMAIL»`
- JWTs: `«JWT»`
- hex strings of 32+ characters: `«HEX»`
- long (24+ characters) random-looking strings: `«HIGH-ENTROPY»`

Lines are cut at 200 characters. A finding about a **secret, credential, key, token, password or `.env` file** (or a key/certificate file) sends **no line at all**: the line is the secret. Paths outside the project are never read.

This is a best-effort filter, not a guarantee. If a line could hold something that no pattern recognizes (a customer name in a comment, say), leave the flag off. The test `tests/p15-ai-compat-snippets.test.ts` plants fake secrets of each kind in a project, captures the outbound request on a local mock server, and asserts none appears in it.

### What the model may do with it

The prompt tells the model it may re-rank priorities in its summary and add unverified notes, but may not clear, downgrade or contradict a static finding, and must not treat dependency, dev-only or platform-specific (for example Windows-only) advisories as the top risk while authorization or data-exposure findings (RLS off, missing ownership checks, exposed secrets) exist. Findings are also sent most important first, with those authorization findings ahead of dependency advisories.

## Providers

| Provider | Configure | Counts as external? |
|---|---|---|
| Claude API, OpenAI API | key in `ANTHROPIC_API_KEY` / `OPENAI_API_KEY` or `init` | yes |
| **OpenAI-compatible endpoint** (vLLM, LM Studio, OpenRouter, a company gateway, ...) | `--ai-base-url https://host/v1` (or `DEPLOYREADY_AI_BASE_URL`, or `aiBaseUrl` in config), key from the env var **named** by `--ai-api-key-env NAME` (or `DEPLOYREADY_AI_API_KEY_ENV`, `aiApiKeyEnv`), model from `--ai-model` (`DEPLOYREADY_AI_MODEL`, `aiModel`) | yes, unless the host is loopback |
| **Ollama** | `--ollama-host host[:port]` or a URL (or `OLLAMA_HOST`, `ollamaHost` in config); default `127.0.0.1:11434` | no on loopback; **yes for any other host** |
| claude / codex CLI login | your own CLI | yes |

Notes:

- The request goes to `<base-url>/chat/completions`. `https://` is required, except for a loopback address (`http://127.0.0.1:8000/v1`) so a local server works. A base URL with credentials in it is refused.
- The key is read only from the environment variable you name; there is no flag that takes a key value, so keys do not land in shell history or process lists. With no key configured, no `Authorization` header is sent (some local servers need none).
- Setting a base URL selects the OpenAI-compatible provider whatever model `init` saved.

Example config:

```json
{ "aiBaseUrl": "https://llm.example.com/v1", "aiApiKeyEnv": "EXAMPLE_LLM_KEY", "aiModel": "my-model", "ollamaHost": "gpu-box:11434" }
```
