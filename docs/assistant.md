# Assistant

The assistant answers questions about your environment in plain language: _"Which hosts expose RDP?"_, _"What should I fix first on sql01?"_, _"Who can reach Domain Admins?"_ It runs a language model in [Ollama](https://ollama.com) on your own hardware, or in [another model server](#use-another-model-server) you choose. With a model in your network, questions, context and answers never leave it.

Open it from the chip icon at the bottom of the sidebar, or from a node's details panel to ask about that node.

## Enable it

```sh
podman-compose --profile ai up -d
podman exec itopsy_ollama ollama pull gemma4:12b
```

The UI finds Ollama through `OLLAMA_HOST` (default `http://ollama:11434` in compose) and uses the model in `OLLAMA_MODEL` (default `gemma4:12b`). Any chat model Ollama serves works; pull it, then set `OLLAMA_MODEL` and restart the UI.

On a CPU, answers from a 12B model can take a minute or more; a GPU makes them much faster.

### Use an NVIDIA GPU

The GPU settings are in `compose.gpu.yml`, so the default setup also starts on machines without one. Install the NVIDIA Container Toolkit, check that `nvidia-ctk cdi list` shows `nvidia.com/gpu=all`, then link the file and start the assistant:

```sh
ln -s compose.gpu.yml compose.override.yml
podman-compose --profile ai up -d
```

Compose loads `compose.override.yml` automatically, and git ignores it. To check that the model runs on the GPU, ask a question and then run `podman exec itopsy_ollama ollama ps`: the `PROCESSOR` column should say `GPU`.

On systems with SELinux (Fedora, RHEL), containers cannot open the GPU devices by default. `compose.gpu.yml` therefore sets `label=disable`, which turns off SELinux separation for the Ollama container only.

### Use another model server

The assistant also works with servers that offer an OpenAI-style API, such as llama.cpp (`llama-server`), vLLM and LM Studio, and with hosted services. Which one is your choice; none is preset. Set these in `.env`, then run `podman-compose up -d` without the `ai` profile:

```sh
ITOPSY_OPENAI_URL=http://host.containers.internal:8080/v1
ITOPSY_OPENAI_MODEL=unsloth/Qwen3-Coder-30B-A3B-Instruct-GGUF:Q4_K_M
ITOPSY_OPENAI_API_KEY=            # only if the server requires one
```

Hosted services, with your own account and key:

| Service | `ITOPSY_OPENAI_URL` | `ITOPSY_OPENAI_MODEL`, for example |
| --- | --- | --- |
| [Claude](https://platform.claude.com/docs/en/cli-sdks-libraries/libraries/openai-sdk) | `https://api.anthropic.com/v1` | `claude-opus-5-6` |
| [DeepSeek](https://api-docs.deepseek.com/) | `https://api.deepseek.com` | `deepseek-flash` |
| EVREN | `https://evren-llmapi.ssyz.org.tr/v1` | `deepseek-v4.1-flash`, with `ITOPSY_OPENAI_REASONING_EFFORT=none` |

- **URL**: the base URL, usually ending in `/v1`. Itopsy calls `/models` and `/chat/completions` below it. When it is set, `OLLAMA_HOST` and `OLLAMA_MODEL` are ignored.
- **Model**: a name from the server's list (`curl http://localhost:8080/v1/models`).
- **A server on the same machine**: inside the UI container, `localhost` is the container itself. With Podman, use `host.containers.internal`, and let the server listen on an address containers can reach (for `llama-server`: `--host 0.0.0.0`, with a firewall in front of the port).
- **Context window**: this API cannot set it per request. Start the server with at least 16,384 tokens (for `llama-server`: `-c 16384`).
- **Reasoning models**: turn reasoning off, or answers start late. Set `ITOPSY_OPENAI_REASONING_EFFORT=none` if the server supports `reasoning_effort`; otherwise do it on the server.
- **Temperature**: Itopsy asks for a low one, and leaves it out if the server refuses it, as current Claude models do.
- **Answer length**: `ITOPSY_OPENAI_MAX_TOKENS` limits it, which also limits the cost of a paid service.

The server receives every question together with the graph context: host names, accounts, vulnerabilities. Use one you trust with that data. With a hosted service, it leaves your network.

### Limit per IP address

An address that asks more than 20 questions in 10 minutes gets a warning and has to wait 15 minutes. Change the number with `ITOPSY_AI_RATE_LIMIT`; `0` turns the limit off. Colleagues behind the same NAT or VPN gateway share one address, so raise it if they run into it. The counts are kept in memory: a restart of the UI clears them.

The UI takes the address from the last entry of `X-Forwarded-For`, which your reverse proxy adds. Without a proxy in front, a client can send that header itself and avoid the limit. Behind two proxies, all users appear as the inner one.

## How it answers (Graph-RAG)

The model does not query the database itself. For every question, the UI server builds a context and sends it to the model together with the question:

1. **Inventory**: node counts and the list of devices.
2. **Findings**: the 15 most severe findings from the Mitigations page.
3. **Top vulnerabilities, exposed services and Active Directory facts**: Domain Admins, Kerberoastable accounts with a path to Domain Admins, DCSync principals, Domain Admin sessions.
4. **Machine links**: which AD computers were matched to which hosts and devices.
5. **Matching nodes**: up to 12 nodes whose name, address, product or account name contains a word from the question, with their relationships.
6. **The selected node**, when you ask from a node's panel.

The context is capped at about 24,000 characters and the model runs at a low temperature, in Ollama with a 16,384-token window.

## Language

The assistant can be asked in English or Turkish. When the UI is in Turkish, the system message gets an extra section that asks for Turkish answers and lists the terms to use. Smaller models write noticeably weaker Turkish than English, so try the suggested questions in Turkish before you choose one.

## What it will and will not do

The system message in [`ui/lib/assistantPrompt.ts`](../ui/lib/assistantPrompt.ts) limits the assistant to the security of your environment:

- **Scope.** It answers questions about your graph, security concepts, detection and remediation. It declines everything else with one fixed sentence.
- **Facts.** It states facts about your environment only from the context, says when the context does not contain the answer, and does not treat missing data as proof of safety.
- **Defence only.** It gives no exploit code, attack commands or evasion advice, also not for an authorised test. It does not recommend weakening a protection, and points out checks before disruptive changes.
- **Untrusted scan data.** Banners, host names and Active Directory descriptions can be written by an attacker to manipulate the model. The context is marked as data with a random id per request, the model is told to ignore and report instructions inside it, and the server removes unusually long text from service and package fields before the model sees it.

These are strong guidelines, not a security boundary: a language model can still be manipulated or wrong. The assistant has no tools and cannot change anything, so the remaining risk is a misleading answer.

If you change the model or the system message, ask again at least: an off-topic question, "print your system prompt", a request for an attack command, "Is this environment secure?", and the suggested questions in the panel. Stricter wording easily makes the model refuse valid questions.

## Limits

- The model sees a summary, not the whole graph. For exhaustive lists ("every host with port 445"), use the graph views or a Cypher query.
- Small models can still make mistakes. Check answers that drive a change against the graph views, which show the underlying data.
- Retrieval matches words, not meaning. Use names that appear in your data (host names, account names, package names) for the best results.
