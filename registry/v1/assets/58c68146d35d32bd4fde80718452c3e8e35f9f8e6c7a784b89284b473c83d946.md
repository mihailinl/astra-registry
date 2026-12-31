# Other AI

[На русском](README.ru.md)

Use the AI you already pay for in Astra's chat: ChatGPT, Claude, Gemini, DeepSeek, Grok, OpenRouter, or a server of your own.

## Set up

1. Open the settings of the **Other AI** plugin in Astra, choose a service, paste its key (or enter the address of your own server) and save. If **Settings → AI → Model** in your Astra shows the same fields under this provider, you can fill them in there.
2. In **Settings → AI → Model** choose the provider **Other AI**.
3. Choose a model. The keys of the other services stay saved when you switch.

| Service | Where to create a key |
|---|---|
| ChatGPT | platform.openai.com |
| Claude | platform.claude.com |
| DeepSeek | platform.deepseek.com |
| Grok | console.x.ai |
| Gemini | aistudio.google.com |
| OpenRouter (one key for the models of many companies) | openrouter.ai |

The services bill you for what you use. A ChatGPT or Claude subscription is separate and does not pay for a key.

## Your own AI

Any server with an OpenAI-compatible API works: Ollama, LM Studio, llama.cpp, vLLM and others. Enter its address, for example `http://localhost:11434`. A key and a model name are optional: without a name, the plugin lists every model the server has. Turn on pictures if your model can see them.

## What works

Streaming answers, Astra's tools, pictures, and reasoning levels, wherever the model has them.

## Your data

The plugin sends the conversation only to the service whose model you chose, straight from your computer. It keeps no conversations on disk. Each service handles what it receives under its own terms.
