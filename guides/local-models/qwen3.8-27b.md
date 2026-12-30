# Qwen3.8 27B

Looked up on 30 December 2026. **Not run with this repository yet.** "Source" means read in the program's own code, "web" means search results, including the maker's model page where named, because the pages themselves could not be opened. Correct this file when you have measured something.

**Main risk: running out of context.** It thinks at the highest level by default and keeps the thinking of earlier turns, so a long job fills the context quickly.

| Setting | Value | From |
| --- | --- | --- |
| Memory, 4-bit | the file is 15 to 19 GB; about 22 GB in use with 64K context and 26 GB with 128K | web, one measured setup |
| Context | the model allows 262,144 tokens; start with 65,536, which is about the limit of a 24 GB card | web; the start value is our choice |
| Thinking | `reasoning_effort` low, medium or xhigh (default) | web, model page |
| Earlier thinking | `preserve_thinking` is on by default, and the maker recommends it for agents. Turn it off only if context runs out | web, model page |
| Sampling, thinking on | temperature 1.0, top_p 0.95, top_k 20 | web, model page |
| Sampling, thinking off | temperature 0.7, top_p 0.80, top_k 20, presence penalty 1.5 | web, model page |

**vLLM**. Both parsers are in 0.36.0 (source):

```bash
vllm serve Qwen/Qwen3.8-27B --max-model-len 65536 --reasoning-parser qwen3 --enable-auto-tool-choice --tool-call-parser qwen3_coder
```

**llama.cpp**. Tool calls need the model's own chat template, which is on by default (source):

```bash
llama-server -hf ggml-org/Qwen3.8-27B-GGUF -c 65536
```

To turn thinking off, send `chat_template_kwargs: {"enable_thinking": false}`.

## Giving it work

- Start with `medium`, and use `xhigh` only for reading code or judging a finding. This split is our guess.
- Keep jobs short, and have it write to the report after each step, so that a new session can carry on.
- If a tool call arrives as plain text, test the same request with thinking off. One guide reports that the two parsers can get in each other's way.

Sources: [model page](https://huggingface.co/Qwen/Qwen3.8-27B), [Unsloth guide](https://unsloth.ai/docs/models/qwen3.8), [memory](https://devtoollab.com/blog/qwen3-8-27b-vram-requirements), [tool calls](https://www.swfte.com/blog/how-ai-agents-call-qwen-3-8-tool-calling-mcp-vllm-2026)
