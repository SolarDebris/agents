# Mistral 5 Nano (NemoChonk-Nano-95B-A7B-Preview)

Looked up on 30 December 2026. **Not run with this repository yet.** "Source" means read in the program's own code, "web" means search results, including the maker's model page where named, because the pages themselves could not be opened. Correct this file when you have measured something.

**Main risk: size and support.** "Nano" has 95 billion parameters. It is a preview from 17 December 2026, and the maker recommends its own version of vLLM.

| Setting | Value | From |
| --- | --- | --- |
| Memory, 4-bit | the file is about 53 GB; plan for about 60 GB, so a 96 GB Mac or an 80 GB GPU | web |
| Memory, smaller | a 3-bit file of about 41 GB, with some loss of quality | web |
| Context | the model allows 1,048,576 tokens; start with 65,536 | web; the start value is our choice |
| Thinking | `reasoning_effort` low, high (default) or max. It reportedly cannot be turned off | web, model page; the last part from a third party |
| Sampling | temperature 1.0, top_p 1.0, min_p 0.005 | web, model page |

Do not lower top_p to 0.95 out of habit: one user reports more endless answers with it.

**vLLM**: use [Mistral's version](https://github.com/mistral/Mistral5-NemoChonk-Preview). The standard vLLM 0.36.0 does not name this model (source). The parsers come from the model page, the three `mistral` format options from community pages:

```bash
vllm serve mistralai/NemoChonk-Nano-95B-A7B-Preview --max-model-len 65536 --tokenizer-mode mistral --config-format mistral --load-format mistral --reasoning-parser mistral --enable-auto-tool-choice --tool-call-parser mistral
```

**llama.cpp**: converted files exist, but no official support was found, and the copy inside llama-cpp-python 0.3.38 does not name the model (source). Use a newer build, and check that it loads before you plan around it:

```bash
llama-server -hf unsloth/NemoChonk-Nano-95B-A7B-Preview-GGUF:UD-Q4_K_XL -c 65536
```

## Giving it work

- Start with `low` for running commands and filling in reports, and `high` for reading code or judging a finding. This split is our guess.
- Thinking uses up context and time. Allow for it in the output limit, or answers get cut off before the tool call.
- Do not run emulators on the same machine unless there is memory left over.

The licence is open-weight with conditions, reportedly for hosting businesses and very large companies. Read it before commercial use.

Sources: [model page](https://huggingface.co/mistralai/NemoChonk-Nano-95B-A7B-Preview), [sizes](https://modelfit.io/blog/mistral-5-nano-mac-memory-requirements/), [parameters and release](https://artificialanalysis.ai/models/mistral-5-0-nano)
