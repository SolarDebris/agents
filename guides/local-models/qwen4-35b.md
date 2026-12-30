# Qwen4 35B (Qwen4-35B-A3B)

Looked up on 30 December 2026. **Not run with this repository yet.** "Source" means read in the program's own code, "web" means search results, including the maker's model page where named, because the pages themselves could not be opened. Correct this file when you have measured something.

**Main risk: endless tool-call loops.** With thinking on, it is reported to stop reasoning after a few turns and to repeat the same reads and searches until something stops it ([vLLM issue](https://github.com/vllm-project/vllm/issues/72149), open when looked up).

| Setting | Value | From |
| --- | --- | --- |
| Memory, 4-bit | about 22 to 23 GB on the GPU with up to 32K context; the file is 33 to 37 GB, because a large table can stay in normal memory | web, sources differ |
| Context | the model allows 1,048,576 tokens; start with 65,536 | web; the start value is our choice |
| Thinking for agent work | off: `reasoning_effort="none"` | web, the issue above |
| Sampling, thinking off | temperature 0.7, top_p 0.80, top_k 20, presence penalty 1.5 | web |
| Sampling, thinking on | temperature 1.0, top_p 0.95, top_k 20 | web |

**vLLM**, 0.36.0 or later. The parsers are in that version (source); one page says 0.35.0 lacks them:

```bash
vllm serve Qwen/Qwen4-35B-A3B --max-model-len 65536 --reasoning-parser qwen4 --enable-auto-tool-choice --tool-call-parser qwen4
```

**llama.cpp**, a recent build. On a 16 GB card, one guide adds `--n-cpu-moe 20 --moe-cache-mib 2048` to keep part of the model in normal memory:

```bash
llama-server -hf unsloth/Qwen4-35B-A3B-GGUF:UD-Q4_K_M -c 65536
```

## Giving it work

- Set a hard limit on tool calls in the program that runs it. Turning thinking off fixed the loop on vLLM, but [one report](https://github.com/Niko1221/Strata/issues/10219) with another server still saw it.
- Prefer many short jobs in new sessions to one long one. That report saw repeats from 49K tokens of context up.
- If it loops, do not tell it to go on. Start a new session from the report file.

Sources: [vLLM recipe settings, Red Hat](https://huggingface.co/RedHatAI/Qwen4-35B-A3B-NVFP4), [sampling](https://www.orcarouter.ai/blog/qwen4-35b-a3b-usage-playbook), [memory](https://quantized.uk/quant-hub/qwen4-35b-a3b/), [16 GB cards](https://freakyjolly.com/qwen4-35b-a3b-16gb-gpu/)
