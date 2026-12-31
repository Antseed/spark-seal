# spark-seal

Serve a model from an NVIDIA DGX Spark so that the person asking can check, before sending a prompt, that the
Spark's owner cannot read it with software. No confidential-computing hardware: the Spark has none. It uses the
Spark's TPM, Secure Boot, kernel lockdown, and TensorFold's confidential mode.

**Experimental. Nobody outside its authors has tried to break it. Do not promise anyone privacy on the strength of
it yet. Please try to break it, and open an issue when you do.**

| Folder | What |
| --- | --- |
| `GUIDE.md` | Step by step: a plain two-Spark Colony pool, one private Spark, two private Sparks |
| `one-spark/` | One Spark, Qwen3.8-27B |
| `two-spark/` | Two Sparks, DeepSeek V4.1 Flash, encrypted cable, each machine checked, Antseed's end-to-end envelope |
| `test/` | Software-TPM and interop tests, and a check of a running Spark with Antseed's verifier |
| `patches/` | TensorFold changes the above uses |
| `rescue/` | Network rescue for a Spark that will not boot (DGX OS has no boot menu). Set it up and test it first |

## What it does not do

- "A good boot" is recorded from the owner's own machine. A stranger needs reference values published by someone
  independent. There are none yet.
- Physical attacks: no memory encryption, and the TPM is a separate chip whose wires can be tampered with.
- Bugs in the kernel, the driver, GPU firmware or the engine.
- Antseed's Colony pool cannot yet carry this proof to buyers. A pool worker can relay sealed requests to
  `two-spark/` without reading them, but pool buyers do not check the Spark: it is not private through a pool yet.

These files are a cleaned copy of what ran on two Sparks; the copy itself (home folders as `@HOME@`, lists you
generate) has not been run again on hardware.
