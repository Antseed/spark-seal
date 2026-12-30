# One Spark, private

Qwen3.8-27B (TensorFold 1.5.1, `--confidential`) behind the boot lock. Full steps: `../GUIDE.md`, Part B.

- `server.py` holds the only key (fingerprint in TPM PCR 15), starts the engine on a private socket and talks only to it.
- `seal.sh`, `guard.bpf.c`: one-way locks, and a kernel rule refusing every look into the locked processes.
- `initrd-hook`, `initrd-start`: the service starts from the initrd, which the TPM records.
- `verify.py`: run on your own computer. `enroll HOST` records a good boot; `run HOST "prompt"` checks, then encrypts.
  Put the chip maker's intermediate certificate in `ref/leaf.cer` (its address is in your TPM certificate under
  "CA Issuers"); `ref/root.cer` is included.
