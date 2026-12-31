# Run a Spark Colony like mine

Three parts:

- **Part A** shares DeepSeek V4.1 Flash from two DGX Sparks as a free Antseed Colony pool. This ran in public. It is **not private**: the owner of the Sparks can read prompts.
- **Part C** does the same across two Sparks.
- **Part B** makes one Spark private: it proves to the person asking that the owner can't read their prompt with software, before they send it. A prototype, not yet part of Antseed.

Experimental. Status last updated 2026-12-30.

---

# Part A: two Sparks, DeepSeek, Colony pool

Two NVIDIA DGX Sparks run one DeepSeek V4.1 Flash together (tensor parallel over the ConnectX-7 cable) with TensorFold, using Mia's AI Lab recipe. TensorFold's execution witness reports exactly what is running. Then the Sparks join an Antseed Colony pool, so anyone on Antseed can use them, for free.

Very experimental. It worked on my desk; yours may need poking.

- Recipe: https://github.com/MiaAI-Lab/DeepSeek-V4.1-Flash-1214-2x-DGX-Sparks
- TensorFold: https://github.com/ashhart/TensorFold
- Model: https://huggingface.co/Mia-AiLab/DeepSeek-V4.1-Flash-1214-EXL3-v3-2.9bpw
- Colony pools: https://antseed.com/docs/local-ai/run-a-pool
- Antseed: https://antseed.com

`<user>` is your login on the Sparks. The head Spark runs rank 0, the second Spark rank 1.

## 1. Cable the two Sparks

One QSFP cable between the ConnectX-7 ports. Give both ends addresses (port names differ per end, check `ip -br link`):

```bash
# head
sudo tee /etc/netplan/60-cx7.yaml >/dev/null <<'EOF'
network:
  version: 2
  ethernets:
    enp1s0f1np1: {addresses: [192.168.100.1/24], mtu: 9000}
    enP2p1s0f1np1: {addresses: [192.168.100.11/24], mtu: 9000}
EOF
sudo chmod 600 /etc/netplan/60-cx7.yaml && sudo netplan apply

# second
sudo tee /etc/netplan/60-cx7.yaml >/dev/null <<'EOF'
network:
  version: 2
  ethernets:
    enp1s0f0np0: {addresses: [192.168.100.2/24], mtu: 9000}
    enP2p1s0f0np0: {addresses: [192.168.100.12/24], mtu: 9000}
EOF
sudo chmod 600 /etc/netplan/60-cx7.yaml && sudo netplan apply
ping -c 3 -M do -s 8972 192.168.100.1   # jumbo frames, < 1 ms
```

The head drives the second Spark over SSH, so give it a key:

```bash
[ -f ~/.ssh/id_ed25519 ] || ssh-keygen -t ed25519 -N "" -f ~/.ssh/id_ed25519
ssh-copy-id <user>@192.168.100.2
```

Lock the same GPU clocks on both, so neither waits for the other:

```bash
sudo nvidia-smi -lgc 0,2200
ssh -t <user>@192.168.100.2 sudo nvidia-smi -lgc 0,2200
```

## 2. The recipe and the model (head)

```bash
git clone https://github.com/MiaAI-Lab/DeepSeek-V4.1-Flash-1214-2x-DGX-Sparks.git ~/dsv41-2x && cd ~/dsv41-2x
cat > scripts/local.sh <<'EOF'
WORKER=<user>@192.168.100.2
API_KEY=1
DRAFTS=0
VISION=0
HOST=127.0.0.1
EOF

python3 -m venv ~/.venvs/hf && ~/.venvs/hf/bin/pip install -q -U huggingface_hub hf_transfer
mkdir -p ~/.local/bin && ln -sf ~/.venvs/hf/bin/hf ~/.local/bin/hf     # prepare.sh looks for `hf`
HF_HUB_ENABLE_HF_TRANSFER=1 hf download Mia-AiLab/DeepSeek-V4.1-Flash-1214-EXL3-v3-2.9bpw \
  --local-dir ~/models/hf/DeepSeek-V4.1-Flash-1214-EXL3-v3-2.9bpw     # ~200 GB
```

`HOST=127.0.0.1` keeps the engine off your network, `API_KEY=1` makes the recipe generate a key (`~/.local/state/dsv41-tensorfold/api-key`).

## 3. Start it, with the witness

```bash
cd ~/dsv41-2x && ./start.sh --execution-witness
```

The first start finishes the preparation (builds the image, copies the model to the second Spark, packs the Engram tables, compiles kernels): hours, not minutes. After that it's a few minutes.

Watch the second Spark fill up while it loads:

```bash
watch -n1 'free -g | head -2; echo; nvidia-smi --query-gpu=utilization.gpu,power.draw,temperature.gpu --format=csv'
```

Ask it something:

```bash
curl -s http://127.0.0.1:8888/v1/chat/completions -H "authorization: Bearer $(cat ~/.local/state/dsv41-tensorfold/api-key)" \
  -H 'content-type: application/json' \
  -d '{"model":"DeepSeek-V4.1-Flash-1214","messages":[{"role":"user","content":"In one sentence: what is a DGX Spark?"}]}'
```

And the witness:

```bash
curl -s http://127.0.0.1:8888/v1/execution/witness -H "authorization: Bearer $(cat ~/.local/state/dsv41-tensorfold/api-key)" | python3 -m json.tool
```

`state: known` and a path like `deepseek_v4_1-flash/cuda/tp2/exl3/text` (tp2 = split over two GPUs, here the two Sparks), with a digest for each component: engine, binary, text, preparation, environment. Change anything and the digest changes.

The execution witness is new in TensorFold: if your build doesn't know `--execution-witness`, start without it. TensorFold refuses the witness on a TCP port without an API key, which is why the key is on.

## 4. The pool seller (any small server with a public IP)

A seller has to be reachable from the internet, and a home network usually isn't (buyers never dial private or CGNAT addresses, Tailscale included). So the seller runs on a small server, and the Sparks dial out to it as a worker: nothing opens at home.

On the server (Node 24):

```bash
npm install -g @antseed/cli @antseed/provider-colony-pool
antseed config seller add-provider pool --plugin colony-pool
antseed config seller add-service pool deepseek-v4.1-flash --input 0 --output 0
antseed config seller set publicAddress "<server-ip>:6882"
antseed config set identity.displayName "My Spark Colony"

export COLONY_POOL_ALLOW_FREE=true ANTSEED_ENABLE_SETTLEMENT=false
export COLONY_POOL_MODELS='deepseek-v4.1-flash=Mia-AiLab/DeepSeek-V4.1-Flash-1214-EXL3-v3-2.9bpw@deadcf390b3057d7d4b359ba26dc42fb9a071635'
export COLONY_POOL_PORT=8790 COLONY_POOL_HOST=127.0.0.1
export COLONY_POOL_SELLER_ADDRESS=$(antseed seller status --json | python3 -c 'import sys,json;print(json.load(sys.stdin)["walletAddress"])')
antseed seller start
```

Open 6882/tcp and 6881/udp. Workers connect with `wss://`, so put the pool behind TLS, e.g. Caddy on a hard-to-guess path:

```
your.domain {
	handle /<long-random-secret>/pool {
		rewrite * /
		reverse_proxy 127.0.0.1:8790
	}
}
```

Treat that URL as a secret: whoever has it can join your pool as a worker.

If `antseed seller start` fails with `Could not locate the bindings file` (a native module the plugin install didn't build), rebuild it in the plugins folder: `cd ~/.antseed/plugins && npm rebuild better-sqlite3`. A fix is on its way.

## 5. The Sparks join (head)

```bash
curl -o- https://raw.githubusercontent.com/nvm-sh/nvm/v0.40.3/install.sh | bash
source ~/.nvm/nvm.sh && nvm install 24
npm install -g @antseed/provider-colony-pool
```

The worker can't send the engine's API key yet (coming in the next release as `--engine-key-file`), so a tiny local proxy adds it. Save as `~/tf-key-proxy.py`:

```python
"""Forwards 127.0.0.1:8889 to the engine on 127.0.0.1:8888, adding its API key."""
import http.client, http.server, os
KEY = open(os.path.expanduser("~/.local/state/dsv41-tensorfold/api-key")).read().split()[0]
SKIP = {"host", "authorization", "connection", "transfer-encoding", "content-length"}

class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def handle_any(self):
        body = self.rfile.read(int(self.headers.get("content-length") or 0))
        c = http.client.HTTPConnection("127.0.0.1", 8888, timeout=3600)
        hdrs = {k: v for k, v in self.headers.items() if k.lower() not in SKIP}
        hdrs["Authorization"] = "Bearer " + KEY
        c.request(self.command, self.path, body=body or None, headers=hdrs)
        r = c.getresponse()
        self.send_response(r.status)
        for k, v in r.getheaders():
            if k.lower() not in SKIP: self.send_header(k, v)
        self.send_header("Connection", "close"); self.end_headers()
        try:
            while True:
                chunk = r.read1(65536)
                if not chunk: break
                self.wfile.write(chunk); self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError):
            pass  # the caller hung up: stop reading so the engine stops too
        finally:
            c.close()
        self.close_connection = True
    do_GET = do_POST = handle_any
    def log_message(self, *a): pass

http.server.ThreadingHTTPServer(("127.0.0.1", 8889), H).serve_forever()
```

Then:

```bash
echo 'wss://your.domain/<long-random-secret>/pool' > ~/.spark-pool-url && chmod 600 ~/.spark-pool-url
python3 ~/tf-key-proxy.py &
antseed-pool-worker --pool "$(cat ~/.spark-pool-url)" \
  --services deepseek-v4.1-flash=DeepSeek-V4.1-Flash-1214 \
  --models deepseek-v4.1-flash=Mia-AiLab/DeepSeek-V4.1-Flash-1214-EXL3-v3-2.9bpw@deadcf390b3057d7d4b359ba26dc42fb9a071635 \
  --base-url http://127.0.0.1:8889
```

The pool runs a test request, and the worker joins.

## 6. Use it

In Antseed Desktop, pick `deepseek-v4.1-flash` and choose your seller by its display name (a new seller takes a minute to show up). Or from any OpenAI client through the buyer proxy, with `<peerId>@deepseek-v4.1-flash`.

The seller dashboard (`antseed seller dashboard` on the server, over an SSH tunnel) shows the requests, the worker and the logs.


On the pool server, run the seller as a service and keep its settings in an environment file readable by root only. On the head Spark, run the key proxy and the worker detached, with `--concurrency 4` (the engine's four slots; the default of 1 answers "busy"):

```bash
setsid nohup python3 ~/tf-key-proxy.py > ~/key-proxy.log 2>&1 < /dev/null &
setsid nohup antseed-pool-worker --pool "$(cat ~/.spark-pool-url)" --concurrency 4 ... > ~/worker.log 2>&1 < /dev/null &
```

Neither restarts by itself after a reboot.

**Privacy of Part A:** the recipe writes conversation caches to disk (`SESSIONS=0` in `scripts/local.sh` turns that off), request data crosses the cable between the Sparks unencrypted, and you have root.

---

# Part B: one private Spark

## What it does

At boot, before anyone can log in, the Spark locks itself (no debugger, no reading kernel memory; neither can be undone without a reboot). A service creates a key that exists only in its memory and records its fingerprint in the TPM. Linux records every program that runs into the TPM. The client checks all of that, then encrypts the prompt to that key. The service runs the model itself and talks to it over a private socket.

Tested as root: reading the engine's memory, attaching a debugger or the GPU debugger, swapping in a fake or modified engine, restarting the service for a new key, editing it or adding a startup task and rebooting. All blocked or refused. A kernel rule (`one-spark/guard.bpf.c`, loaded before anyone can log in) also refuses every look into the locked processes: memory, shared memory maps, open files, performance sampling and new tracing programs. It needs `lsm=landlock,lockdown,yama,integrity,apparmor,bpf` on the kernel command line.

## What it does not do

- The sealed service starts from the initrd (measured into PCR 9) and, once `/etc/sealed-enforce` exists, the machine reboots if it does not come up. This closes switching the service off and posing as it, for the ways tried. It has had no outside review.
- The "known good boot" is recorded from your own machine. A stranger has no reason to trust it until someone independent publishes reference values.
- Physical attacks. The Spark has no memory encryption, and its TPM is a separate chip: someone with the box open can tamper with its wires and replay a good boot record.
- Kernel, driver or engine bugs. NVIDIA's open driver source limits GPU memory sharing to the owning process, and its diagnostic dumps contained no GPU memory in a test, but the GPU firmware is closed.
- Code typed into an already-running allowed program leaves no record. The boot locks are what stop it reading memory.
- A scheduled job or admin command after boot can make the check refuse until you reboot.

## 1. Turn the TPM on (screen and keyboard needed)

`sudo systemctl reboot --firmware-setup`, then Advanced, Trusted Computing, **Security Device Support: Enabled**, F4. Check: `ls /dev/tpm0` and `mokutil --sb-state` says SecureBoot enabled.

## 2. Turn program recording on

```bash
echo 'GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX ima_policy=tcb ima_hash=sha256 lsm=landlock,lockdown,yama,integrity,apparmor,bpf"' | sudo tee /etc/default/grub.d/zz-ima.cfg
sudo update-grub
sudo systemctl set-default multi-user.target     # no desktop
sudo apt-get install -y python3-cryptography tpm2-tools clang libbpf-dev
```

## 3. The engine and a model

Use an official TensorFold release (1.5.1 tested). Build its container from the repository's `Dockerfile` (`--build-arg TENSORFOLD_VERSION=1.5.1 --build-arg TARGETARCH=arm64`), then copy the engine out so it runs without Docker:

```bash
id=$(docker create tensorfold:release)
sudo docker cp $id:/opt/tensorfold /opt/sealed-engine
for f in $(docker run --rm --entrypoint sh tensorfold:release -c 'ls /usr/lib/aarch64-linux-gnu/libnccl.so* /usr/local/cuda*/lib64/libcublas*.so*'); do sudo docker cp $id:$f /opt/sealed-engine/lib/; done
docker rm $id && sudo chown -R root:root /opt/sealed-engine
echo /opt/sealed-engine/lib | sudo tee /etc/ld.so.conf.d/sealed-engine.conf && sudo ldconfig
hf download nvidia/Qwen3.8-27B-NVFP4 --local-dir ~/models/hf/Qwen3.8-27B-NVFP4
```

## 4. Install the sealed service

Clone this repository on the Spark and go to `one-spark/`. Set `MODEL` and `MODEL_NAME` at the top of `server.py` (`@HOME@` is replaced with your home folder), run `sudo ../list-shortcuts.py > shortcuts.txt`, then:

```bash
./install.sh && sudo reboot          # first boot: the service starts but is not yet required
systemctl is-active sealed                          # must say active before you go on
sudo touch /etc/sealed-enforce && sudo update-initramfs -u && sudo update-grub && sudo reboot
```

## 5. Record a good boot, then use it

On your own computer (Python with `cryptography`):

```bash
python verify.py enroll <spark-address>
# reboot the Spark
python verify.py run <spark-address> "your prompt"
```

The first line of output says `VERIFIED`, or `REFUSED` with the reason.

## If it will not boot

DGX OS skips the boot menu, so you cannot edit the kernel line at the keyboard. Keep a way in before you turn enforcement on: a USB rescue stick, or network boot from a second machine (firmware, Save & Exit, Boot Override, PXE) serving a `grub.cfg` that boots the installed kernel with `sealed.off`. Afterwards put the disk first again with `efibootmgr -o`.

## Undo

```bash
sudo rm /etc/sealed-enforce /etc/initramfs-tools/hooks/sealed /etc/initramfs-tools/scripts/init-bottom/sealed && sudo update-initramfs -u && sudo rm /etc/default/grub.d/zz-ima.cfg /etc/ima/ima-policy && sudo update-grub && sudo reboot
```

# Part C: two Sparks, private

DeepSeek split over both, working on 2026-12-30. Code and the exact bring-up order: `two-spark/README.md`. It needs your recipe's engine plus `0900-tp-encrypt-link.patch` and `0901-rank-secret-fd.patch`, run without Docker from `/opt/sealed-tp2`.

Before enforcing on either Spark, set up network rescue on the other one and test it: DGX OS has no boot menu. Join the two ethernet ports with a cable and leave it there.

Expect three or four recording rounds. A boot script that only sometimes runs can make the check refuse; look at what it is, then record again. Each Spark's TPM certificate may come from a different Nuvoton intermediate: fetch the one named in the certificate.

Cost measured here: replies as fast as before, long prompts about 60% slower to read.

## Not done yet

- **Outside review.** Nobody but its authors has tried to break it.
- **Colony support:** a pool worker can relay sealed requests to the two-Spark setup (`two-spark/README.md`, "Serving a Colony pool"), but the pool can't yet carry the proof to buyers, so it is not private through a pool. One private Spark is used directly only.
- **Published reference values** and a reproducible setup, so a stranger can check your Sparks.
