"""Range-download public Docker layers and import ONLY after SHA-256 validation.

Optional recovery for stalled registry streams. No account login or saved tokens.
Uses the official Docker Registry, anonymous repository-scoped tokens in memory,
and containerd's own size/digest-checked content ingestion API.
"""
import argparse
import concurrent.futures
import hashlib
import json
import subprocess
import threading
import time
import urllib.request
from pathlib import Path
from uuid import uuid4

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--repository", required=True)
parser.add_argument("--manifest", type=Path, required=True)
parser.add_argument("--workers", type=int, default=24)
args = parser.parse_args()
if not args.repository.startswith("hwiwonlee/secb.eval.x86_64.") or any(c not in "abcdefghijklmnopqrstuvwxyz0123456789._-/" for c in args.repository):
    raise ValueError("Only the public official SEC-Bench repositories are allowed")
cache = Path("/var/lib/vulnfixloop/registry-cache")
cache.mkdir(exist_ok=True)
store = Path("/var/lib/vulnfixloop/containerd/io.containerd.content.v1.content/blobs/sha256")
manifest = json.loads(args.manifest.read_text())
lock = threading.Lock()
token, issued = "", 0.0


class Redirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        result = super().redirect_request(req, fp, code, msg, headers, newurl)
        if result is not None:
            result.remove_header("Authorization")
        return result


opener = urllib.request.build_opener(Redirect)


def get_token():
    global token, issued
    with lock:
        if not token or time.monotonic() - issued > 120:
            url = f"https://auth.docker.io/token?service=registry.docker.io&scope=repository:{args.repository}:pull"
            with opener.open(url, timeout=20) as response:
                token = json.load(response)["token"]
            issued = time.monotonic()
        return token


def digest_file(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


layers = []
tasks = []
chunk_size = 4 * 1024 * 1024
for layer in manifest["layers"]:
    digest, size = layer["digest"], layer["size"]
    algorithm, hex_digest = digest.split(":")
    if algorithm != "sha256" or len(hex_digest) != 64 or any(c not in "0123456789abcdef" for c in hex_digest):
        raise ValueError("Invalid official layer digest")
    if size < 32 * 1024 * 1024:
        continue
    existing = store / hex_digest
    if existing.exists() and existing.stat().st_size == size and digest_file(existing) == hex_digest:
        print("Already cached:", digest[:24], flush=True)
        continue
    parts = cache / f"{hex_digest}.parts"
    parts.mkdir(exist_ok=True)
    layers.append((layer, parts))
    for offset in range(0, size, chunk_size):
        length = min(chunk_size, size-offset)
        target = parts / str(offset)
        if not target.exists() or target.stat().st_size != length:
            tasks.append((layer, offset, length, target))


def download(task):
    layer, offset, length, target = task
    last_error = None
    for attempt in range(5):
        try:
            partial = target.with_suffix(".partial")
            have = partial.stat().st_size if partial.exists() else 0
            if have == length:
                partial.replace(target)
                return
            if have > length:
                raise ValueError("Invalid cached partial length")
            temporary = target.with_suffix(".transfer")
            headers = target.with_suffix(".headers")
            # curl enforces an absolute deadline; socket-idle deadlines can leave
            # a trickling response open indefinitely. The anonymous token travels
            # on stdin, never argv or a saved curl configuration.
            result = subprocess.run([
                "curl", "--silent", "--show-error", "--fail", "--location", "--max-time", "120",
                "--range", f"{offset+have}-{offset+length-1}", "--output", str(temporary),
                "--dump-header", str(headers), "--write-out", "%{http_code}", "--config", "-",
                f"https://registry-1.docker.io/v2/{args.repository}/blobs/{layer['digest']}",
            ], input=f'header = "Authorization: Bearer {get_token()}"\n', text=True,
               stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=130, check=False)
            expected = f"bytes {offset+have}-{offset+length-1}/{layer['size']}"
            received = [line.split(":", 1)[1].strip() for line in headers.read_text().splitlines()
                        if line.lower().startswith("content-range:")] if headers.exists() else []
            headers.unlink(missing_ok=True)
            if result.returncode not in {0, 18, 28} or result.stdout.strip() != "206" or received != [expected]:
                raise ValueError(f"Range transfer failed: curl={result.returncode}")
            received_size = temporary.stat().st_size
            if not 0 < received_size <= length-have:
                raise ValueError("Truncated range response")
            with partial.open("ab") as output:
                output.write(temporary.read_bytes())
            temporary.unlink()
            if partial.stat().st_size != length:
                print(f"Resumed prefix: {layer['digest'][:24]} offset={offset} bytes={partial.stat().st_size}/{length}", flush=True)
                continue
            partial.replace(target)
            return
        except Exception as exc:
            last_error = type(exc).__name__
            print(f"Retry {attempt+1}: {layer['digest'][:24]} offset={offset} error={last_error} status={getattr(exc, 'code', None)}", flush=True)
            time.sleep(min(2**attempt, 8))
    raise RuntimeError(f"Range failed: {layer['digest'][:24]} offset={offset} ({last_error})")


print(json.dumps({"missing_large_layers": len(layers), "ranges": len(tasks), "workers": args.workers}), flush=True)
with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
    futures = [pool.submit(download, task) for task in tasks]
    for done, future in enumerate(concurrent.futures.as_completed(futures), 1):
        future.result()
        if done % 8 == 0 or done == len(futures):
            print(f"Validated ranges: {done}/{len(futures)}", flush=True)

for layer, parts in layers:
    hex_digest = layer["digest"].split(":")[1]
    blob = cache / hex_digest
    with blob.open("wb") as output:
        for offset in range(0, layer["size"], chunk_size):
            output.write((parts / str(offset)).read_bytes())
    if blob.stat().st_size != layer["size"] or digest_file(blob) != hex_digest:
        raise ValueError("Layer checksum mismatch; refusing to import")
    with blob.open("rb") as stream:
        subprocess.run(["ctr", "-n", "moby", "content", "ingest", "--expected-size", str(layer["size"]),
                        "--expected-digest", layer["digest"], f"vfl-verified-{uuid4().hex}"],
                       stdin=stream, check=True, timeout=120)
    print("Imported verified official layer:", layer["digest"], flush=True)
print("Large-layer cache recovery completed", flush=True)
