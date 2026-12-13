"""Recover a SEC-Bench image's missing layers from local stores and a mirror.

Motivation: in this environment Docker Hub is unreachable and public registry
mirrors stall on large layers. Verified layer blobs can be salvaged from the
previous containerd content store or the earlier range-download cache; the small
remainder is fetched from an anonymous range-capable mirror and imported through
containerd's digest-checked ingestion API.

Only public official SEC-Bench repositories are accepted. Every imported blob is
SHA-256 verified before ingestion.
"""
import argparse
import concurrent.futures
import hashlib
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path
from uuid import uuid4

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--repository", required=True)
parser.add_argument("--manifest", type=Path, required=True)
parser.add_argument("--mirror", default="https://docker.1panel.live")
parser.add_argument("--old-store", type=Path, default=Path("/mnt/oldvfl"))
parser.add_argument("--content-store", type=Path,
                    default=Path("/var/lib/vulnfixloop/containerd/io.containerd.content.v1.content/blobs/sha256"))
parser.add_argument("--work-dir", type=Path,
                    default=Path("/var/lib/vulnfixloop/layer-downloads"))
parser.add_argument("--workers", type=int, default=8)
parser.add_argument("--chunk-mb", type=int, default=4)
args = parser.parse_args()

if not args.repository.startswith("hwiwonlee/secb.eval.x86_64."):
    raise SystemExit("Only the public official SEC-Bench repositories are allowed")
if any(c not in "abcdefghijklmnopqrstuvwxyz0123456789._-/" for c in args.repository):
    raise SystemExit("Unexpected repository characters")

manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
layers = [layer for layer in manifest.get("layers", []) if layer["size"] > 0]
old_blobs = args.old_store / "containerd/io.containerd.content.v1.content/blobs/sha256"
old_cache = args.old_store / "registry-cache"
args.content_store.mkdir(parents=True, exist_ok=True)
args.work_dir.mkdir(parents=True, exist_ok=True)
chunk_size = args.chunk_mb * 1024 * 1024


def digest_file(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def ingest(path: Path, digest: str, size: int) -> None:
    if path.stat().st_size != size:
        raise ValueError(f"size mismatch before ingest: {path}")
    with path.open("rb") as stream:
        subprocess.run(
            ["ctr", "-n", "moby", "content", "ingest",
             "--expected-size", str(size), "--expected-digest", digest,
             f"vfl-recovered-{uuid4().hex}"],
            stdin=stream, check=True, timeout=600)


def already_present(hex_digest: str, size: int) -> bool:
    target = args.content_store / hex_digest
    return target.exists() and target.stat().st_size == size


def salvaged(hex_digest: str, size: int) -> Path | None:
    for folder in (old_blobs, old_cache):
        candidate = folder / hex_digest
        if candidate.is_file() and candidate.stat().st_size == size:
            return candidate
    return None


def download_chunk(layer: dict, offset: int, length: int) -> Path:
    hex_digest = layer["digest"].split(":", 1)[1]
    folder = args.work_dir / f"{hex_digest}.parts"
    folder.mkdir(parents=True, exist_ok=True)
    target = folder / str(offset)
    if target.exists() and target.stat().st_size == length:
        return target
    url = f"{args.mirror}/v2/{args.repository}/blobs/{layer['digest']}"
    partial = target.with_suffix(".partial")
    partial.unlink(missing_ok=True)
    for attempt in range(8):
        have = partial.stat().st_size if partial.exists() else 0
        if have == length:
            partial.replace(target)
            return target
        if have > length:
            raise ValueError("corrupt partial chunk length")
        temporary = target.with_suffix(".transfer")
        result = subprocess.run(
            ["curl", "--silent", "--show-error", "--fail", "--location",
             "--max-time", "90",
             "--range", f"{offset + have}-{offset + length - 1}",
             "--output", str(temporary), "--write-out", "%{http_code}", url],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=100,
            check=False)
        if result.returncode in {0, 18, 28} and result.stdout.strip() == "206":
            received = temporary.read_bytes() if temporary.exists() else b""
            if 0 < len(received) <= length - have:
                with partial.open("ab") as output:
                    output.write(received)
        temporary.unlink(missing_ok=True)
        time.sleep(min(2 ** attempt, 8))
    raise RuntimeError(f"range download failed: {hex_digest[:16]} offset={offset}")


def main() -> int:
    to_download: list[dict] = []
    imported = 0
    for layer in layers:
        digest = layer["digest"]
        hex_digest = digest.split(":", 1)[1]
        size = layer["size"]
        if already_present(hex_digest, size):
            continue
        source = salvaged(hex_digest, size)
        if source is not None:
            if digest_file(source) != hex_digest:
                print(f"skip corrupt salvaged blob: {hex_digest[:16]}", flush=True)
            else:
                ingest(source, digest, size)
                imported += 1
                print(f"imported from local store: {hex_digest[:16]} ({size/2**20:.1f} MiB)", flush=True)
                continue
        to_download.append(layer)

    total_missing = sum(layer["size"] for layer in to_download)
    print(json.dumps({"layers": len(layers), "imported_local": imported,
                      "download_layers": len(to_download),
                      "download_bytes": total_missing}), flush=True)

    failures = []
    for layer in to_download:
        hex_digest = layer["digest"].split(":", 1)[1]
        size = layer["size"]
        folder = args.work_dir / f"{hex_digest}.parts"
        tasks = []
        for offset in range(0, size, chunk_size):
            tasks.append((offset, min(chunk_size, size - offset)))
        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
                futures = [pool.submit(download_chunk, layer, offset, length)
                           for offset, length in tasks]
                for future in concurrent.futures.as_completed(futures):
                    future.result()
            assembled = args.work_dir / hex_digest
            with assembled.open("wb") as output:
                for offset in range(0, size, chunk_size):
                    output.write((folder / str(offset)).read_bytes())
            if assembled.stat().st_size != size or digest_file(assembled) != hex_digest:
                raise ValueError("assembled layer checksum mismatch")
            ingest(assembled, layer["digest"], size)
            assembled.unlink()
            shutil.rmtree(folder, ignore_errors=True)
            print(f"downloaded+verified: {hex_digest[:16]} ({size/2**20:.1f} MiB)", flush=True)
        except Exception as exc:  # keep going; report remaining layers at the end
            failures.append((hex_digest, size, str(exc)))
            print(f"FAILED {hex_digest[:16]}: {exc}", flush=True)

    print(json.dumps({"failures": [{"digest": d, "size": s, "error": e}
                                   for d, s, e in failures]}, ensure_ascii=False))
    print("recovery complete", flush=True)
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
