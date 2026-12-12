"""Keep the existing WSL HTTP proxy in Docker's root-only daemon config."""
import json
import os
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

path = Path("/etc/docker/daemon.json")
config = json.loads(path.read_text())
proxies = {}
for key, env in (("http-proxy", "HTTP_PROXY"), ("https-proxy", "HTTPS_PROXY")):
    value = os.environ.get(env) or os.environ.get(env.lower())
    if value:
        parsed = urlsplit(value)
        if (parsed.username is not None or parsed.password is not None or parsed.query or parsed.fragment
                or parsed.path not in {"", "/"} or parsed.scheme not in {"http", "https"} or not parsed.hostname):
            raise ValueError("Refusing to persist credentials or extra proxy URL data")
        host = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
        endpoint = host + (f":{parsed.port}" if parsed.port is not None else "")
        proxies[key] = urlunsplit((parsed.scheme, endpoint, "", "", ""))
if proxies:
    config["proxies"] = proxies
    path.write_text(json.dumps(config, indent=2) + "\n")
    path.chmod(0o600)
print("Docker proxy configured:", bool(proxies))
