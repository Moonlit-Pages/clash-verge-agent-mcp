#!/usr/bin/env python3
"""Local user-facing probe for regression, without editing settings or auto-proxying."""
import argparse, hashlib, json, os, socket, ssl, time, urllib.parse, urllib.request

def tls_peer(build_socket, host, port):
    ctx = ssl.create_default_context()
    with ctx.wrap_socket(build_socket(timeout=8), server_hostname=host) as s:
        s.do_handshake()
        cert = s.getpeercert(binary_form=True)
        return {"servername": host, "peer_subject": s.getpeercert() and dict(x[0] for x in s.getpeercert().get("subject", [])),
                "tls_version": s.version(), "certificate_sha256": hashlib.sha256(cert).hexdigest()}

def inspect(url, via_proxy, timeout):
    p = urllib.parse.urlsplit(url)
    if p.scheme not in ("https", "http") or not p.hostname or p.username or p.password:
        raise ValueError("Only http(s) URLs without embedded credentials are accepted.")
    port = p.port or (443 if p.scheme == "https" else 80)
    if via_proxy:
        if not 1 <= via_proxy <= 65535: raise ValueError("Invalid local proxy port")
        s = socket.create_connection(("127.0.0.1", via_proxy), timeout)
        # For TLS the hostname is preserved; the IP is a CONNECT proxy, not a
        # DNS or TLS-termination authority. Measure only control-plane responses.
        host_header = p.hostname if port == (443 if p.scheme == "https" else 80) else f"{p.hostname}:{port}"
        s.sendall(f"CONNECT {host_header} HTTP/1.1\r\nHost: {host_header}\r\n\r\n".encode("ascii"))
        hdr = b""
        while b"\r\n\r\n" not in hdr and len(hdr) < 8192: hdr += s.recv(4096)
        if not hdr.startswith(b"HTTP/1.1 200 ") and not hdr.startswith(b"HTTP/1.0 200 "):
            s.close(); raise ValueError("CONNECT rejected")
        if hdr.split(b"\r\n\r\n",1)[1]: s.close(); raise ValueError("Premature proxy payload")
        with s:
            if p.scheme == "https": tls_peer(lambda **k: s, p.hostname, port)
        return {"url": url, "proxy": "loopback", "tls_handshake": True}
    with socket.create_connection((p.hostname, port), timeout=max(0.2,timeout-.2)) as s:
        if p.scheme == "https": tls_peer(lambda **k: s, p.hostname, port)
    return {"url": url, "proxy": "direct", "tls_handshake": True}

def query(url, via_proxy, timeout):
    parsed=urllib.parse.urlsplit(url)
    if parsed.scheme not in ("https","http") or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("Only http(s) URLs without embedded credentials are accepted.")
    handlers=[urllib.request.ProxyHandler({"http":f"http://127.0.0.1:{via_proxy}", "https":f"http://127.0.0.1:{via_proxy}"} if via_proxy else {})]
    with urllib.request.build_opener(*handlers).open(urllib.request.Request(url,headers={"User-Agent":"verifier-local/0.1"}), timeout=timeout) as r:
        raw=r.read(65537)
        if len(raw)>65536: raise ValueError("Response exceeds local inspection limit.")
        return {"url":url,"status":r.status,"body":raw.decode("utf-8","replace")}

def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ["baseline", "verify"]:
        p = sub.add_parser(name)
        p.add_argument("--url", action="append", required=True)
        p.add_argument("--proxy-port", type=int)
        p.add_argument("--query-url", action="append", default=[], help="Explicit user-selected control endpoint. Do not send private account data to an arbitrary URL.")
        p.add_argument("--timeout", type=float, default=8)
        p.add_argument("--json")
    opts = parser.parse_args()
    observed = {
        "time": time.time(), "zone": os.environ.get("TZ"), "locale_lc_all": os.environ.get("LC_ALL"),
        "locale_lang": os.environ.get("LANG", "").split(".",1)[0],
        "proxy_env_names": [k for k in ["HTTP_PROXY","HTTPS_PROXY","ALL_PROXY","http_proxy","https_proxy","all_proxy"] if os.environ.get(k)],
        "tls": [],
    }
    for url in opts.url:
        row = inspect(url, opts.proxy_port if opts.cmd == "verify" else None, opts.timeout)
        # Raw certificate presence does not reveal account/profile or client IP.
        observed["tls"].append(row)
    for url in opts.query_url:
        observed.setdefault("queries",[]).append(query(url, opts.proxy_port if opts.cmd == "verify" else None, opts.timeout))
    out = json.dumps(observed, ensure_ascii=False, indent=2)
    if opts.json:
        with open(opts.json, "w", encoding="utf-8") as f: f.write(out+"\n")
    print(out)
if __name__ == "__main__": main()
