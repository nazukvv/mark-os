#!/usr/bin/env python3
"""Fail-closed check that a Mark-OS payload root filesystem enforces signed updates.

Reads files only (the payload is never executed). Mirrors the containers/image
rules used by bootc/ostree-ext (skopeo image proxy):
  * policy.json: /etc/containers/policy.json, else /usr/share/containers/policy.json;
    for docker://REPO:TAG the first existing scope of REPO:TAG, REPO, parent
    namespaces, host, *.domain wildcards, "" wins; else the top-level "default".
  * registries.d: drop-ins from /usr/share/containers/registries{.d,.rootful.d}
    overridden by same-named files in /etc/containers/registries{.d,.rootful.d};
    a namespace defined in two files is a fatal containers/image error.
Requirements (build_files/signing.sh, task 006): the effective scope is exactly
REPO, every requirement is sigstoreSigned with matchRepository and keys equal to
the checkout's cosign.pub, the default is not insecureAcceptAnything, and
use-sigstore-attachments is true for REPO.
"""
import argparse
import base64
import json
import os
import posixpath
import stat
import sys

import yaml

HINT = ("Rebuild and publish the Mark-OS image with build_files/signing.sh "
        "(task 006) via build.yml before building the ISO.")
errors = []


def fail(msg):
    errors.append(msg)
    print(f"::error::payload policy: {msg}")


def resolve(root, path, hops=40):
    """Resolve PATH inside ROOT, following symlinks as if ROOT were /."""
    parts = [p for p in path.split("/") if p]
    cur = "/"
    while parts:
        part = parts.pop(0)
        if part == "..":
            cur = posixpath.dirname(cur) or "/"
            continue
        if part == ".":
            continue
        nxt = posixpath.join(cur, part)
        host = os.path.join(root, nxt.lstrip("/"))
        if os.path.islink(host):
            hops -= 1
            if hops < 0:
                raise OSError(f"too many symlinks resolving {path}")
            target = os.readlink(host)
            base = "/" if target.startswith("/") else cur
            parts = [p for p in posixpath.join(base, target).split("/") if p] + parts
            cur = "/"
            continue
        cur = nxt
    return os.path.join(root, cur.lstrip("/"))


def read_text(root, path):
    with open(resolve(root, path), encoding="utf-8") as f:
        return f.read()


PEM_BEGIN, PEM_END = "-----BEGIN PUBLIC KEY-----", "-----END PUBLIC KEY-----"


def pem_der(text):
    """DER bytes of exactly one PEM "PUBLIC KEY" block (strict base64, nothing else)."""
    lines = [l.strip() for l in text.strip().splitlines()]
    if len(lines) < 3 or lines[0] != PEM_BEGIN or lines[-1] != PEM_END:
        raise ValueError('expected exactly one PEM "PUBLIC KEY" block')
    body = "".join(lines[1:-1])
    if "-----" in body:
        raise ValueError('more than one PEM block; expected exactly one "PUBLIC KEY" block')
    if not body:
        raise ValueError("empty PEM body")
    der = base64.b64decode(body, validate=True)  # binascii.Error (a ValueError) on bad base64
    if not der:
        raise ValueError("empty PEM body")
    return der


def candidates(repo, tag):
    """containers/image docker scope order for REPO:TAG (policy and registries.d)."""
    res = [f"{repo}:{tag}"]
    name = repo
    while True:
        res.append(name)
        if "/" not in name:
            break
        name = name.rsplit("/", 1)[0]
    host = name.split(":", 1)[0]
    while "." in host:
        host = host.split(".", 1)[1]
        res.append("*." + host)
    return res


def check_policy(root, repo, tag, key_der):
    for path in ("/etc/containers/policy.json", "/usr/share/containers/policy.json"):
        if os.path.exists(resolve(root, path)):
            break
    else:
        fail(f"no containers policy.json in the payload. {HINT}")
        return
    print(f"effective policy file: {path}")
    try:
        policy = json.loads(read_text(root, path))
    except (OSError, ValueError) as e:
        fail(f"cannot parse {path}: {e}")
        return

    default = policy.get("default") or []
    if not default or any(r.get("type") == "insecureAcceptAnything" for r in default):
        fail(f'{path}: top-level "default" is empty or insecureAcceptAnything; '
             "bootc --enforce-container-sigpolicy refuses it")

    scopes = (policy.get("transports") or {}).get("docker") or {}
    order = candidates(repo, tag) + [""]
    effective = next((s for s in order if s in scopes), None)
    print(f"effective docker scope for {repo}:{tag}: {effective!r}")
    if effective != repo:
        shown = "top-level default" if effective is None else repr(effective)
        fail(f"{path}: {repo}:{tag} is governed by {shown}, not by a {repo!r} scope. {HINT}")
        return

    reqs = scopes[repo]
    if not reqs:
        fail(f"{path}: scope {repo!r} has no requirements")
    for i, req in enumerate(reqs):
        where = f"{path}: scope {repo!r} requirement {i}"
        if req.get("type") != "sigstoreSigned":
            fail(f"{where} is {req.get('type')!r}, expected sigstoreSigned")
            continue
        if (req.get("signedIdentity") or {}).get("type") != "matchRepository":
            fail(f"{where}: signedIdentity {req.get('signedIdentity')!r}, expected matchRepository "
                 "(build.yml signs the repository without a tag)")
        if "fulcio" in req or "pki" in req:
            fail(f"{where} uses fulcio/pki instead of the Mark-OS public key")
        keys = []
        for p in ([req["keyPath"]] if "keyPath" in req else []) + list(req.get("keyPaths") or []):
            try:
                keys.append((p, pem_der(read_text(root, p))))
            except (OSError, ValueError) as e:
                fail(f"{where}: key {p} unreadable in payload: {e}")
        for j, d in enumerate(([req["keyData"]] if "keyData" in req else []) + list(req.get("keyDatas") or [])):
            try:
                keys.append((f"keyData[{j}]", pem_der(base64.b64decode(d).decode())))
            except (ValueError, UnicodeDecodeError) as e:
                fail(f"{where}: keyData[{j}] invalid: {e}")
        if not keys:
            fail(f"{where} has no public key")
        for name, der in keys:
            if der != key_der:
                fail(f"{where}: key {name} differs from the checkout cosign.pub")
            else:
                print(f"{where}: key {name} matches cosign.pub")


def check_attachments(root, repo, tag):
    files = {}
    for d in ("/usr/share/containers/registries.d", "/usr/share/containers/registries.rootful.d",
              "/etc/containers/registries.d", "/etc/containers/registries.rootful.d"):
        host = resolve(root, d)
        if os.path.isdir(host):
            for n in sorted(os.listdir(host)):
                # like containers/image: every non-directory entry (by lstat, so symlinks
                # count) ending in .yaml; it is read later through resolve() inside the
                # payload, and an unreadable target is an error, as in containers/image
                if n.endswith(".yaml") and not stat.S_ISDIR(os.lstat(os.path.join(host, n)).st_mode):
                    files[n] = posixpath.join(d, n)   # later (/etc) wins over /usr/share
    docker, default_docker, origin = {}, None, {}
    for n in sorted(files):
        try:
            cfg = yaml.safe_load(read_text(root, files[n])) or {}
        except (OSError, yaml.YAMLError) as e:
            fail(f"cannot parse {files[n]}: {e}")
            continue
        if cfg.get("default-docker") is not None:
            if default_docker is not None:
                fail(f'"default-docker" defined in two registries.d files ({files[n]})')
            default_docker = cfg["default-docker"]
        for ns, val in (cfg.get("docker") or {}).items():
            if ns in docker:
                fail(f'registries.d namespace {ns!r} defined in {origin[ns]} and {files[n]} '
                     "(containers/image refuses this)")
            docker[ns], origin[ns] = val or {}, files[n]
    for ns in candidates(repo, tag):
        if ns in docker and docker[ns].get("use-sigstore-attachments") is not None:
            value, src = docker[ns]["use-sigstore-attachments"], f"{origin[ns]} ({ns})"
            break
    else:
        value = (default_docker or {}).get("use-sigstore-attachments", False)
        src = "default-docker" if default_docker else "built-in default"
    print(f"use-sigstore-attachments for {repo}:{tag}: {value} from {src}")
    if value is not True:
        fail(f"use-sigstore-attachments is not enabled for {repo} ({src}); "
             f"Cosign signatures would not be fetched. {HINT}")


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", required=True, help="mounted payload root filesystem")
    ap.add_argument("--key", required=True, help="cosign.pub from the checkout")
    ap.add_argument("--repo", required=True, help="e.g. ghcr.io/nazukvv/mark-os")
    ap.add_argument("--tag", default="latest")
    a = ap.parse_args()
    try:
        with open(a.key, encoding="utf-8") as f:
            key_der = pem_der(f.read())
    except (OSError, ValueError) as e:
        fail(f"checkout key {a.key} unreadable: {e}")
        return 1
    try:
        check_policy(a.root, a.repo, a.tag, key_der)
        check_attachments(a.root, a.repo, a.tag)
    except Exception as e:  # fail closed on anything unexpected
        fail(f"unexpected error: {e!r}")
    if errors:
        print(f"payload update policy: FAILED ({len(errors)} problem(s))")
        return 1
    print("payload update policy: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
