#!/usr/bin/env python3
"""Regression tests for check_payload_policy.py (task 008).

Run on Linux with python3 + PyYAML (real symlinks are created):
    python3 .github/scripts/test_check_payload_policy.py
The Mark-OS key defaults to ../../cosign.pub; override with MARKOS_COSIGN_PUB.
Each case builds a minimal payload tree and runs the checker as a subprocess.
"""
import base64
import json
import os
import subprocess
import sys
import tempfile
import unittest
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
CHECKER = os.path.join(HERE, "check_payload_policy.py")
KEY = os.environ.get("MARKOS_COSIGN_PUB", os.path.join(HERE, "..", "..", "cosign.pub"))
REPO = "ghcr.io/nazukvv/mark-os"
SCOPE_KEY = "/usr/lib/pki/containers/mark-os.pub"

# Unrelated P-256 public key (private half discarded) used as "another key".
OTHER_PUB = """-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE/bdXIbZs4XqkJ6qZbV93XUF0Pghq
w0CoePLB2mEcZyTLuwqLr+UZCLcmi5zFREp79e6AttZusmA46bk5Wg616Q==
-----END PUBLIC KEY-----
"""

AURORA_POLICY = {
    "default": [{"type": "reject"}],
    "transports": {"docker": {
        "ghcr.io/ublue-os": [{"type": "sigstoreSigned",
                              "keyPaths": ["/usr/lib/pki/containers/ublue-os.pub"],
                              "signedIdentity": {"type": "matchRepository"}}],
        "": [{"type": "insecureAcceptAnything"}],
    }},
}


def attachments_yaml(value=True, ns=REPO):
    return f"docker:\n  {ns}:\n    use-sigstore-attachments: {'true' if value else 'false'}\n"


def relabel(pem, label):
    """Same key bytes under another PEM label."""
    body = pem.strip().splitlines()[1:-1]
    return "\n".join([f"-----BEGIN {label}-----", *body, f"-----END {label}-----", ""])


class PayloadTree:
    """Payload root with the pre-006 Aurora policy; .apply_006() adds signing.sh's result."""

    def __init__(self, tmp):
        self.root = tmp
        for d in ("usr/share/containers/registries.d", "etc/containers/registries.d",
                  "usr/lib/pki/containers"):
            os.makedirs(self.path(d), exist_ok=True)
        self.write_json("/usr/share/containers/policy.json", AURORA_POLICY)
        self.write("/etc/containers/registries.d/ublue-os.yaml", attachments_yaml(True, "ghcr.io/ublue-os"))

    def path(self, p):
        return os.path.join(self.root, p.lstrip("/"))

    def write(self, p, text):
        os.makedirs(os.path.dirname(self.path(p)), exist_ok=True)
        with open(self.path(p), "w", encoding="utf-8") as f:
            f.write(text)

    def write_json(self, p, obj):
        self.write(p, json.dumps(obj))

    def read_json(self, p):
        with open(self.path(p), encoding="utf-8") as f:
            return json.load(f)

    def edit_policy(self, fn, p="/usr/share/containers/policy.json"):
        j = self.read_json(p)
        fn(j)
        self.write_json(p, j)

    def apply_006(self):
        with open(KEY, encoding="utf-8") as f:
            self.write(SCOPE_KEY, f.read())
        self.edit_policy(lambda j: j["transports"]["docker"].__setitem__(REPO, [{
            "type": "sigstoreSigned", "keyPaths": [SCOPE_KEY],
            "signedIdentity": {"type": "matchRepository"}}]))
        self.write("/etc/containers/registries.d/mark-os.yaml", attachments_yaml(True))
        return self

    def scope(self, j):
        return j["transports"]["docker"][REPO][0]


class CheckerTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.t = PayloadTree(os.path.join(self._tmp.name, "root"))   # checkout keys go next to it

    def tearDown(self):
        self._tmp.cleanup()

    def run_checker(self, key=KEY, tag="latest"):
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        return subprocess.run([sys.executable, CHECKER, "--root", self.t.root, "--key", key,
                               "--repo", REPO, "--tag", tag],
                              capture_output=True, text=True, env=env)

    def assertOK(self, **kw):
        r = self.run_checker(**kw)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("payload update policy: OK", r.stdout)

    def assertFails(self, needle, **kw):
        r = self.run_checker(**kw)
        self.assertNotEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("::error::", r.stdout)
        self.assertIn(needle, r.stdout)

    def other_key_file(self, text=OTHER_PUB):
        p = os.path.join(self._tmp.name, f"checkout-{uuid.uuid4().hex}.pub")
        with open(p, "w", encoding="utf-8") as f:
            f.write(text)
        return p

    # --- task 008 baseline (T1-T16) ----------------------------------------------------
    def test_t01_006_layout_ok(self):
        self.t.apply_006()
        self.assertOK()

    def test_t02_old_aurora_policy_fails(self):
        self.assertFails("governed by ''")

    def test_t03_checkout_key_differs(self):
        self.t.apply_006()
        self.assertFails("differs from the checkout cosign.pub", key=self.other_key_file())

    def test_t04_extra_foreign_key(self):
        self.t.apply_006()
        self.t.write("/usr/lib/pki/containers/other.pub", OTHER_PUB)
        self.t.edit_policy(lambda j: self.t.scope(j)["keyPaths"].append("/usr/lib/pki/containers/other.pub"))
        self.assertFails("other.pub differs from the checkout cosign.pub")

    def test_t05_match_exact_identity(self):
        self.t.apply_006()
        self.t.edit_policy(lambda j: self.t.scope(j).__setitem__("signedIdentity", {"type": "matchExact"}))
        self.assertFails("expected matchRepository")

    def test_t06_tag_scope_overrides_repo(self):
        self.t.apply_006()
        self.t.edit_policy(lambda j: j["transports"]["docker"].__setitem__(
            f"{REPO}:latest", [{"type": "insecureAcceptAnything"}]))
        self.assertFails(f"governed by '{REPO}:latest'")

    def test_t07_etc_policy_shadows_usr_share(self):
        self.t.apply_006()
        self.t.write_json("/etc/containers/policy.json", AURORA_POLICY)
        self.assertFails("/etc/containers/policy.json")

    def test_t08_attachments_missing(self):
        self.t.apply_006()
        os.remove(self.t.path("/etc/containers/registries.d/mark-os.yaml"))
        self.assertFails("use-sigstore-attachments is not enabled")

    def test_t09_namespace_in_two_files(self):
        self.t.apply_006()
        self.t.write("/usr/share/containers/registries.d/dup.yaml", attachments_yaml(True))
        self.assertFails("defined in")

    def test_t10_etc_same_name_disables_attachments(self):
        self.t.apply_006()
        os.rename(self.t.path("/etc/containers/registries.d/mark-os.yaml"),
                  self.t.path("/usr/share/containers/registries.d/mark-os.yaml"))
        self.t.write("/etc/containers/registries.d/mark-os.yaml", attachments_yaml(False))
        self.assertFails("use-sigstore-attachments is not enabled")

    def test_t11_insecure_default(self):
        self.t.apply_006()
        self.t.edit_policy(lambda j: j.__setitem__("default", [{"type": "insecureAcceptAnything"}]))
        self.assertFails('"default" is empty or insecureAcceptAnything')

    def test_t12_symlinks_inside_payload_ok(self):
        self.t.apply_006()
        os.makedirs(self.t.path("/opt/keys"))
        os.rename(self.t.path(SCOPE_KEY), self.t.path("/opt/keys/k.pub"))
        os.symlink("/opt/keys/k.pub", self.t.path(SCOPE_KEY))            # absolute
        p = "/usr/share/containers/policy.json"
        os.rename(self.t.path(p), self.t.path(p + ".real"))
        os.symlink("policy.json.real", self.t.path(p))                     # relative
        self.assertOK()

    def test_t13_unparsable_policy(self):
        self.t.apply_006()
        self.t.write("/usr/share/containers/policy.json", "{broken")
        self.assertFails("cannot parse /usr/share/containers/policy.json")

    def test_t14_checkout_key_missing(self):
        self.t.apply_006()
        self.assertFails("unreadable", key=os.path.join(self._tmp.name, "missing.pub"))

    def test_t15_keypath_missing_in_payload(self):
        self.t.apply_006()
        self.t.edit_policy(lambda j: self.t.scope(j).__setitem__("keyPaths", ["/usr/lib/pki/containers/absent.pub"]))
        self.assertFails("unreadable in payload")

    def test_t16_permissive_parent_namespace_ok(self):
        self.t.apply_006()
        self.t.edit_policy(lambda j: j["transports"]["docker"].__setitem__(
            "ghcr.io/nazukvv", [{"type": "insecureAcceptAnything"}]))
        self.assertOK()

    # --- Codex review 1: registries.d entries are resolved inside the payload ----------
    def abs_target(self):
        """An absolute path that exists only inside the payload, never on the checker host."""
        target = f"/mark-os-test-{uuid.uuid4().hex}.yaml"
        self.assertFalse(os.path.exists(target), "target must not exist on the checker host")
        return target

    def test_r01_etc_override_abs_symlink_disables(self):
        # /usr/share enables attachments; /etc same-name file is an absolute symlink to a
        # payload file that disables them -> /etc wins -> must fail
        self.t.apply_006()
        os.rename(self.t.path("/etc/containers/registries.d/mark-os.yaml"),
                  self.t.path("/usr/share/containers/registries.d/mark-os.yaml"))
        target = self.abs_target()
        self.t.write(target, attachments_yaml(False))
        os.symlink(target, self.t.path("/etc/containers/registries.d/mark-os.yaml"))
        r = self.run_checker()
        self.assertNotEqual(r.returncode, 0, r.stdout)
        self.assertIn("use-sigstore-attachments for ghcr.io/nazukvv/mark-os:latest: False", r.stdout)

    def test_r02_etc_override_dangling_abs_symlink(self):
        self.t.apply_006()
        os.rename(self.t.path("/etc/containers/registries.d/mark-os.yaml"),
                  self.t.path("/usr/share/containers/registries.d/mark-os.yaml"))
        os.symlink(self.abs_target(), self.t.path("/etc/containers/registries.d/mark-os.yaml"))
        self.assertFails("cannot parse /etc/containers/registries.d/mark-os.yaml")

    def test_r03_abs_symlink_enabling_ok(self):
        self.t.apply_006()
        target = self.abs_target()
        os.rename(self.t.path("/etc/containers/registries.d/mark-os.yaml"), self.t.path(target))
        os.symlink(target, self.t.path("/etc/containers/registries.d/mark-os.yaml"))
        self.assertOK()

    # --- Codex review 2: exactly one PUBLIC KEY block, strict base64 --------------------
    def payload_key(self, text):
        self.t.apply_006()
        self.t.write(SCOPE_KEY, text)

    def mark_os_pub(self):
        with open(KEY, encoding="utf-8") as f:
            return f.read()

    def test_p01_payload_certificate_label_same_bytes(self):
        self.payload_key(relabel(self.mark_os_pub(), "CERTIFICATE"))
        self.assertFails('expected exactly one PEM "PUBLIC KEY" block')

    def test_p02_checkout_certificate_label_same_bytes(self):
        self.t.apply_006()
        self.assertFails("checkout key", key=self.other_key_file(relabel(self.mark_os_pub(), "CERTIFICATE")))

    def test_p03_mismatched_labels(self):
        lines = self.mark_os_pub().strip().splitlines()
        self.payload_key("\n".join([lines[0], *lines[1:-1], "-----END CERTIFICATE-----", ""]))
        self.assertFails('expected exactly one PEM "PUBLIC KEY" block')

    def test_p04_malformed_base64(self):
        self.payload_key("-----BEGIN PUBLIC KEY-----\nMFkw!!notbase64!!\n-----END PUBLIC KEY-----\n")
        self.assertFails("unreadable in payload")

    def test_p05_empty_body(self):
        self.payload_key("-----BEGIN PUBLIC KEY-----\n-----END PUBLIC KEY-----\n")
        self.assertFails('expected exactly one PEM "PUBLIC KEY" block')

    def test_p06_two_public_key_blocks(self):
        self.payload_key(self.mark_os_pub() + OTHER_PUB)
        self.assertFails("more than one PEM block")

    def test_p07_keydata_certificate_label(self):
        self.t.apply_006()
        data = base64.b64encode(relabel(self.mark_os_pub(), "CERTIFICATE").encode()).decode()
        self.t.edit_policy(lambda j: self.t.scope(j).pop("keyPaths") and self.t.scope(j).__setitem__("keyData", data))
        self.assertFails("keyData[0] invalid")

    def test_p08_keydata_valid_ok(self):
        self.t.apply_006()
        data = base64.b64encode(self.mark_os_pub().encode()).decode()
        self.t.edit_policy(lambda j: self.t.scope(j).pop("keyPaths") and self.t.scope(j).__setitem__("keyData", data))
        self.assertOK()


if __name__ == "__main__":
    unittest.main(verbosity=2)
