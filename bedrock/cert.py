import hashlib
import hmac
import json
import secrets
from dataclasses import dataclass

_DOMAIN = b"bedrock-cert-v1\x00"


@dataclass(frozen=True)
class Certificate:
    run: str
    caps: tuple
    policy_digest: str
    epoch: int
    nonce: str
    mac: str


def _body(run, caps, policy_digest, epoch, nonce):
    return _DOMAIN + json.dumps(
        {"run": run, "caps": sorted(caps), "policy": policy_digest,
         "epoch": epoch, "nonce": nonce},
        sort_keys=True, separators=(",", ":")).encode()


class Verifier:
    """Satu-satunya pihak yang menerbitkan sertifikat. check() tidak pernah melempar."""

    def __init__(self, key):
        if not isinstance(key, bytes) or len(key) < 32:
            raise ValueError("kunci harus bytes, minimal 32 byte")
        self._key = key

    def _mac(self, run, caps, policy_digest, epoch, nonce):
        body = _body(run, caps, policy_digest, epoch, nonce)
        return hmac.new(self._key, body, hashlib.sha256).hexdigest()

    def issue(self, run, caps, policy_digest, epoch, nonce=None):
        caps = tuple(sorted(set(caps)))
        nonce = nonce or secrets.token_hex(16)
        mac = self._mac(run, caps, policy_digest, epoch, nonce)
        return Certificate(run, caps, policy_digest, epoch, nonce, mac)

    def check(self, cert, run, epoch):
        try:
            if type(cert) is not Certificate:
                return False
            if (type(cert.run) is not str or cert.run != run
                    or type(cert.epoch) is not int or cert.epoch != epoch
                    or type(cert.policy_digest) is not str
                    or type(cert.nonce) is not str
                    or type(cert.mac) is not str
                    or type(cert.caps) is not tuple
                    or any(type(c) is not str for c in cert.caps)
                    or cert.caps != tuple(sorted(set(cert.caps)))):
                return False
            good = self._mac(cert.run, cert.caps, cert.policy_digest,
                             cert.epoch, cert.nonce)
            return hmac.compare_digest(good, cert.mac)
        except Exception:
            return False
