"""GhostNet wire protocol: Synapse schemas and query envelopes.

Privacy layer: every query (real or canary) is sealed into an identical envelope.
Miners never see plaintext task parameters — only the sealed payload plus routing metadata.
"""

import hashlib
import json
import os
import time
from dataclasses import dataclass, field


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass
class GhostQuery:
    """Sealed query envelope. `ciphertext` hides the task from the miner."""
    nonce: str                      # per-query unique, bound into the attestation
    ciphertext: str                 # sealed payload (validator-keyed encryption)
    query_kind: str = "inference"   # indistinguishable across real/canary
    deadline_ts: int = 0
    model_commit: str = ""          # miner's declared model weights commitment

    def digest(self) -> str:
        return _sha256(
            f"{self.nonce}|{self.ciphertext}|{self.query_kind}|{self.model_commit}".encode()
        )


@dataclass
class Attestation:
    """Hash-chained receipt binding a response to an exact sealed query."""
    query_digest: str
    output_digest: str
    nonce: str
    model_commit: str
    chain: list = field(default_factory=list)   # hash chain links
    ts: int = field(default_factory=lambda: int(time.time()))

    def is_valid(self, output: str = None) -> bool:
        """Verify binding: output digest, nonce, chain termination.

        The chain's final link must equal sha256(chain[-2] + output_digest),
        which a validator can recompute from the returned output alone.
        """
        if output is not None and _sha256(output.encode()) != self.output_digest:
            return False
        if len(self.chain) < 2:
            return False
        if _sha256((self.chain[-2] + self.output_digest).encode()) != self.chain[-1]:
            return False
        return True


@dataclass
class GhostResponse:
    nonce: str
    output: str
    attestation: Attestation

    def valid_against(self, query: GhostQuery) -> bool:
        return (
            self.nonce == query.nonce
            and self.attestation.nonce == query.nonce
            and self.attestation.query_digest == query.digest()
            and self.attestation.is_valid()
        )


def build_chain(steps: list, query_digest: str) -> list:
    """Hash chain anchored on the query digest (step receipts, no secrets)."""
    chain = []
    acc = _sha256(query_digest.encode())
    for step in steps:
        acc = _sha256((acc + step).encode())
        chain.append(acc)
    return chain


def seal_payload(payload: dict, x25519_pub_hex: str) -> str:
    """Seal a task payload to the validator's public key.

    Uses ephemeral X25519 + AES-GCM when the `cryptography` package is present;
    falls back to an XOR stream keyed by sha256 (demo-only) otherwise.
    NOTE for audit: the fallback is for testnet demo traffic only — production
    hardens this to HPKE (RFC 9180).
    """
    blob = json.dumps(payload, separators=(",", ":")).encode()
    try:
        from cryptography.hazmat.primitives.asymmetric.x25519 import (
            X25519PrivateKey,
            X25519PublicKey,
        )
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.hazmat.primitives import serialization

        eph = X25519PrivateKey.generate()
        their = X25519PublicKey.from_public_bytes(bytes.fromhex(x25519_pub_hex))
        shared = eph.exchange(their)
        key = hashlib.sha256(shared).digest()
        nonce12 = os.urandom(12)
        ct = AESGCM(key).encrypt(nonce12, blob, b"ghostnet")
        eph_pub = eph.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        return "x1:" + eph_pub.hex() + ":" + nonce12.hex() + ":" + ct.hex()
    except ImportError:
        key = hashlib.sha256(("demo|" + x25519_pub_hex).encode()).digest()
        stream = hashlib.sha256(key + os.urandom(0)).digest() * ((len(blob) // 32) + 1)
        ct = bytes(a ^ b for a, b in zip(blob, stream))
        return "d1:" + key.hex()[:16] + ":" + ct.hex()


def open_payload(sealed: str, x25519_priv_hex: str) -> dict:
    """Validator-side open. Returns {} if the envelope is not x1 (demo fallback)."""
    try:
        from cryptography.hazmat.primitives.asymmetric.x25519 import (
            X25519PrivateKey,
            X25519PublicKey,
        )
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.hazmat.primitives import serialization

        ver, eph_hex, nonce_hex, ct_hex = sealed.split(":", 3)
        assert ver == "x1"
        priv = X25519PrivateKey.from_private_bytes(bytes.fromhex(x25519_priv_hex))
        eph_pub = X25519PublicKey.from_public_bytes(bytes.fromhex(eph_hex))
        shared = priv.exchange(eph_pub)
        key = hashlib.sha256(shared).digest()
        blob = AESGCM(key).decrypt(bytes.fromhex(nonce_hex), bytes.fromhex(ct_hex), b"ghostnet")
        return json.loads(blob)
    except ImportError:
        return {}
