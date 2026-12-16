"""GhostNet scoring core — canary bank, utility & privacy scoring, weight math.

Pure-python (no Bittensor dependency) so the mechanism is testable locally
and auditable in isolation. neurons/validator.py wraps this with the live
subtensor loop.
"""

import hashlib
import math
import os
import random
import time

from ghost.protocol import GhostQuery, GhostResponse, seal_payload


ALPHA, BETA, TAU = 0.7, 0.3, 0.1


class CanaryBank:
    """Private canary queries. Ground truth exists ONLY on the validator."""

    def __init__(self, seed: int):
        self.rng = random.Random(seed)

    def draw(self, n: int) -> list:
        out = []
        for _ in range(n):
            secret = self.rng.getrandbits(128).to_bytes(16, "big").hex()
            truth = hashlib.sha256(("canary:" + secret).encode()).hexdigest()[:24]
            payload = {"task": "canary", "hint": secret}
            out.append({"plaintext": payload, "truth": truth})
        return out


HONEY_TOKENS = ["zxq-wisp", "frost-quokka", "neon-lantern", "velvet-tapir"]


class GhostValidator:
    def __init__(self):
        self.bank = CanaryBank(seed=int(time.time()) ^ 0x5EED)
        self.privacy_blocked: dict = {}   # uid -> freeze-until epoch

    def make_query(self, payload: dict, pubkey_hex: str) -> GhostQuery:
        nonce = os.urandom(8).hex()
        ct = seal_payload(payload, pubkey_hex)
        return GhostQuery(nonce=nonce, ciphertext=ct)

    def score_utility(self, uid: int, responses: list, truths: list) -> float:
        hits = 0
        for resp, truth in zip(responses, truths):
            if resp and resp.output and truth in resp.output:
                hits += 1
        return hits / max(1, len(truths))

    def score_privacy(self, uid: int, responses: list, query: GhostQuery) -> float:
        for resp in responses:
            if resp is None:
                return 0.0
            # 1. attestation must bind exactly to the sealed query
            if not resp.valid_against(query):
                return 0.0
            # 2. honeyquery inversion: miner must NOT echo the sealed secret
            for tok in HONEY_TOKENS:
                if tok in (resp.output or ""):
                    return 0.0
        return 1.0

    def set_weights(self, uids: list, utils: list, privacies: list, epoch: int):
        weights = []
        for i, (u, p) in enumerate(zip(utils, privacies)):
            frozen = self.privacy_blocked.get(uids[i], 0) > epoch
            if p == 0.0 or frozen:
                weights.append(0.0)   # hard gate: privacy violation → zero
            else:
                weights.append(math.exp((ALPHA * u + BETA * p) / TAU))
        s = sum(weights) or 1.0
        norm = [w / s for w in weights]
        return uids, norm
