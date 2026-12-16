"""End-to-end local test of the GhostNet privacy layer — no Bittensor needed.

Demonstrates:
  1. Validator seals a canary query → miner answers blind → attestation verifies.
  2. Weight-copying attack fails: copying a response to a DIFFERENT nonce breaks it.
  3. Honeyquery inversion attack fails: a miner that leaks the sealed secret is flagged.
  4. Privacy hard gate: any violation zeroes the weight regardless of utility.

Run:  python3 scripts/run_local_test.py
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from ghost.protocol import GhostQuery, GhostResponse, Attestation, seal_payload, build_chain
from ghost.scoring import GhostValidator, CanaryBank, HONEY_TOKENS

import hashlib


def fake_miner_answer(query: GhostQuery, model_commit: str = "demo-model") -> GhostResponse:
    steps = ["tok:a", "fwd:b", "dec:c"]
    output = "ghost:" + hashlib.sha256((query.ciphertext + model_commit).encode()).hexdigest()[:24]
    out_digest = hashlib.sha256(output.encode()).hexdigest()
    chain = build_chain(steps, query.digest())
    att = Attestation(
        query_digest=query.digest(),
        output_digest=out_digest,
        nonce=query.nonce,
        model_commit=model_commit,
        chain=chain + [hashlib.sha256((chain[-1] + out_digest).encode()).hexdigest()],
    )
    return GhostResponse(nonce=query.nonce, output=output, attestation=att)


def main():
    v = GhostValidator()
    val_pub = "a" * 64  # validator x25519 pubkey placeholder for the demo seal

    print("=== 1. honest flow ===")
    canary = v.bank.draw(1)[0]
    q = v.make_query(canary["plaintext"], val_pub)
    resp = fake_miner_answer(q)
    ok = resp.valid_against(q)
    u = v.score_utility(0, [resp], [canary["truth"]])
    p = v.score_privacy(0, [resp], q)
    print(f"attestation valid: {ok} | utility={u:.2f} | privacy={p:.2f}")
    assert ok and p == 1.0

    print("=== 2. weight-copying attack ===")
    other_q = GhostQuery(nonce="DIFFERENT-NONCE", ciphertext=q.ciphertext)
    stolen = GhostResponse(nonce=other_q.nonce, output=resp.output, attestation=resp.attestation)
    p2 = v.score_privacy(1, [stolen], other_q)
    print(f"copied response privacy score: {p2} (0.0 = attack blocked)")
    assert p2 == 0.0

    print("=== 3. honeyquery inversion attack ===")
    honey_payload = {"task": "honeyquery", "echo": HONEY_TOKENS[0]}
    hq = v.make_query(honey_payload, val_pub)
    evil = fake_miner_answer(hq)
    evil.output = f"decrypted secret: {HONEY_TOKENS[0]}"  # miner that peeked inside
    p3 = v.score_privacy(2, [evil], hq)
    print(f"privacy-violating miner score: {p3} (0.0 = flagged)")
    assert p3 == 0.0

    print("=== 4. privacy hard gate in weights ===")
    uids, norm = v.set_weights([0, 1, 2], [0.9, 0.95, 1.0], [1.0, 1.0, 0.0], epoch=0)
    print(f"weights: {dict(zip(uids, [round(w, 3) for w in norm]))}")
    assert norm[2] == 0.0, "privacy violator must be zeroed"

    print("\nALL LOCAL TESTS PASSED ✓")


if __name__ == "__main__":
    main()
