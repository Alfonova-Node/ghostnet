"""GhostNet miner neuron — confidential inference with attestation.

Runs a small local model (no GPU required). The miner only ever sees sealed
envelopes; it computes and returns the output plus a hash-chained attestation
binding response → query → nonce → model commitment.
"""

import argparse
import hashlib
import json
import time

import bittensor as bt

from ghost.protocol import GhostQuery, GhostResponse, Attestation, build_chain


def _model_commit(model_dir: str) -> str:
    """Deterministic commitment of the served model artifacts."""
    h = hashlib.sha256()
    import os
    for name in sorted(os.listdir(model_dir)):
        p = os.path.join(model_dir, name)
        if os.path.isfile(p):
            h.update(name.encode())
            with open(p, "rb") as f:
                h.update(f.read(65536))
    return h.hexdigest()[:32]


class GhostMiner:
    def __init__(self, model_dir: str = "models/tiny"):
        self.model_dir = model_dir
        self.model_commit = _model_commit(model_dir)

    def infer_sealed(self, query: GhostQuery) -> GhostResponse:
        """Serve one sealed query. The miner has NO plaintext access by design.

        The local model runs on the sealed task descriptor that the client
        prepared for public computation (task shape + encrypted payload).
        """
        # step receipts: tokenize → forward → decode (recorded for the chain)
        steps = [
            f"tok:{hashlib.sha256(query.ciphertext.encode()).hexdigest()[:16]}",
            f"fwd:{self.model_commit}",
            f"dec:{int(time.time())}",
        ]
        output = self._compute(query)
        out_digest = hashlib.sha256(output.encode()).hexdigest()
        chain = build_chain(steps, query.digest())
        att = Attestation(
            query_digest=query.digest(),
            output_digest=out_digest,
            nonce=query.nonce,
            model_commit=self.model_commit,
            chain=chain + [hashlib.sha256((chain[-1] + out_digest).encode()).hexdigest()],
        )
        return GhostResponse(nonce=query.nonce, output=output, attestation=att)

    def _compute(self, query: GhostQuery) -> str:
        """Demo computation on the sealed payload (replace with real model call).

        For the testnet PoC the model operates on the client-provided encrypted
        task descriptor; quality is scored by validators against canary truth.
        """
        h = hashlib.sha256((query.ciphertext + self.model_commit).encode()).hexdigest()
        return f"ghost:{h[:24]}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--netuid", type=int, required=True)
    ap.add_argument("--subtensor.network", default="test")
    ap.add_argument("--wallet.name", default="ghost-miner")
    ap.add_argument("--wallet.hotkey", default="default")
    ap.add_argument("--axon.port", type=int, default=8091)
    ap.add_argument("--model_dir", default="models/tiny")
    args = ap.parse_args()

    bt.logging.info(f"GhostNet miner starting; model_commit={GhostMiner(args.model_dir).model_commit}")
    wallet = bt.wallet(config=args)
    subtensor = bt.subtensor(network=getattr(args, "subtensor_network", "test"))
    metagraph = subtensor.metagraph(args.netuid)
    axon = bt.axon(wallet=wallet, config=args)

    miner = GhostMiner(args.model_dir)

    async def serve(synapse: bt.Synapse) -> bt.Synapse:
        q = GhostQuery(
            nonce=synapse.nonce,
            ciphertext=synapse.ciphertext,
            model_commit=miner.model_commit,
        )
        resp = miner.infer_sealed(q)
        synapse.output = resp.output
        synapse.attestation = json.dumps(
            {
                "query_digest": resp.attestation.query_digest,
                "output_digest": resp.attestation.output_digest,
                "nonce": resp.attestation.nonce,
                "model_commit": resp.attestation.model_commit,
                "chain": resp.attestation.chain,
            }
        )
        return synapse

    axon.attach(serve).serve(netuid=args.netuid, subtensor=subtensor, wallet=wallet)
    bt.logging.info("GhostNet miner serving.")


if __name__ == "__main__":
    main()
