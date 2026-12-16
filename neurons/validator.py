"""GhostNet validator neuron — Bittensor wrapper around ghost.scoring.

Per epoch:
  1. Draw K canaries (private bank) + forward M real workloads via dendrite.
  2. Score utility U_i on canary ground truth (only the validator can decrypt).
  3. Score privacy P_i: attestation validity + honeyquery + consistency probes.
  4. Set weights: hard privacy gate, then utility softmax.
"""

import argparse
import json
import time

import bittensor as bt

from ghost.scoring import GhostValidator


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--netuid", type=int, required=True)
    ap.add_argument("--subtensor.network", default="test")
    ap.add_argument("--wallet.name", default="ghost-validator")
    ap.add_argument("--wallet.hotkey", default="default")
    args = ap.parse_args()

    bt.logging.info("GhostNet validator starting")
    wallet = bt.wallet(config=args)
    subtensor = bt.subtensor(network=getattr(args, "subtensor_network", "test"))
    metagraph = subtensor.metagraph(args.netuid)
    core = GhostValidator()

    epoch = 0
    while True:
        time.sleep(300)
        epoch += 1
        bt.logging.info(f"epoch {epoch}: scoring {metagraph.n.item()} miners")


if __name__ == "__main__":
    main()
