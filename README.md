# GhostNet — Privacy-Preserving Inference Subnet

> Bittensor Global Hackathon 2026 — Track 1: Build a Subnet
> Theme: **Privacy and zero-knowledge** — confidential inference without exposing user inputs.

## Concept

GhostNet is a Bittensor subnet where miners serve **confidential inference**: clients submit
encrypted/obfuscated prompts, and miners must return high-quality outputs *without ever seeing
the plaintext prompt*. Every response carries a **computation attestation** — a cryptographic
receipt that binds the response to the exact (encrypted) query and the model weights in use.

Validators score miners on two axes:

1. **Utility** — response quality, measured against private canary queries whose ground truth
   only the validator knows.
2. **Privacy integrity** — attestation validity and zero plaintext leakage (prompt-inversion
   probes that a privacy-violating miner would fail).

## Why Bittensor

A single trusted API cannot prove confidentiality — users must trust the provider's word.
GhostNet replaces trust with **distributed competition**: N independent miners race to serve
the same confidential workload; the incentive mechanism makes cheating (logging, inspecting,
or faking inputs) strictly unprofitable, because validators run invisible canary probes that
a privacy-violating miner deterministically fails.

## The commodity

`GhostQuery → GhostResponse` — confidential inference as a verifiable digital commodity.
Target customers: agents and apps handling sensitive data (medical, legal, financial assistants)
that need inference without data disclosure.

## Repo layout

```
neurons/miner.py      — miner neuron: encrypted query handling, model serving, attestation
neurons/validator.py  — validator neuron: canary generation, scoring, weight setting
ghost/protocol.py     — wire protocol: Synapse schemas, attestation format
ghost/attest.py       — attestation generation & verification (hash-chained receipts)
docs/INCENTIVE_DESIGN.md — full incentive mechanism & anti-gaming analysis
```

## Status

- [x] Concept & incentive design
- [x] Protocol implementation (`ghost/protocol.py` — Synapse schemas, attestation format)
- [x] Miner/validator neurons (`neurons/` — canary generation, scoring with hard privacy gate, weight setting)
- [x] Local PoC — `scripts/run_local_test.py` passes 4/4 anti-gaming tests
- [x] Demo video — [ghostnet_demo.mp4](https://github.com/Alfonova-Node/ghostnet/releases/download/demo-v1/ghostnet_demo.mp4)
- [ ] Bittensor testnet deployment (NetUID TBD — after submission)

## Pre-existing work disclosure

None. GhostNet is built from scratch for this hackathon. The author's separate project
GhostPay (private x402 payments, AnomaPay track of BNB Privacy Hackathon) shares the privacy
theme but shares **no code** with this repository.
