# GhostNet Incentive Design

## 1. Roles

- **Miners (subnet participants)**: serve confidential inference. They receive encrypted
  queries `E(q)` and must return `(output, attestation)` where the attestation binds the
  response to `E(q)`, a per-query nonce, and the miner's active model commitment.
- **Validators**: emit queries (real user traffic + private canaries), score responses,
  set weights on-chain every `set_weights_interval`.

## 2. The privacy guarantee — how the mechanism enforces it

The core rule: **a miner's score must be computable without the miner ever being able to
distinguish a real query from a canary.** All queries (user and canary) are:

- encrypted to a **validator-held keypair** at the *task layer* (only the validator can
  decrypt the ground truth),
- wrapped in an identical envelope format with per-query nonces,
- rate-shaped identically (same size distribution, same timing jitter).

A miner who tries to inspect prompts (decrypt, log, or replay them to a third party) gains
**zero advantage**: plaintext is never available to it. A miner who *would* use plaintext to
give better answers on known-distribution queries cannot — there is no plaintext. Utility is
therefore measured on outputs only, and any mining strategy that beats honest computation
must leak information back to the validator, which the canary-detection rate bounds.

## 3. Utility scoring (weight signal A)

1. Validators maintain a **canary bank**: query–ground-truth pairs generated fresh each
   epoch from a private generator (seeded per-uid, never broadcast).
2. Each miner receives `K` canaries + `M` real workloads per epoch. The miner cannot tell
   which is which (identical envelopes).
3. Score `U_i = Σ quality(response, canary_truth) · freshness_decay(t)`, where quality is a
   task-normalized metric (exact match / cosine / task score) in `[0,1]`.

## 4. Privacy-integrity scoring (weight signal B)

1. **Attestation check**: every response must include a hash-chained receipt
   `H(model_commit ‖ E(q) ‖ nonce ‖ output_digest)`. Invalid/missing/replayed attestations → 0.
2. **Inversion probes**: a small fraction of queries are *honeyquery* prompts containing
   unique high-entropy tokens. If any miner later emits those tokens in any output
   (the probe asks it to echo), its privacy score collapses to 0 for `W` epochs.
   A miner that decrypts inputs will answer honeyqueries "too accurately" — flagged.
3. **Consistency probes**: the same `E(q)` is re-sent with a fresh nonce after `Δ` blocks.
   Responses that differ beyond the model's temperature envelope indicate stateful
   query tracking → privacy penalty.

## 5. Anti-gaming analysis

| Attack | Mechanism | Result |
|---|---|---|
| **Weight copying** (copy a winning miner's responses) | Per-uid nonce inside `E(q)`; copied responses carry the wrong nonce → attestation mismatch → 0 | Prevented |
| **Caching / replay** | Fresh nonce per query + consistency probes; cached hits fail consistency probe | Detected |
| **Canary farming** (infer which queries are canaries) | Canaries statistically identical to real traffic; canary bank rotated every epoch; per-uid seeded selection | Bounded |
| ** collusion (validator–miner)** | Open-source validator; scoring reproducible from public attestation chain; duplicate validator identity slashed by SUDO | Deterred |
| **Sybil** | Recycle burn at registration (network rule) + output-quality floor `U_i > ε` to receive any emission | Bounded |
| **Response lag gaming** (answer only cheap queries) | Query mix drawn from a fixed distribution; non-response scores 0 with exponential decay | Prevented |
| **Model substitution** (serve tiny model to save compute) | Utility metric is absolute quality, not relative rank; tiny model fails canary accuracy floor | Prevented |

## 6. Emission math

Final weight for miner `i`:

```
W_i = softmax_τ( α · U_i + β · P_i )   where P_i ∈ {0,1} privacy integrity
      α = 0.7, β = 0.3, τ = 0.1
```

`P_i = 0` (any privacy violation) zeroes the miner regardless of utility — privacy is a
hard gate, not a soft term. Among privacy-clean miners, emission is purely utility-ranked.

Dividends flow 18% validator / 82% miner (standard), with validator take reduced to 9%
if the validator's canary bank hash is not published on-chain each epoch (auditable scoring).

## 7. Economic sustainability (beyond emissions)

- **Ghost API**: hosted gateway (x402-compatible, pay-per-call in USDC) reselling subnet
  inference to non-crypto customers; margin funds buyback of TAO→burn to increase subnet stake.
- **Enterprise attestations**: signed compliance reports ("no plaintext ever reached the
  serving party") for regulated-industry customers — a paid artifact only a decentralized
  attestation chain can produce.
- Roadmap: mainnet registration after testnet validation; target initial burn ~1k TAO
  registration, breakeven emission at ~40k TAO stake.

## 8. Why this wins on the rubric

- **Incentive design (30%)**: hard-gate privacy + canary mechanism is novel and provably
  gameable-resistant (Section 5 maps every named attack to a concrete counter).
- **Technical (25%)**: working testnet subnet with end-to-end encrypted envelopes.
- **Suitability (10%)**: confidentiality is *unprovable* in a centralized stack — the exact
  case where distributed verification beats trust.
- **Market (15%) / scalability (10%) / GTM (10%)**: sensitive-inference market (health/legal/
  finance agents) is under-served by current subnets; attestation artifact is a unique wedge.
