# Independent Pure-Go FINOS MI-24 Verifier (`rcf-mi24-go`)

Runs the pure-Go (`CGO_ENABLED=0`) `internal/mi24` verifier from [`TheAICompanyLabs/mcp-proxy-open-source`](https://github.com/TheAICompanyLabs/mcp-proxy-open-source) (pinned to immutable commit `52952705c2cdd8a76e31b74cfad82ebb1b75700b`, tag `v1.2.1`) directly against this repository's `verifier-vectors/finos-mi24-decision-record/` corpus.

## Coverage
- **A-DoA v1.1.0:** 31 / 31 historical cases (`verifier-vectors/finos-mi24-decision-record/index.json`)
- **A-DoA v1.2.0:** 50 / 50 cases (`verifier-vectors/finos-mi24-decision-record/v1.2.0/index.json`)
- **Receipt signature & chain parity:** RFC 8032 Ed25519 deterministic seed (`00..10`), RFC 8785 JCS canonicalization, and `expected/chain.jsonl` SHA-256 `previousReceiptHash` replay.

## Scope & Limitations
- Verifies FINOS MI-24 (`A-DoA v1.1.0` and `v1.2.0`) decision-record envelopes, embedded schema rules, action digests, and receipt chains.
- Does **not** evaluate Cedar policies (`fixtures/policy/autoresearch-safe.cedar`) or replace `@veritasacta/verify` for non-MI-24 verifier corpora.
- Exits `77` (skip) if `go` or `git` is not present in the environment.

## Run Locally
```bash
./verifier-vectors/finos-mi24-decision-record/verifiers/rcf-mi24-go/run.sh
```
