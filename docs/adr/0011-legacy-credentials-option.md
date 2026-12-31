# 11. An option for the older credentials

Status: accepted, 2026-12-31

Replaces [8. Requests use the credentials of today](0008-current-credentials-only.md).

## Context

[ADR 8](0008-current-credentials-only.md) chose `AddressV2` for every request and deferred an option for
the older `Address` credentials from before CAP-71 until someone needed it. Older servers and libraries
still produce `Address` entries, and signers that meet both kinds could only be tested with one.

## Decision

Requests keep `AddressV2` as the default, and an option (`--credentials legacy` on `run`, `show` and
`judge`, or `Credentials::Legacy` in the library) selects the older `Address` credentials for all entries
in a run. Entries that signbait signs itself are signed over the preimage that matches their credential
kind.

## Consequences

- Signers that only run with the defaults still get `AddressV2`, matching current RPC simulation.
- Signers that handle both kinds can be tested against `Address` entries without writing an adapter to
  rewrite every request.
- Every scenario gives the same result with both kinds for the built-in signers, and a test checks it.
- The harness signs both `AddressV2` and `Address` entries using their respective `HashIdPreimage`
  variants.

## Rejected

- **Switching the default back to `Address`.** Current RPC servers return `AddressV2`, so the default
  must stay what signers meet on a network today.
- **Mixing both kinds in one run by seed.** A failure would not immediately show which credential kind
  caused it; an explicit option keeps each run clear.
