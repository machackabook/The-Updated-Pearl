# NCSV-1.6 integration: SHA-256d and sparse-band crypto engine

This repository contains a related SHA-256d-capable cryptographic engine.
NCSV-1.6 adds a consensus-specific nonce traversal and verification contract.

Use the complete 80-byte Bitcoin header, write the nonce little-endian at
bytes 76–79, calculate SHA-256d, and compare the displayed hash numerically
against the consensus target. NCSV-1.6 uses power-of-two lane counts to ensure
disjoint stride partitions across uint32 wraparound. Every receipt must bind
the exact header identity and be independently replayed across its full claimed
range.

BLAKE2b, sparse-band indexing, Merkle visualization, and reversible arithmetic
are separate functions; none reverses SHA-256 or proves Bitcoin work by itself.
Never infer a nonce or Merkle root from a block hash.

The reusable NCSV-1.6 implementation currently resides in
`machackabook/Acessibilities-Read-Screens/src/engine/ncsv1_6.ts`.
This document records the adapter contract only; implementation and tests in
this repository remain follow-up work.

Status: integration contract / adapter implementation pending.
