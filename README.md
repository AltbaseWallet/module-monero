# Altbase Monero module

Compact source-only Monero wallet module for Altbase Wallet 0.1.7.

The project contains the public two-function native ABI, deterministic local
wallet logic, encrypted resumable scan-state support, transaction construction,
and unit tests. It intentionally contains no daemon, miner, CLI wallet,
hardware-wallet implementation, multisig implementation, prebuilt library, or
generated build output.

Build the native library with CMake from `native/cleanroom`.
