# Monero wallet module

The native Altbase Monero wallet module is compiled from the compact C++17
sources in `native/cleanroom`. It does not bundle Monero node, wallet RPC,
command-line, mining, hardware-wallet, or multisignature source code.

The module communicates with a standard Monero node protocol. Monero is an
independent open-source project; no upstream executable is distributed as part
of this module.
