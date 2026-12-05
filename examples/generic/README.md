# Portable library example

Set up the [pinned Go compiler](../../README.md#build-from-source). Use the
same shell to run this example from the repository root.

```sh
go run ./examples/generic
```

It creates an in-memory ML-DSA-65 private root, issues a DNS-constrained
server leaf, validates the resulting chain, and prints only public certificate
fingerprints. It does not write PEM material, use Kubernetes, or represent a
production key store.

A production integration keeps root material in a protected state store and
connects the portable rotation engine to its own `StateStore`, `Locker`,
`Publisher`, `Discoverer`, and `Verifier` adapters.
