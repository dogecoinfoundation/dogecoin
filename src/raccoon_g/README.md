# Raccoon-G-44 experimental port

This directory contains an experimental C port of the Raccoon-G-44
reference at `p-11/lattice-hd-wallets`, commit
`461a5ed9b6d57e3bf8c381be3bb79325ab21d906`. It is enabled by
`--with-raccoon-g` and requires GMP and MPFR. It has not been independently
audited and **must not be used with production keys or funds**.

Passing the in-tree known-answer tests does not establish security. In builds
that explicitly enable Raccoon-G, its experimental key-generation, signing,
verification and HD-derivation APIs are available; this is not approval for
production use. Remaining release blockers are:

* MPFR is not constant-time. The sampler explicitly wipes its owned MPFR
  significands before clearing them, but MPFR/GMP internals and allocator
  caches cannot be guaranteed erased through their supported APIs.
  The sampler's rejection loop and secret-dependent modular arithmetic are
  also not established as constant-time. Use only disposable test keys in
  isolated environments without untrusted observers.
* The reference's additive non-hardened HD construction has BIP32's known
  compromise property: a leaked child private key together with the parent
  public key and parent chaincode exposes the parent private key. Non-hardened
  public derivation is available to match the reference; applications must
  protect child private keys accordingly and use hardened boundaries when needed.
  Both private derivation modes return the right half of their HMAC-SHA512
  output as the child chaincode. Child indices must not include the hardened
  bit; the implementation adds it internally.
* The internal signer derives its sampler seed with HMAC-SHA256 keyed by fresh
  randomness over a domain separator, secret key, and message, and applies the
  verifier's norm bound before emitting a signature. The deterministic
  `thrc_sign_with_random` entry point exists only for byte-exact tests and
  must not be used by production callers.
* GMP and MPFR are LGPL dependencies and are dynamically linked by the current
  `depends` recipes. The experimental Linux package includes their licenses
  and source archives; equivalent packaging for other release platforms and
  final LGPL review remain release blockers.

The sampler uses MPFR's `intmax_t` conversion functions to avoid narrowing
64-bit inputs on platforms where `long` is 32 bits. Per-call scratch no longer
uses shared mutable static buffers, so these internal routines do not need a
scratch mutex; this does not change the experimental status of the backend.
Fixtures and test drivers are in `src/test/`.

The reference-based fixture generators are in libdogecoin's
`contrib/raccoon_g/` at commit `d47d219a1428fd18bf89a2c73ea3233feb12f140`.
They use the pinned `p-11/lattice-hd-wallets` revision above; individual
scripts document any additional Python dependencies. For example, from a
directory containing both checkouts, regenerate and compare the polynomial
fixture with:

```
python3 libdogecoin/contrib/raccoon_g/gen_polyr_vectors.py \
  --upstream lattice-hd-wallets/src/raccoon/thrc-py \
  --out /tmp/raccoong-polyr-vectors.h
sed 's@"src/raccoon_g/@"raccoon_g/@g' /tmp/raccoong-polyr-vectors.h \
  | cmp - dogecoin/src/test/data/raccoong_polyr_vectors.h
```

Core uses `raccoon_g/` rather than `src/raccoon_g/` in fixture includes.
The generators are not included in this repository's source distribution.
