# PQMagic-Python

Python bindings for [PQMagic](https://github.com/pqcrypto-cn/PQMagic), a
post-quantum cryptography library. The package provides three interfaces:

[License](LICENSE) · [Third-party notices](NOTICE) · [Release notes](CHANGELOG.md) · [Copyright provenance](docs/COPYRIGHT.md) · [Release process](docs/RELEASE_PROCESS.md)

- `Kem`: key encapsulation and decapsulation.
- `Sig`: signature generation and verification.
- `Ake`: authenticated key exchange.

The current source tree supports **85 parameter sets**: 28 KEM, 48 signature,
and 9 AKE parameter sets. This includes Aigis-Enc+, NEV, QIMEN-PIKE,
Aigis-Sig+, ReSolveD-alpha, and NEV-AKE from the bundled PQMagic revision.

## Algorithms support

Algorithm names are case-sensitive. In the tables below, replace placeholders
with the listed values; each combination is supported.

### Key encapsulation (`Kem`)

| Family | Algorithm names | Parameter sets |
| --- | --- | ---: |
| ML-KEM | `ML_KEM_512`, `ML_KEM_768`, `ML_KEM_1024` | 3 |
| Kyber | `KYBER_512`, `KYBER_768`, `KYBER_1024` | 3 |
| Aigis-Enc | `AIGIS_ENC_1`, `AIGIS_ENC_2`, `AIGIS_ENC_3`, `AIGIS_ENC_4` | 4 |
| Aigis-Enc+ | `AIGIS_ENC_PLUS_1`, `AIGIS_ENC_PLUS_2`, `AIGIS_ENC_PLUS_3` | 3 |
| NEV | `NEV_{n}_{q}`: `n` = `512`, `1024`, `2048`; `q` = `769_C`, `1409`, `3329`, `769` | 12 |
| QIMEN-PIKE | `QIMEN_PIKE_NGCC_1`, `QIMEN_PIKE_NGCC_2`, `QIMEN_PIKE_NGCC_3` | 3 |

### Signatures (`Sig`)

| Family | Algorithm names | Parameter sets |
| --- | --- | ---: |
| ML-DSA | `ML_DSA_44`, `ML_DSA_65`, `ML_DSA_87` | 3 |
| Dilithium | `DILITHIUM_2`, `DILITHIUM_3`, `DILITHIUM_5` | 3 |
| Aigis-Sig | `AIGIS_SIG_1`, `AIGIS_SIG_2`, `AIGIS_SIG_3` | 3 |
| Aigis-Sig+ | `AIGIS_SIG_PLUS_1`, `AIGIS_SIG_PLUS_2`, `AIGIS_SIG_PLUS_3` | 3 |
| SLH-DSA (SHA2/SHAKE) | `SLH_DSA_{hash}_{param}`: `hash` = `SHA2`, `SHAKE`; `param` = `128f`, `128s`, `192f`, `192s`, `256f`, `256s` | 12 |
| SLH-DSA (SM3) | `SLH_DSA_SM3_128f`, `SLH_DSA_SM3_128s` | 2 |
| SPHINCS-Alpha (SHA2/SHAKE) | `SPHINCS_Alpha_{hash}_{param}`: `hash` = `SHA2`, `SHAKE`; `param` = `128f`, `128s`, `192f`, `192s`, `256f`, `256s` | 12 |
| SPHINCS-Alpha (SM3) | `SPHINCS_Alpha_SM3_128f`, `SPHINCS_Alpha_SM3_128s` | 2 |
| ReSolveD-alpha | `RESOLVED_ALPHA_{param}`: `param` = `160f`, `160s`, `256f`, `256s`, `384f`, `384s`, `512f`, `512s` | 8 |

### Authenticated key exchange (`Ake`)

| Family | Algorithm names | Parameter sets |
| --- | --- | ---: |
| NEV-AKE | `NEV_AKE_{n}_{q}`: `n` = `512`, `1024`, `2048`; `q` = `769_C`, `1409`, `769` | 9 |

For example, `NEV_512_769_C`, `RESOLVED_ALPHA_160f`, and
`NEV_AKE_512_769_C` are valid names. NEV-AKE does not expose a `3329` variant.

## Installation

### Native dependencies

Building from source requires CMake, a C/C++ compiler toolchain, and GMP headers
and libraries. GMP is required by QIMEN-PIKE.

On Debian/Ubuntu:

```bash
sudo apt update
sudo apt install cmake build-essential libgmp-dev
```

On macOS:

```bash
brew install cmake make binutils gmp
```

On Windows, install CMake and MinGW-w64, together with Ninja or `mingw32-make`.
Install GMP for the same MinGW toolchain and make its headers and libraries
available to CMake. The build script uses MinGW for the Python extension.

### From PyPI

```bash
python -m pip install -v pqmagic
```

This installs the published release. To use the algorithm support documented for
the current source tree, build from this repository as shown below.

### From source

```bash
git clone --recurse-submodules https://github.com/pqcrypto-cn/PQMagic-Python.git
cd PQMagic-Python
git submodule update --init --recursive
python -m pip install .
```

For an existing checkout, run `git submodule update --init --recursive` after
updating the Python repository. Use the pinned submodule revision so that the
native headers and library match the bindings.

The build compiles PQMagic with `USE_SHAKE=ON` for algorithms governed by that
selector. SLH-DSA and SPHINCS-Alpha select their hash variant through the algorithm
name.

For development on Linux, an in-place build can be used instead of installation:

```bash
python -m pip install -r requirements.txt
python setup.py build_ext --inplace
export LD_LIBRARY_PATH="$PWD/pqmagic/PQMagic/build/install/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export PYTHONPATH="$PWD${PYTHONPATH:+:$PYTHONPATH}"
```

Run the tests and examples below from the repository root, with either the
package installed or this development environment configured.

## Usage

All cryptographic inputs and outputs use Python `bytes`. `keypair()` returns
`(public_key, secret_key)` and stores the pair on the object. Calling it again
replaces the attached pair. Operations can use attached keys or explicit keys.

### Key encapsulation

```python
from pqmagic import Kem

kem = Kem("AIGIS_ENC_PLUS_1")  # Also accepts any Kem name listed above.
pk, sk = kem.keypair()

ciphertext, shared_secret_enc = kem.encaps(pk)
shared_secret_dec = kem.decaps(ciphertext, sk)
assert shared_secret_enc == shared_secret_dec

# Use attached keys.
ciphertext, shared_secret_enc = kem.encaps()
assert kem.decaps(ciphertext) == shared_secret_enc
```

Sizes are available as `public_key_size`, `secret_key_size`, `ciphertext_size`,
and `shared_secret_size`.

### Signatures

ML-DSA and Aigis-Sig accept a context through `ctx`, which defaults to `b''`.
Supply the same context when signing and verifying. Use `sk=` and `pk=` to pass
explicit keys without ambiguity.

```python
from pqmagic import Sig

sig = Sig("ML_DSA_44")
pk, sk = sig.keypair()
message = b"This is a test message."
context = b"Test context."

signature = sig.sign(message, ctx=context, sk=sk)
assert sig.verify(signature, message, ctx=context, pk=pk)

signed_message = sig.sign_pack(message, ctx=context, sk=sk)
assert sig.open(message, signed_message, ctx=context, pk=pk)
```

`sign` produces a detached signature. `sign_pack` combines the signature and
message. Context is supplied separately when verifying or opening; it is not
stored in the signed message. `verify` and `open` return a boolean.

Aigis-Sig+ and ReSolveD-alpha do not support contexts:

```python
from pqmagic import Sig

sig = Sig("AIGIS_SIG_PLUS_1")  # Or, for example, RESOLVED_ALPHA_160f.
pk, sk = sig.keypair()
message = b"PQMagic reference algorithms"

signature = sig.sign(message, sk=sk)
assert sig.verify(signature, message, pk=pk)

signed_message = sig.sign_pack(message)  # Uses the attached secret key.
assert sig.open(message, signed_message)
```

Sizes are available as `public_key_size`, `secret_key_size`, and
`signature_size`. For Aigis-Sig+, `signature_size` is the **maximum** signature
length; use `len(signature)` for the actual length. For the new signature
algorithms, `sign_pack` returns `signature || message`, and `open` checks both
the signature and the supplied message.

### Authenticated key exchange

```python
from pqmagic import Ake

alice = Ake("NEV_AKE_512_769_C")
bob = Ake("NEV_AKE_512_769_C")
alice_pk, _ = alice.keypair()
bob_pk, _ = bob.keypair()
alice_id = b"A" * alice.identity_size
bob_id = b"B" * bob.identity_size

message, state = alice.init(bob_pk)
response, bob_key = bob.respond(message, alice_id, bob_id, alice_pk)
alice_key = alice.finalize(state, response, alice_id, bob_id, bob_pk)
assert alice_key == bob_key
```

Exchange public keys through an authenticated channel. Keep `state` private to
the initiator and use it only for its corresponding exchange. Both parties
supply the same ordered pair of fixed-length identities. All three exchange
methods accept an optional final `sk` argument; otherwise they use the attached
secret key. The `pk` argument always belongs to the peer.

Sizes are available as `public_key_size`, `secret_key_size`, `identity_size`,
`message_size`, `response_size`, `state_size`, and `shared_secret_size`.
NEV-AKE uses implicit rejection: a tampered transcript produces unrelated keys
rather than a verification boolean. Applications requiring explicit key
confirmation must perform it in their protocol.

### Additional reference API behavior

For Aigis-Enc+, NEV, QIMEN-PIKE, Aigis-Sig+, ReSolveD-alpha, and NEV-AKE,
invalid fixed input lengths or missing attached keys raise `ValueError` before
calling C. Native operation failures raise `RuntimeError`; invalid signatures
return `False`. KEM decapsulation may return a different secret on invalid
ciphertext (implicit rejection), or raise `RuntimeError` if the native
implementation reports rejection. These exception conventions describe the new
bindings; older algorithm wrappers retain their existing behavior.

Aigis-Enc+ supports deterministic encapsulation through
`kem.encaps_internal(coins, pk)`. Coins must have `shared_secret_size` bytes.
Other internal deterministic methods for the new algorithms raise
`NotImplementedError` because the corresponding native APIs are not exposed.

## Tests

```bash
python -m unittest discover -s tests -p 'pypqmagic*tests.py' -v
python -m unittest discover -s tests -p pypqmagic_test_vec.py -v
python -m unittest discover -s tests -p test_reference_algorithms.py -v
```

The reference algorithm tests cover all 38 added parameter sets, including
round trips, explicit and attached keys, malformed input lengths, tampering,
variable signature lengths, deterministic Aigis-Enc+ encapsulation, and NEV-AKE
exchanges. The full signature tests can take several minutes.

## Examples

```bash
python examples/pqmagic_kem_examples.py
python examples/pqmagic_sig_examples.py
python examples/pqmagic_reference_examples.py
```

See [examples](examples) for complete scripts. Report issues or suggestions on
[GitHub](https://github.com/pqcrypto-cn/PQMagic-Python/issues).
