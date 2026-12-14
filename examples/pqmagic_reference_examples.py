# Copyright (c) 2017-2026 PQMagic Dev Team
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Examples for the additional PQMagic reference algorithm families."""
from pqmagic import Ake, Kem, Sig


def main():
    for name in ("AIGIS_ENC_PLUS_1", "NEV_512_769_C", "QIMEN_PIKE_NGCC_1"):
        kem = Kem(name)
        pk, sk = kem.keypair()
        ciphertext, secret = kem.encaps(pk)
        assert kem.decaps(ciphertext, sk) == secret
        print(name, "encapsulation/decapsulation passed")

    message = b"PQMagic reference algorithms"
    for name in ("AIGIS_SIG_PLUS_1", "RESOLVED_ALPHA_160f"):
        sig = Sig(name)
        pk, sk = sig.keypair()
        signature = sig.sign(message, sk=sk)
        assert sig.verify(signature, message, pk=pk)
        packed = sig.sign_pack(message)
        assert sig.open(message, packed)
        print(name, "signature verification passed")

    alice, bob = Ake("NEV_AKE_512_769_C"), Ake("NEV_AKE_512_769_C")
    alice_pk, _ = alice.keypair()
    bob_pk, _ = bob.keypair()
    # Identities have a fixed length, exposed as identity_size.
    alice_id = b'A' * alice.identity_size
    bob_id = b'B' * bob.identity_size
    message, state = alice.init(bob_pk)
    response, bob_key = bob.respond(message, alice_id, bob_id, alice_pk)
    alice_key = alice.finalize(state, response, alice_id, bob_id, bob_pk)
    assert alice_key == bob_key
    print(alice.name, "authenticated key exchange passed")


if __name__ == '__main__':
    main()
