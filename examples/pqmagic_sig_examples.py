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

# Input & output are all in bytes.
# A KEM object is created with a specific algorithm, its operations could use 
# either its attached key-pair, or the ones temprarily entered by the user.

from binascii import hexlify
from pqmagic import Sig

def example_sig(): # Example of Signature Scheme

    message = b"This is a test message."
    context = b"Test context."

    # taking ML_DSA_44 as an example
    sig = Sig("ML_DSA_44")

    # generate key pair (or update the object's attached key pair)
    pk, sk = sig.keypair()
    print("Public Key:", hexlify(pk))
    print("Secret Key:", hexlify(sk))

    # sign message
    signature = sig.sign(message, context, sk) 
    # or sig.sign(message, context), but note that the key should be 
    # explicitly provided if the context is empty: sign(m, pk = b'xxxx')
    print("Signature:", hexlify(signature))

    # verify signature
    result = sig.verify(signature, message, context, pk)
    # or sig.verify(signature, message, context), but note that the key 
    # should be explicitly provided if the context is empty: verify(sig, m, pk = b'xxxx')
    if result == True: 
        print("Signature verification succeeded.")
    else:
        print("Signature verification failed.")

    # sign and pack message
    signed_message = sig.sign_pack(message, context, sk)
    # or sig.sign_pack(message, context), but note that the key 
    # should be explicitly provided if the context is empty: sign_pack(m, pk = b'xxxx')
    print("Signed Message:", hexlify(signed_message))

    # open and verify signed message
    result = sig.open(message, signed_message, context, pk)
    # or sig.open(message, signed_message, context), but note that 
    # the key should be provided if the context is empty: open(m, sm, pk = b'xxxx')
    if result == True: 
        print("Signed message verification succeeded.")
    else:
        print("Signed message verification failed.")

if __name__ == "__main__":
    print("=== Signature And Verification Example ===")
    example_sig()