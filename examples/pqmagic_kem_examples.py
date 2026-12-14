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
from pqmagic import Kem

def example_kem(): # Example of Key Encapsulation Mechanism

    # taking ML_KEM_512 as an example
    kem = Kem("ML_KEM_512")

    # generate key pair (or update the object's attached key pair)
    pk, sk = kem.keypair()
    print("Public Key:", hexlify(pk))
    print("Secret Key:", hexlify(sk))

    # encapsulation
    ciphertext, shared_secret_enc = kem.encaps(pk) # or kem.encaps()
    print("Ciphertext:", hexlify(ciphertext))
    print("Shared Secret (Encapsulation):", hexlify(shared_secret_enc))

    # decapsulation
    shared_secret_dec = kem.decaps(ciphertext, sk) # or kem.decaps(ciphertext)
    print("Shared Secret (Decapsulation):", hexlify(shared_secret_dec))

    # verify the shared secret
    if(shared_secret_enc == shared_secret_dec):
        print("Shared secret verification succeeded.")
    else:
        print("Shared secret verification failed.")

if __name__ == "__main__":
    print("=== Key Encapsulation Mechanism Example ===")
    example_kem()

