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

"""Round trips and input validation for every added reference parameter set."""
import unittest

from pqmagic import Ake, Kem, Sig

KEMS = ([f"AIGIS_ENC_PLUS_{i}" for i in (1, 2, 3)]
        + [f"NEV_{n}_{q}" for q in ("769_C", "1409", "3329", "769")
           for n in (512, 1024, 2048)]
        + [f"QIMEN_PIKE_NGCC_{i}" for i in (1, 2, 3)])
SIGS = ([f"AIGIS_SIG_PLUS_{i}" for i in (1, 2, 3)]
        + [f"RESOLVED_ALPHA_{n}{s}" for n in (160, 256, 384, 512) for s in "fs"])
AKES = [f"NEV_AKE_{n}_{q}" for q in ("769_C", "1409", "769")
        for n in (512, 1024, 2048)]


def corrupt(value):
    return bytes([value[0] ^ 1]) + value[1:]


class TestReferenceKEM(unittest.TestCase):
    def test_all_parameters(self):
        for name in KEMS:
            with self.subTest(algorithm=name):
                receiver, sender = Kem(name), Kem(name)
                with self.assertRaises(ValueError):
                    sender.encaps()
                pk, sk = receiver.keypair()
                self.assertEqual((len(pk), len(sk)),
                                 (receiver.public_key_size, receiver.secret_key_size))
                ct, secret = sender.encaps(pk)
                self.assertEqual(len(ct), receiver.ciphertext_size)
                self.assertEqual(len(secret), receiver.shared_secret_size)
                self.assertEqual(receiver.decaps(ct), secret)
                self.assertEqual(sender.decaps(ct, sk), secret)
                attached_ct, attached_secret = receiver.encaps()
                self.assertEqual(receiver.decaps(attached_ct), attached_secret)
                # QIMEN reports rejection, while the other KEMs use implicit rejection.
                try:
                    rejected = receiver.decaps(corrupt(ct))
                except RuntimeError:
                    pass
                else:
                    self.assertNotEqual(rejected, secret)
                for bad in (b'', ct[:-1], ct + b'\0'):
                    with self.assertRaises(ValueError):
                        receiver.decaps(bad)
                with self.assertRaises(ValueError):
                    sender.encaps(pk[:-1])
                with self.assertRaises(ValueError):
                    sender.decaps(ct, sk[:-1])
                with self.assertRaises(NotImplementedError):
                    receiver.keypair_internal(b'\0' * 64)

    def test_aigis_deterministic_encapsulation(self):
        for i in (1, 2, 3):
            with self.subTest(level=i):
                kem = Kem(f"AIGIS_ENC_PLUS_{i}")
                pk, _ = kem.keypair()
                coins = bytes(range(kem.shared_secret_size))
                ct, ss = kem.encaps_internal(coins)
                self.assertEqual((ct, ss), kem.encaps_internal(coins, pk))
                self.assertEqual(kem.decaps(ct), ss)
                with self.assertRaises(ValueError):
                    kem.encaps_internal(coins[:-1])
        with self.assertRaises(NotImplementedError):
            Kem("NEV_512_769").encaps_internal(b'')


class TestReferenceSig(unittest.TestCase):
    def test_all_parameters(self):
        for name in SIGS:
            with self.subTest(algorithm=name):
                signer, verifier = Sig(name), Sig(name)
                with self.assertRaises(ValueError):
                    signer.sign(b'message')
                pk, sk = signer.keypair()
                self.assertEqual((len(pk), len(sk)),
                                 (signer.public_key_size, signer.secret_key_size))
                for message in (b'', b'message\x00with binary data'):
                    sig = signer.sign(message)
                    self.assertLessEqual(len(sig), signer.signature_size)
                    self.assertTrue(signer.verify(sig, message))
                    self.assertTrue(verifier.verify(sig, message, pk=pk))
                    self.assertTrue(verifier.verify(signer.sign(message, sk), message, pk))
                    self.assertTrue(verifier.verify(signer.sign(message, sk=sk), message, pk=pk))
                    self.assertFalse(verifier.verify(corrupt(sig), message, pk=pk))
                    self.assertFalse(verifier.verify(sig, message + b'!', pk=pk))
                    for bad in (b'', sig[:-1], sig + b'\0'):
                        self.assertFalse(verifier.verify(bad, message, pk=pk))
                    packed = signer.sign_pack(message)
                    self.assertTrue(signer.open(message, packed))
                    self.assertTrue(verifier.open(message, packed, pk=pk))
                    self.assertFalse(verifier.open(message, corrupt(packed), pk=pk))
                    self.assertFalse(verifier.open(message + b'!', packed, pk=pk))
                    self.assertFalse(verifier.open(message, packed[:-1], pk=pk))
                with self.assertRaises(ValueError):
                    signer.sign(b'm', sk=sk[:-1])
                with self.assertRaises(ValueError):
                    verifier.verify(sig, message, pk=pk[:-1])
                with self.assertRaises(ValueError):
                    signer.sign(b'm', b'context', sk)
                with self.assertRaises(NotImplementedError):
                    signer.sign_internal(b'm')
                with self.assertRaises(NotImplementedError):
                    signer.verify_internal(sig, message)
                with self.assertRaises(NotImplementedError):
                    signer.keypair_internal(b'')


class TestReferenceAKE(unittest.TestCase):
    def test_all_parameters(self):
        for name in AKES:
            with self.subTest(algorithm=name):
                alice, bob = Ake(name), Ake(name)
                pka, ska = alice.keypair()
                pkb, skb = bob.keypair()
                idi, idj = b'A' * alice.identity_size, b'B' * alice.identity_size
                message, state = alice.init(pkb)
                self.assertEqual(len(message), alice.message_size)
                self.assertEqual(len(state), alice.state_size)
                response, keyb = bob.respond(message, idi, idj, pka, skb)
                self.assertEqual(len(response), alice.response_size)
                self.assertEqual(len(keyb), alice.shared_secret_size)
                self.assertEqual(alice.finalize(state, response, idi, idj, pkb, ska), keyb)
                self.assertNotEqual(alice.finalize(state, response, corrupt(idi), idj, pkb), keyb)
                self.assertNotEqual(alice.finalize(state, corrupt(response), idi, idj, pkb), keyb)
                bad_response, bad_key = bob.respond(corrupt(message), idi, idj, pka)
                self.assertNotEqual(alice.finalize(state, bad_response, idi, idj, pkb), bad_key)
                with self.assertRaises(ValueError):
                    Ake(name).init(pkb)
                for args in ((pkb[:-1], ska), (pkb, ska[:-1])):
                    with self.assertRaises(ValueError):
                        alice.init(*args)
                valid = [message, idi, idj, pka, skb]
                for index in range(len(valid)):
                    bad = valid.copy()
                    bad[index] = bad[index][:-1]
                    with self.assertRaises(ValueError):
                        bob.respond(*bad)
                valid = [state, response, idi, idj, pkb, ska]
                for index in range(len(valid)):
                    bad = valid.copy()
                    bad[index] = bad[index][:-1]
                    with self.assertRaises(ValueError):
                        alice.finalize(*bad)

    def test_invalid_names(self):
        for cls in (Kem, Sig, Ake):
            with self.assertRaises(ValueError):
                cls('unknown')


if __name__ == '__main__':
    unittest.main()
