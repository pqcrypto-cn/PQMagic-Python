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

# Bindings for the additional PQMagic reference algorithms.
cimport pqmagic.reference as ref


def _check_size(bytes value, size, name):
    if len(value) != size:
        raise ValueError("Invalid %s length: expected %d, got %d" % (name, size, len(value)))


def _check_result(result):
    if result != 0:
        raise RuntimeError("PQMagic operation failed (code %d)" % result)


REFERENCE_KEM_ALGORITHMS = (
    'AIGIS_ENC_PLUS_1',
    'AIGIS_ENC_PLUS_2',
    'AIGIS_ENC_PLUS_3',
    'NEV_512_769_C',
    'NEV_1024_769_C',
    'NEV_2048_769_C',
    'NEV_512_1409',
    'NEV_1024_1409',
    'NEV_2048_1409',
    'NEV_512_3329',
    'NEV_1024_3329',
    'NEV_2048_3329',
    'NEV_512_769',
    'NEV_1024_769',
    'NEV_2048_769',
    'QIMEN_PIKE_NGCC_1',
    'QIMEN_PIKE_NGCC_2',
    'QIMEN_PIKE_NGCC_3',
)

cdef class _ReferenceKem:
    cdef readonly str name
    cdef bytes _pk, _sk
    cdef readonly size_t public_key_size, secret_key_size, ciphertext_size, shared_secret_size

    def __init__(self, str name):
        self.name = name
        self._pk = b""
        self._sk = b""
        if name == "AIGIS_ENC_PLUS_1":
            self.public_key_size = ref.PQMAGIC_AIGIS_ENC_PLUS_1_PUBLICKEYBYTES
            self.secret_key_size = ref.PQMAGIC_AIGIS_ENC_PLUS_1_SECRETKEYBYTES
            self.ciphertext_size = ref.PQMAGIC_AIGIS_ENC_PLUS_1_CIPHERTEXTBYTES
            self.shared_secret_size = ref.PQMAGIC_AIGIS_ENC_PLUS_1_BYTES
        elif name == "AIGIS_ENC_PLUS_2":
            self.public_key_size = ref.PQMAGIC_AIGIS_ENC_PLUS_2_PUBLICKEYBYTES
            self.secret_key_size = ref.PQMAGIC_AIGIS_ENC_PLUS_2_SECRETKEYBYTES
            self.ciphertext_size = ref.PQMAGIC_AIGIS_ENC_PLUS_2_CIPHERTEXTBYTES
            self.shared_secret_size = ref.PQMAGIC_AIGIS_ENC_PLUS_2_BYTES
        elif name == "AIGIS_ENC_PLUS_3":
            self.public_key_size = ref.PQMAGIC_AIGIS_ENC_PLUS_3_PUBLICKEYBYTES
            self.secret_key_size = ref.PQMAGIC_AIGIS_ENC_PLUS_3_SECRETKEYBYTES
            self.ciphertext_size = ref.PQMAGIC_AIGIS_ENC_PLUS_3_CIPHERTEXTBYTES
            self.shared_secret_size = ref.PQMAGIC_AIGIS_ENC_PLUS_3_BYTES
        elif name == "NEV_512_769_C":
            self.public_key_size = ref.PQMAGIC_NEV_512_769_C_PUBLICKEYBYTES
            self.secret_key_size = ref.PQMAGIC_NEV_512_769_C_SECRETKEYBYTES
            self.ciphertext_size = ref.PQMAGIC_NEV_512_769_C_CIPHERTEXTBYTES
            self.shared_secret_size = ref.PQMAGIC_NEV_512_769_C_BYTES
        elif name == "NEV_1024_769_C":
            self.public_key_size = ref.PQMAGIC_NEV_1024_769_C_PUBLICKEYBYTES
            self.secret_key_size = ref.PQMAGIC_NEV_1024_769_C_SECRETKEYBYTES
            self.ciphertext_size = ref.PQMAGIC_NEV_1024_769_C_CIPHERTEXTBYTES
            self.shared_secret_size = ref.PQMAGIC_NEV_1024_769_C_BYTES
        elif name == "NEV_2048_769_C":
            self.public_key_size = ref.PQMAGIC_NEV_2048_769_C_PUBLICKEYBYTES
            self.secret_key_size = ref.PQMAGIC_NEV_2048_769_C_SECRETKEYBYTES
            self.ciphertext_size = ref.PQMAGIC_NEV_2048_769_C_CIPHERTEXTBYTES
            self.shared_secret_size = ref.PQMAGIC_NEV_2048_769_C_BYTES
        elif name == "NEV_512_1409":
            self.public_key_size = ref.PQMAGIC_NEV_512_1409_PUBLICKEYBYTES
            self.secret_key_size = ref.PQMAGIC_NEV_512_1409_SECRETKEYBYTES
            self.ciphertext_size = ref.PQMAGIC_NEV_512_1409_CIPHERTEXTBYTES
            self.shared_secret_size = ref.PQMAGIC_NEV_512_1409_BYTES
        elif name == "NEV_1024_1409":
            self.public_key_size = ref.PQMAGIC_NEV_1024_1409_PUBLICKEYBYTES
            self.secret_key_size = ref.PQMAGIC_NEV_1024_1409_SECRETKEYBYTES
            self.ciphertext_size = ref.PQMAGIC_NEV_1024_1409_CIPHERTEXTBYTES
            self.shared_secret_size = ref.PQMAGIC_NEV_1024_1409_BYTES
        elif name == "NEV_2048_1409":
            self.public_key_size = ref.PQMAGIC_NEV_2048_1409_PUBLICKEYBYTES
            self.secret_key_size = ref.PQMAGIC_NEV_2048_1409_SECRETKEYBYTES
            self.ciphertext_size = ref.PQMAGIC_NEV_2048_1409_CIPHERTEXTBYTES
            self.shared_secret_size = ref.PQMAGIC_NEV_2048_1409_BYTES
        elif name == "NEV_512_3329":
            self.public_key_size = ref.PQMAGIC_NEV_512_3329_PUBLICKEYBYTES
            self.secret_key_size = ref.PQMAGIC_NEV_512_3329_SECRETKEYBYTES
            self.ciphertext_size = ref.PQMAGIC_NEV_512_3329_CIPHERTEXTBYTES
            self.shared_secret_size = ref.PQMAGIC_NEV_512_3329_BYTES
        elif name == "NEV_1024_3329":
            self.public_key_size = ref.PQMAGIC_NEV_1024_3329_PUBLICKEYBYTES
            self.secret_key_size = ref.PQMAGIC_NEV_1024_3329_SECRETKEYBYTES
            self.ciphertext_size = ref.PQMAGIC_NEV_1024_3329_CIPHERTEXTBYTES
            self.shared_secret_size = ref.PQMAGIC_NEV_1024_3329_BYTES
        elif name == "NEV_2048_3329":
            self.public_key_size = ref.PQMAGIC_NEV_2048_3329_PUBLICKEYBYTES
            self.secret_key_size = ref.PQMAGIC_NEV_2048_3329_SECRETKEYBYTES
            self.ciphertext_size = ref.PQMAGIC_NEV_2048_3329_CIPHERTEXTBYTES
            self.shared_secret_size = ref.PQMAGIC_NEV_2048_3329_BYTES
        elif name == "NEV_512_769":
            self.public_key_size = ref.PQMAGIC_NEV_512_769_PUBLICKEYBYTES
            self.secret_key_size = ref.PQMAGIC_NEV_512_769_SECRETKEYBYTES
            self.ciphertext_size = ref.PQMAGIC_NEV_512_769_CIPHERTEXTBYTES
            self.shared_secret_size = ref.PQMAGIC_NEV_512_769_BYTES
        elif name == "NEV_1024_769":
            self.public_key_size = ref.PQMAGIC_NEV_1024_769_PUBLICKEYBYTES
            self.secret_key_size = ref.PQMAGIC_NEV_1024_769_SECRETKEYBYTES
            self.ciphertext_size = ref.PQMAGIC_NEV_1024_769_CIPHERTEXTBYTES
            self.shared_secret_size = ref.PQMAGIC_NEV_1024_769_BYTES
        elif name == "NEV_2048_769":
            self.public_key_size = ref.PQMAGIC_NEV_2048_769_PUBLICKEYBYTES
            self.secret_key_size = ref.PQMAGIC_NEV_2048_769_SECRETKEYBYTES
            self.ciphertext_size = ref.PQMAGIC_NEV_2048_769_CIPHERTEXTBYTES
            self.shared_secret_size = ref.PQMAGIC_NEV_2048_769_BYTES
        elif name == "QIMEN_PIKE_NGCC_1":
            self.public_key_size = ref.PQMAGIC_QIMEN_PIKE_NGCC_1_PUBLICKEYBYTES
            self.secret_key_size = ref.PQMAGIC_QIMEN_PIKE_NGCC_1_SECRETKEYBYTES
            self.ciphertext_size = ref.PQMAGIC_QIMEN_PIKE_NGCC_1_CIPHERTEXTBYTES
            self.shared_secret_size = ref.PQMAGIC_QIMEN_PIKE_NGCC_1_BYTES
        elif name == "QIMEN_PIKE_NGCC_2":
            self.public_key_size = ref.PQMAGIC_QIMEN_PIKE_NGCC_2_PUBLICKEYBYTES
            self.secret_key_size = ref.PQMAGIC_QIMEN_PIKE_NGCC_2_SECRETKEYBYTES
            self.ciphertext_size = ref.PQMAGIC_QIMEN_PIKE_NGCC_2_CIPHERTEXTBYTES
            self.shared_secret_size = ref.PQMAGIC_QIMEN_PIKE_NGCC_2_BYTES
        elif name == "QIMEN_PIKE_NGCC_3":
            self.public_key_size = ref.PQMAGIC_QIMEN_PIKE_NGCC_3_PUBLICKEYBYTES
            self.secret_key_size = ref.PQMAGIC_QIMEN_PIKE_NGCC_3_SECRETKEYBYTES
            self.ciphertext_size = ref.PQMAGIC_QIMEN_PIKE_NGCC_3_CIPHERTEXTBYTES
            self.shared_secret_size = ref.PQMAGIC_QIMEN_PIKE_NGCC_3_BYTES
        else:
            raise ValueError("Invalid algorithm name.")

    def keypair(self):
        cdef int result = -1
        cdef bytearray pk = bytearray(self.public_key_size)
        cdef bytearray sk = bytearray(self.secret_key_size)
        cdef unsigned long long pklen = len(pk), sklen = len(sk)
        if self.name == "AIGIS_ENC_PLUS_1":
            result = ref.pqmagic_aigis_enc_plus_1_std_mkem_keygen(pk, sk)
        elif self.name == "AIGIS_ENC_PLUS_2":
            result = ref.pqmagic_aigis_enc_plus_2_std_mkem_keygen(pk, sk)
        elif self.name == "AIGIS_ENC_PLUS_3":
            result = ref.pqmagic_aigis_enc_plus_3_std_mkem_keygen(pk, sk)
        elif self.name == "NEV_512_769_C":
            result = ref.pqmagic_nev_512_769_c_std_kem_cca_keygen(pk, sk)
        elif self.name == "NEV_1024_769_C":
            result = ref.pqmagic_nev_1024_769_c_std_kem_cca_keygen(pk, sk)
        elif self.name == "NEV_2048_769_C":
            result = ref.pqmagic_nev_2048_769_c_std_kem_cca_keygen(pk, sk)
        elif self.name == "NEV_512_1409":
            result = ref.pqmagic_nev_512_1409_std_kem_cca_keygen(pk, sk)
        elif self.name == "NEV_1024_1409":
            result = ref.pqmagic_nev_1024_1409_std_kem_cca_keygen(pk, sk)
        elif self.name == "NEV_2048_1409":
            result = ref.pqmagic_nev_2048_1409_std_kem_cca_keygen(pk, sk)
        elif self.name == "NEV_512_3329":
            result = ref.pqmagic_nev_512_3329_std_kem_cca_keygen(pk, sk)
        elif self.name == "NEV_1024_3329":
            result = ref.pqmagic_nev_1024_3329_std_kem_cca_keygen(pk, sk)
        elif self.name == "NEV_2048_3329":
            result = ref.pqmagic_nev_2048_3329_std_kem_cca_keygen(pk, sk)
        elif self.name == "NEV_512_769":
            result = ref.pqmagic_nev_512_769_std_kem_cca_keygen(pk, sk)
        elif self.name == "NEV_1024_769":
            result = ref.pqmagic_nev_1024_769_std_kem_cca_keygen(pk, sk)
        elif self.name == "NEV_2048_769":
            result = ref.pqmagic_nev_2048_769_std_kem_cca_keygen(pk, sk)
        elif self.name == "QIMEN_PIKE_NGCC_1":
            result = ref.pqmagic_qimen_pike_ngcc_1_std_kem_keygen(pk, &pklen, sk, &sklen)
        elif self.name == "QIMEN_PIKE_NGCC_2":
            result = ref.pqmagic_qimen_pike_ngcc_2_std_kem_keygen(pk, &pklen, sk, &sklen)
        elif self.name == "QIMEN_PIKE_NGCC_3":
            result = ref.pqmagic_qimen_pike_ngcc_3_std_kem_keygen(pk, &pklen, sk, &sklen)
        _check_result(result)
        if pklen != len(pk) or sklen != len(sk):
            raise RuntimeError("Unexpected key length from PQMagic")
        self._pk, self._sk = bytes(pk), bytes(sk)
        return self._pk, self._sk

    def encaps(self, bytes pk=b''):
        cdef int result = -1
        cdef bytearray key = bytearray(pk or self._pk)
        _check_size(bytes(key), self.public_key_size, "public key")
        cdef bytearray ct = bytearray(self.ciphertext_size)
        cdef bytearray ss = bytearray(self.shared_secret_size)
        cdef unsigned long long ctlen = len(ct), sslen = len(ss)
        if self.name == "AIGIS_ENC_PLUS_1":
            result = ref.pqmagic_aigis_enc_plus_1_std_mkem_enc(key, ss, ct)
        elif self.name == "AIGIS_ENC_PLUS_2":
            result = ref.pqmagic_aigis_enc_plus_2_std_mkem_enc(key, ss, ct)
        elif self.name == "AIGIS_ENC_PLUS_3":
            result = ref.pqmagic_aigis_enc_plus_3_std_mkem_enc(key, ss, ct)
        elif self.name == "NEV_512_769_C":
            result = ref.pqmagic_nev_512_769_c_std_kem_cca_enc(ss, ct, key)
        elif self.name == "NEV_1024_769_C":
            result = ref.pqmagic_nev_1024_769_c_std_kem_cca_enc(ss, ct, key)
        elif self.name == "NEV_2048_769_C":
            result = ref.pqmagic_nev_2048_769_c_std_kem_cca_enc(ss, ct, key)
        elif self.name == "NEV_512_1409":
            result = ref.pqmagic_nev_512_1409_std_kem_cca_enc(ss, ct, key)
        elif self.name == "NEV_1024_1409":
            result = ref.pqmagic_nev_1024_1409_std_kem_cca_enc(ss, ct, key)
        elif self.name == "NEV_2048_1409":
            result = ref.pqmagic_nev_2048_1409_std_kem_cca_enc(ss, ct, key)
        elif self.name == "NEV_512_3329":
            result = ref.pqmagic_nev_512_3329_std_kem_cca_enc(ss, ct, key)
        elif self.name == "NEV_1024_3329":
            result = ref.pqmagic_nev_1024_3329_std_kem_cca_enc(ss, ct, key)
        elif self.name == "NEV_2048_3329":
            result = ref.pqmagic_nev_2048_3329_std_kem_cca_enc(ss, ct, key)
        elif self.name == "NEV_512_769":
            result = ref.pqmagic_nev_512_769_std_kem_cca_enc(ss, ct, key)
        elif self.name == "NEV_1024_769":
            result = ref.pqmagic_nev_1024_769_std_kem_cca_enc(ss, ct, key)
        elif self.name == "NEV_2048_769":
            result = ref.pqmagic_nev_2048_769_std_kem_cca_enc(ss, ct, key)
        elif self.name == "QIMEN_PIKE_NGCC_1":
            result = ref.pqmagic_qimen_pike_ngcc_1_std_kem_enc(key, len(key), ss, &sslen, ct, &ctlen)
        elif self.name == "QIMEN_PIKE_NGCC_2":
            result = ref.pqmagic_qimen_pike_ngcc_2_std_kem_enc(key, len(key), ss, &sslen, ct, &ctlen)
        elif self.name == "QIMEN_PIKE_NGCC_3":
            result = ref.pqmagic_qimen_pike_ngcc_3_std_kem_enc(key, len(key), ss, &sslen, ct, &ctlen)
        _check_result(result)
        if ctlen != len(ct) or sslen != len(ss):
            raise RuntimeError("Unexpected ciphertext or shared secret length")
        return bytes(ct), bytes(ss)

    def encaps_internal(self, bytes kem_enc_coins, bytes pk=b''):
        cdef int result = -1
        if not self.name.startswith("AIGIS_ENC_PLUS_"):
            raise NotImplementedError("Deterministic encapsulation is not exposed for this algorithm")
        cdef bytearray key = bytearray(pk or self._pk)
        _check_size(bytes(key), self.public_key_size, "public key")
        _check_size(kem_enc_coins, self.shared_secret_size, "encapsulation coins")
        cdef bytearray coins = bytearray(kem_enc_coins)
        cdef bytearray ct = bytearray(self.ciphertext_size)
        cdef bytearray ss = bytearray(self.shared_secret_size)
        if self.name == "AIGIS_ENC_PLUS_1":
            result = ref.pqmagic_aigis_enc_plus_1_std_mdkem_enc(key, coins, ss, ct)
        elif self.name == "AIGIS_ENC_PLUS_2":
            result = ref.pqmagic_aigis_enc_plus_2_std_mdkem_enc(key, coins, ss, ct)
        elif self.name == "AIGIS_ENC_PLUS_3":
            result = ref.pqmagic_aigis_enc_plus_3_std_mdkem_enc(key, coins, ss, ct)
        _check_result(result)
        return bytes(ct), bytes(ss)

    def decaps(self, bytes ct, bytes sk=b''):
        cdef int result = -1
        cdef bytearray key = bytearray(sk or self._sk)
        _check_size(bytes(key), self.secret_key_size, "secret key")
        _check_size(ct, self.ciphertext_size, "ciphertext")
        cdef bytearray ciphertext = bytearray(ct)
        cdef bytearray ss = bytearray(self.shared_secret_size)
        cdef unsigned long long sslen = len(ss)
        if self.name == "AIGIS_ENC_PLUS_1":
            result = ref.pqmagic_aigis_enc_plus_1_std_mkem_dec(key, ciphertext, ss)
        elif self.name == "AIGIS_ENC_PLUS_2":
            result = ref.pqmagic_aigis_enc_plus_2_std_mkem_dec(key, ciphertext, ss)
        elif self.name == "AIGIS_ENC_PLUS_3":
            result = ref.pqmagic_aigis_enc_plus_3_std_mkem_dec(key, ciphertext, ss)
        elif self.name == "NEV_512_769_C":
            result = ref.pqmagic_nev_512_769_c_std_kem_cca_dec(ss, ciphertext, key)
        elif self.name == "NEV_1024_769_C":
            result = ref.pqmagic_nev_1024_769_c_std_kem_cca_dec(ss, ciphertext, key)
        elif self.name == "NEV_2048_769_C":
            result = ref.pqmagic_nev_2048_769_c_std_kem_cca_dec(ss, ciphertext, key)
        elif self.name == "NEV_512_1409":
            result = ref.pqmagic_nev_512_1409_std_kem_cca_dec(ss, ciphertext, key)
        elif self.name == "NEV_1024_1409":
            result = ref.pqmagic_nev_1024_1409_std_kem_cca_dec(ss, ciphertext, key)
        elif self.name == "NEV_2048_1409":
            result = ref.pqmagic_nev_2048_1409_std_kem_cca_dec(ss, ciphertext, key)
        elif self.name == "NEV_512_3329":
            result = ref.pqmagic_nev_512_3329_std_kem_cca_dec(ss, ciphertext, key)
        elif self.name == "NEV_1024_3329":
            result = ref.pqmagic_nev_1024_3329_std_kem_cca_dec(ss, ciphertext, key)
        elif self.name == "NEV_2048_3329":
            result = ref.pqmagic_nev_2048_3329_std_kem_cca_dec(ss, ciphertext, key)
        elif self.name == "NEV_512_769":
            result = ref.pqmagic_nev_512_769_std_kem_cca_dec(ss, ciphertext, key)
        elif self.name == "NEV_1024_769":
            result = ref.pqmagic_nev_1024_769_std_kem_cca_dec(ss, ciphertext, key)
        elif self.name == "NEV_2048_769":
            result = ref.pqmagic_nev_2048_769_std_kem_cca_dec(ss, ciphertext, key)
        elif self.name == "QIMEN_PIKE_NGCC_1":
            result = ref.pqmagic_qimen_pike_ngcc_1_std_kem_dec(key, len(key), ciphertext, len(ciphertext), ss, &sslen)
        elif self.name == "QIMEN_PIKE_NGCC_2":
            result = ref.pqmagic_qimen_pike_ngcc_2_std_kem_dec(key, len(key), ciphertext, len(ciphertext), ss, &sslen)
        elif self.name == "QIMEN_PIKE_NGCC_3":
            result = ref.pqmagic_qimen_pike_ngcc_3_std_kem_dec(key, len(key), ciphertext, len(ciphertext), ss, &sslen)
        _check_result(result)
        if sslen != len(ss):
            raise RuntimeError("Unexpected shared secret length")
        return bytes(ss)

REFERENCE_SIG_ALGORITHMS = (
    'AIGIS_SIG_PLUS_1',
    'AIGIS_SIG_PLUS_2',
    'AIGIS_SIG_PLUS_3',
    'RESOLVED_ALPHA_160f',
    'RESOLVED_ALPHA_160s',
    'RESOLVED_ALPHA_256f',
    'RESOLVED_ALPHA_256s',
    'RESOLVED_ALPHA_384f',
    'RESOLVED_ALPHA_384s',
    'RESOLVED_ALPHA_512f',
    'RESOLVED_ALPHA_512s',
)

cdef class _ReferenceSig:
    cdef readonly str name
    cdef bytes _pk, _sk
    cdef readonly size_t public_key_size, secret_key_size, signature_size

    def __init__(self, str name):
        self.name = name
        self._pk = b""
        self._sk = b""
        if name == "AIGIS_SIG_PLUS_1":
            self.public_key_size = ref.PQMAGIC_AIGIS_SIG_PLUS_1_PUBLICKEYBYTES
            self.secret_key_size = ref.PQMAGIC_AIGIS_SIG_PLUS_1_SECRETKEYBYTES
            self.signature_size = ref.PQMAGIC_AIGIS_SIG_PLUS_1_SIGBYTES
        elif name == "AIGIS_SIG_PLUS_2":
            self.public_key_size = ref.PQMAGIC_AIGIS_SIG_PLUS_2_PUBLICKEYBYTES
            self.secret_key_size = ref.PQMAGIC_AIGIS_SIG_PLUS_2_SECRETKEYBYTES
            self.signature_size = ref.PQMAGIC_AIGIS_SIG_PLUS_2_SIGBYTES
        elif name == "AIGIS_SIG_PLUS_3":
            self.public_key_size = ref.PQMAGIC_AIGIS_SIG_PLUS_3_PUBLICKEYBYTES
            self.secret_key_size = ref.PQMAGIC_AIGIS_SIG_PLUS_3_SECRETKEYBYTES
            self.signature_size = ref.PQMAGIC_AIGIS_SIG_PLUS_3_SIGBYTES
        elif name == "RESOLVED_ALPHA_160f":
            self.public_key_size = ref.pqmagic_resolved_alpha_160f_std_sig_get_pk_len_bytes()
            self.secret_key_size = ref.pqmagic_resolved_alpha_160f_std_sig_get_sk_len_bytes()
            self.signature_size = ref.pqmagic_resolved_alpha_160f_std_sig_get_sn_len_bytes()
        elif name == "RESOLVED_ALPHA_160s":
            self.public_key_size = ref.pqmagic_resolved_alpha_160s_std_sig_get_pk_len_bytes()
            self.secret_key_size = ref.pqmagic_resolved_alpha_160s_std_sig_get_sk_len_bytes()
            self.signature_size = ref.pqmagic_resolved_alpha_160s_std_sig_get_sn_len_bytes()
        elif name == "RESOLVED_ALPHA_256f":
            self.public_key_size = ref.pqmagic_resolved_alpha_256f_std_sig_get_pk_len_bytes()
            self.secret_key_size = ref.pqmagic_resolved_alpha_256f_std_sig_get_sk_len_bytes()
            self.signature_size = ref.pqmagic_resolved_alpha_256f_std_sig_get_sn_len_bytes()
        elif name == "RESOLVED_ALPHA_256s":
            self.public_key_size = ref.pqmagic_resolved_alpha_256s_std_sig_get_pk_len_bytes()
            self.secret_key_size = ref.pqmagic_resolved_alpha_256s_std_sig_get_sk_len_bytes()
            self.signature_size = ref.pqmagic_resolved_alpha_256s_std_sig_get_sn_len_bytes()
        elif name == "RESOLVED_ALPHA_384f":
            self.public_key_size = ref.pqmagic_resolved_alpha_384f_std_sig_get_pk_len_bytes()
            self.secret_key_size = ref.pqmagic_resolved_alpha_384f_std_sig_get_sk_len_bytes()
            self.signature_size = ref.pqmagic_resolved_alpha_384f_std_sig_get_sn_len_bytes()
        elif name == "RESOLVED_ALPHA_384s":
            self.public_key_size = ref.pqmagic_resolved_alpha_384s_std_sig_get_pk_len_bytes()
            self.secret_key_size = ref.pqmagic_resolved_alpha_384s_std_sig_get_sk_len_bytes()
            self.signature_size = ref.pqmagic_resolved_alpha_384s_std_sig_get_sn_len_bytes()
        elif name == "RESOLVED_ALPHA_512f":
            self.public_key_size = ref.pqmagic_resolved_alpha_512f_std_sig_get_pk_len_bytes()
            self.secret_key_size = ref.pqmagic_resolved_alpha_512f_std_sig_get_sk_len_bytes()
            self.signature_size = ref.pqmagic_resolved_alpha_512f_std_sig_get_sn_len_bytes()
        elif name == "RESOLVED_ALPHA_512s":
            self.public_key_size = ref.pqmagic_resolved_alpha_512s_std_sig_get_pk_len_bytes()
            self.secret_key_size = ref.pqmagic_resolved_alpha_512s_std_sig_get_sk_len_bytes()
            self.signature_size = ref.pqmagic_resolved_alpha_512s_std_sig_get_sn_len_bytes()
        else:
            raise ValueError("Invalid algorithm name.")

    def keypair(self):
        cdef int result = -1
        cdef bytearray pk = bytearray(self.public_key_size)
        cdef bytearray sk = bytearray(self.secret_key_size)
        cdef unsigned long long pklen = len(pk), sklen = len(sk)
        if self.name == "AIGIS_SIG_PLUS_1":
            result = ref.pqmagic_aigis_sig_plus_1_std_msig_keygen(pk, sk)
        elif self.name == "AIGIS_SIG_PLUS_2":
            result = ref.pqmagic_aigis_sig_plus_2_std_msig_keygen(pk, sk)
        elif self.name == "AIGIS_SIG_PLUS_3":
            result = ref.pqmagic_aigis_sig_plus_3_std_msig_keygen(pk, sk)
        elif self.name == "RESOLVED_ALPHA_160f":
            result = ref.pqmagic_resolved_alpha_160f_std_sig_keygen(pk, &pklen, sk, &sklen)
        elif self.name == "RESOLVED_ALPHA_160s":
            result = ref.pqmagic_resolved_alpha_160s_std_sig_keygen(pk, &pklen, sk, &sklen)
        elif self.name == "RESOLVED_ALPHA_256f":
            result = ref.pqmagic_resolved_alpha_256f_std_sig_keygen(pk, &pklen, sk, &sklen)
        elif self.name == "RESOLVED_ALPHA_256s":
            result = ref.pqmagic_resolved_alpha_256s_std_sig_keygen(pk, &pklen, sk, &sklen)
        elif self.name == "RESOLVED_ALPHA_384f":
            result = ref.pqmagic_resolved_alpha_384f_std_sig_keygen(pk, &pklen, sk, &sklen)
        elif self.name == "RESOLVED_ALPHA_384s":
            result = ref.pqmagic_resolved_alpha_384s_std_sig_keygen(pk, &pklen, sk, &sklen)
        elif self.name == "RESOLVED_ALPHA_512f":
            result = ref.pqmagic_resolved_alpha_512f_std_sig_keygen(pk, &pklen, sk, &sklen)
        elif self.name == "RESOLVED_ALPHA_512s":
            result = ref.pqmagic_resolved_alpha_512s_std_sig_keygen(pk, &pklen, sk, &sklen)
        _check_result(result)
        if pklen != len(pk) or sklen != len(sk):
            raise RuntimeError("Unexpected key length from PQMagic")
        self._pk, self._sk = bytes(pk), bytes(sk)
        return self._pk, self._sk

    def sign(self, bytes m, bytes ctx=b'', bytes sk=b''):
        cdef int result = -1
        # Match the existing no-context Sig API: second positional argument is sk.
        if ctx and sk:
            raise ValueError("This algorithm does not support a context")
        cdef bytearray key = bytearray(sk or ctx or self._sk)
        _check_size(bytes(key), self.secret_key_size, "secret key")
        cdef bytearray message = bytearray(m)
        cdef bytearray signature = bytearray(self.signature_size)
        cdef unsigned long long siglen = len(signature)
        if self.name == "AIGIS_SIG_PLUS_1":
            result = ref.pqmagic_aigis_sig_plus_1_std_msig_sign(key, message, len(message), signature, &siglen)
        elif self.name == "AIGIS_SIG_PLUS_2":
            result = ref.pqmagic_aigis_sig_plus_2_std_msig_sign(key, message, len(message), signature, &siglen)
        elif self.name == "AIGIS_SIG_PLUS_3":
            result = ref.pqmagic_aigis_sig_plus_3_std_msig_sign(key, message, len(message), signature, &siglen)
        elif self.name == "RESOLVED_ALPHA_160f":
            result = ref.pqmagic_resolved_alpha_160f_std_sig_sign(key, len(key), message, len(message), signature, &siglen)
        elif self.name == "RESOLVED_ALPHA_160s":
            result = ref.pqmagic_resolved_alpha_160s_std_sig_sign(key, len(key), message, len(message), signature, &siglen)
        elif self.name == "RESOLVED_ALPHA_256f":
            result = ref.pqmagic_resolved_alpha_256f_std_sig_sign(key, len(key), message, len(message), signature, &siglen)
        elif self.name == "RESOLVED_ALPHA_256s":
            result = ref.pqmagic_resolved_alpha_256s_std_sig_sign(key, len(key), message, len(message), signature, &siglen)
        elif self.name == "RESOLVED_ALPHA_384f":
            result = ref.pqmagic_resolved_alpha_384f_std_sig_sign(key, len(key), message, len(message), signature, &siglen)
        elif self.name == "RESOLVED_ALPHA_384s":
            result = ref.pqmagic_resolved_alpha_384s_std_sig_sign(key, len(key), message, len(message), signature, &siglen)
        elif self.name == "RESOLVED_ALPHA_512f":
            result = ref.pqmagic_resolved_alpha_512f_std_sig_sign(key, len(key), message, len(message), signature, &siglen)
        elif self.name == "RESOLVED_ALPHA_512s":
            result = ref.pqmagic_resolved_alpha_512s_std_sig_sign(key, len(key), message, len(message), signature, &siglen)
        _check_result(result)
        if siglen == 0 or siglen > len(signature):
            raise RuntimeError("Unexpected signature length")
        return bytes(signature[:siglen])

    def verify(self, bytes sig, bytes m, bytes ctx=b'', bytes pk=b''):
        cdef int result = -1
        if ctx and pk:
            raise ValueError("This algorithm does not support a context")
        cdef bytearray key = bytearray(pk or ctx or self._pk)
        _check_size(bytes(key), self.public_key_size, "public key")
        if not sig or len(sig) > self.signature_size:
            return False
        cdef bytearray signature = bytearray(sig)
        cdef bytearray message = bytearray(m)
        if self.name == "AIGIS_SIG_PLUS_1":
            result = ref.pqmagic_aigis_sig_plus_1_std_msig_verf(key, signature, len(signature), message, len(message))
        elif self.name == "AIGIS_SIG_PLUS_2":
            result = ref.pqmagic_aigis_sig_plus_2_std_msig_verf(key, signature, len(signature), message, len(message))
        elif self.name == "AIGIS_SIG_PLUS_3":
            result = ref.pqmagic_aigis_sig_plus_3_std_msig_verf(key, signature, len(signature), message, len(message))
        elif self.name == "RESOLVED_ALPHA_160f":
            result = ref.pqmagic_resolved_alpha_160f_std_sig_verify(key, len(key), signature, len(signature), message, len(message))
        elif self.name == "RESOLVED_ALPHA_160s":
            result = ref.pqmagic_resolved_alpha_160s_std_sig_verify(key, len(key), signature, len(signature), message, len(message))
        elif self.name == "RESOLVED_ALPHA_256f":
            result = ref.pqmagic_resolved_alpha_256f_std_sig_verify(key, len(key), signature, len(signature), message, len(message))
        elif self.name == "RESOLVED_ALPHA_256s":
            result = ref.pqmagic_resolved_alpha_256s_std_sig_verify(key, len(key), signature, len(signature), message, len(message))
        elif self.name == "RESOLVED_ALPHA_384f":
            result = ref.pqmagic_resolved_alpha_384f_std_sig_verify(key, len(key), signature, len(signature), message, len(message))
        elif self.name == "RESOLVED_ALPHA_384s":
            result = ref.pqmagic_resolved_alpha_384s_std_sig_verify(key, len(key), signature, len(signature), message, len(message))
        elif self.name == "RESOLVED_ALPHA_512f":
            result = ref.pqmagic_resolved_alpha_512f_std_sig_verify(key, len(key), signature, len(signature), message, len(message))
        elif self.name == "RESOLVED_ALPHA_512s":
            result = ref.pqmagic_resolved_alpha_512s_std_sig_verify(key, len(key), signature, len(signature), message, len(message))
        return result == 0

    def sign_pack(self, bytes m, bytes ctx=b'', bytes sk=b''):
        return self.sign(m, ctx, sk) + m

    def open(self, bytes m, bytes sm, bytes ctx=b'', bytes pk=b''):
        siglen = len(sm) - len(m)
        if siglen <= 0 or siglen > self.signature_size:
            return False
        if sm[siglen:] != m:
            return False
        return self.verify(sm[:siglen], m, ctx, pk)

REFERENCE_AKE_ALGORITHMS = (
    'NEV_AKE_512_769_C',
    'NEV_AKE_1024_769_C',
    'NEV_AKE_2048_769_C',
    'NEV_AKE_512_1409',
    'NEV_AKE_1024_1409',
    'NEV_AKE_2048_1409',
    'NEV_AKE_512_769',
    'NEV_AKE_1024_769',
    'NEV_AKE_2048_769',
)

cdef class Ake:
    cdef readonly str name
    cdef bytes _pk, _sk
    cdef readonly size_t public_key_size, secret_key_size, message_size, response_size, state_size, shared_secret_size, identity_size

    def __init__(self, str name):
        self.name = name
        self._pk = b""
        self._sk = b""
        if name == "NEV_AKE_512_769_C":
            self.public_key_size = ref.PQMAGIC_NEV_AKE_512_769_C_PUBLICKEYBYTES
            self.secret_key_size = ref.PQMAGIC_NEV_AKE_512_769_C_SECRETKEYBYTES
            self.message_size = ref.PQMAGIC_NEV_AKE_512_769_C_M1_BYTES
            self.response_size = ref.PQMAGIC_NEV_AKE_512_769_C_M2_BYTES
            self.state_size = ref.PQMAGIC_NEV_AKE_512_769_C_STATE_BYTES
            self.shared_secret_size = ref.PQMAGIC_NEV_AKE_512_769_C_BYTES
            self.identity_size = ref.PQMAGIC_NEV_AKE_512_769_C_BYTES
        elif name == "NEV_AKE_1024_769_C":
            self.public_key_size = ref.PQMAGIC_NEV_AKE_1024_769_C_PUBLICKEYBYTES
            self.secret_key_size = ref.PQMAGIC_NEV_AKE_1024_769_C_SECRETKEYBYTES
            self.message_size = ref.PQMAGIC_NEV_AKE_1024_769_C_M1_BYTES
            self.response_size = ref.PQMAGIC_NEV_AKE_1024_769_C_M2_BYTES
            self.state_size = ref.PQMAGIC_NEV_AKE_1024_769_C_STATE_BYTES
            self.shared_secret_size = ref.PQMAGIC_NEV_AKE_1024_769_C_BYTES
            self.identity_size = ref.PQMAGIC_NEV_AKE_1024_769_C_BYTES
        elif name == "NEV_AKE_2048_769_C":
            self.public_key_size = ref.PQMAGIC_NEV_AKE_2048_769_C_PUBLICKEYBYTES
            self.secret_key_size = ref.PQMAGIC_NEV_AKE_2048_769_C_SECRETKEYBYTES
            self.message_size = ref.PQMAGIC_NEV_AKE_2048_769_C_M1_BYTES
            self.response_size = ref.PQMAGIC_NEV_AKE_2048_769_C_M2_BYTES
            self.state_size = ref.PQMAGIC_NEV_AKE_2048_769_C_STATE_BYTES
            self.shared_secret_size = ref.PQMAGIC_NEV_AKE_2048_769_C_BYTES
            self.identity_size = ref.PQMAGIC_NEV_AKE_2048_769_C_BYTES
        elif name == "NEV_AKE_512_1409":
            self.public_key_size = ref.PQMAGIC_NEV_AKE_512_1409_PUBLICKEYBYTES
            self.secret_key_size = ref.PQMAGIC_NEV_AKE_512_1409_SECRETKEYBYTES
            self.message_size = ref.PQMAGIC_NEV_AKE_512_1409_M1_BYTES
            self.response_size = ref.PQMAGIC_NEV_AKE_512_1409_M2_BYTES
            self.state_size = ref.PQMAGIC_NEV_AKE_512_1409_STATE_BYTES
            self.shared_secret_size = ref.PQMAGIC_NEV_AKE_512_1409_BYTES
            self.identity_size = ref.PQMAGIC_NEV_AKE_512_1409_BYTES
        elif name == "NEV_AKE_1024_1409":
            self.public_key_size = ref.PQMAGIC_NEV_AKE_1024_1409_PUBLICKEYBYTES
            self.secret_key_size = ref.PQMAGIC_NEV_AKE_1024_1409_SECRETKEYBYTES
            self.message_size = ref.PQMAGIC_NEV_AKE_1024_1409_M1_BYTES
            self.response_size = ref.PQMAGIC_NEV_AKE_1024_1409_M2_BYTES
            self.state_size = ref.PQMAGIC_NEV_AKE_1024_1409_STATE_BYTES
            self.shared_secret_size = ref.PQMAGIC_NEV_AKE_1024_1409_BYTES
            self.identity_size = ref.PQMAGIC_NEV_AKE_1024_1409_BYTES
        elif name == "NEV_AKE_2048_1409":
            self.public_key_size = ref.PQMAGIC_NEV_AKE_2048_1409_PUBLICKEYBYTES
            self.secret_key_size = ref.PQMAGIC_NEV_AKE_2048_1409_SECRETKEYBYTES
            self.message_size = ref.PQMAGIC_NEV_AKE_2048_1409_M1_BYTES
            self.response_size = ref.PQMAGIC_NEV_AKE_2048_1409_M2_BYTES
            self.state_size = ref.PQMAGIC_NEV_AKE_2048_1409_STATE_BYTES
            self.shared_secret_size = ref.PQMAGIC_NEV_AKE_2048_1409_BYTES
            self.identity_size = ref.PQMAGIC_NEV_AKE_2048_1409_BYTES
        elif name == "NEV_AKE_512_769":
            self.public_key_size = ref.PQMAGIC_NEV_AKE_512_769_PUBLICKEYBYTES
            self.secret_key_size = ref.PQMAGIC_NEV_AKE_512_769_SECRETKEYBYTES
            self.message_size = ref.PQMAGIC_NEV_AKE_512_769_M1_BYTES
            self.response_size = ref.PQMAGIC_NEV_AKE_512_769_M2_BYTES
            self.state_size = ref.PQMAGIC_NEV_AKE_512_769_STATE_BYTES
            self.shared_secret_size = ref.PQMAGIC_NEV_AKE_512_769_BYTES
            self.identity_size = ref.PQMAGIC_NEV_AKE_512_769_BYTES
        elif name == "NEV_AKE_1024_769":
            self.public_key_size = ref.PQMAGIC_NEV_AKE_1024_769_PUBLICKEYBYTES
            self.secret_key_size = ref.PQMAGIC_NEV_AKE_1024_769_SECRETKEYBYTES
            self.message_size = ref.PQMAGIC_NEV_AKE_1024_769_M1_BYTES
            self.response_size = ref.PQMAGIC_NEV_AKE_1024_769_M2_BYTES
            self.state_size = ref.PQMAGIC_NEV_AKE_1024_769_STATE_BYTES
            self.shared_secret_size = ref.PQMAGIC_NEV_AKE_1024_769_BYTES
            self.identity_size = ref.PQMAGIC_NEV_AKE_1024_769_BYTES
        elif name == "NEV_AKE_2048_769":
            self.public_key_size = ref.PQMAGIC_NEV_AKE_2048_769_PUBLICKEYBYTES
            self.secret_key_size = ref.PQMAGIC_NEV_AKE_2048_769_SECRETKEYBYTES
            self.message_size = ref.PQMAGIC_NEV_AKE_2048_769_M1_BYTES
            self.response_size = ref.PQMAGIC_NEV_AKE_2048_769_M2_BYTES
            self.state_size = ref.PQMAGIC_NEV_AKE_2048_769_STATE_BYTES
            self.shared_secret_size = ref.PQMAGIC_NEV_AKE_2048_769_BYTES
            self.identity_size = ref.PQMAGIC_NEV_AKE_2048_769_BYTES
        else:
            raise ValueError("Invalid algorithm name.")

    def keypair(self):
        cdef int result = -1
        cdef bytearray pk = bytearray(self.public_key_size)
        cdef bytearray sk = bytearray(self.secret_key_size)
        cdef unsigned long long pklen = len(pk), sklen = len(sk)
        if self.name == "NEV_AKE_512_769_C":
            result = ref.pqmagic_nev_ake_512_769_c_std_ake_party_keygen(pk, sk)
        elif self.name == "NEV_AKE_1024_769_C":
            result = ref.pqmagic_nev_ake_1024_769_c_std_ake_party_keygen(pk, sk)
        elif self.name == "NEV_AKE_2048_769_C":
            result = ref.pqmagic_nev_ake_2048_769_c_std_ake_party_keygen(pk, sk)
        elif self.name == "NEV_AKE_512_1409":
            result = ref.pqmagic_nev_ake_512_1409_std_ake_party_keygen(pk, sk)
        elif self.name == "NEV_AKE_1024_1409":
            result = ref.pqmagic_nev_ake_1024_1409_std_ake_party_keygen(pk, sk)
        elif self.name == "NEV_AKE_2048_1409":
            result = ref.pqmagic_nev_ake_2048_1409_std_ake_party_keygen(pk, sk)
        elif self.name == "NEV_AKE_512_769":
            result = ref.pqmagic_nev_ake_512_769_std_ake_party_keygen(pk, sk)
        elif self.name == "NEV_AKE_1024_769":
            result = ref.pqmagic_nev_ake_1024_769_std_ake_party_keygen(pk, sk)
        elif self.name == "NEV_AKE_2048_769":
            result = ref.pqmagic_nev_ake_2048_769_std_ake_party_keygen(pk, sk)
        _check_result(result)
        if pklen != len(pk) or sklen != len(sk):
            raise RuntimeError("Unexpected key length from PQMagic")
        self._pk, self._sk = bytes(pk), bytes(sk)
        return self._pk, self._sk

    def init(self, bytes pk, bytes sk=b''):
        """Initiator: return (message, private state) for the responder's public key."""
        sk = sk or self._sk
        _check_size(sk, self.secret_key_size, "secret key")
        _check_size(pk, self.public_key_size, "peer public key")
        cdef bytearray message = bytearray(self.message_size)
        cdef bytearray state = bytearray(self.state_size)
        if self.name == "NEV_AKE_512_769_C":
            ref.pqmagic_nev_ake_512_769_c_std_ake_init(message, state, sk, pk)
        elif self.name == "NEV_AKE_1024_769_C":
            ref.pqmagic_nev_ake_1024_769_c_std_ake_init(message, state, sk, pk)
        elif self.name == "NEV_AKE_2048_769_C":
            ref.pqmagic_nev_ake_2048_769_c_std_ake_init(message, state, sk, pk)
        elif self.name == "NEV_AKE_512_1409":
            ref.pqmagic_nev_ake_512_1409_std_ake_init(message, state, sk, pk)
        elif self.name == "NEV_AKE_1024_1409":
            ref.pqmagic_nev_ake_1024_1409_std_ake_init(message, state, sk, pk)
        elif self.name == "NEV_AKE_2048_1409":
            ref.pqmagic_nev_ake_2048_1409_std_ake_init(message, state, sk, pk)
        elif self.name == "NEV_AKE_512_769":
            ref.pqmagic_nev_ake_512_769_std_ake_init(message, state, sk, pk)
        elif self.name == "NEV_AKE_1024_769":
            ref.pqmagic_nev_ake_1024_769_std_ake_init(message, state, sk, pk)
        elif self.name == "NEV_AKE_2048_769":
            ref.pqmagic_nev_ake_2048_769_std_ake_init(message, state, sk, pk)
        return bytes(message), bytes(state)

    def respond(self, bytes message, bytes idi, bytes idj, bytes pk, bytes sk=b''):
        """Responder: return (response, shared secret); pk belongs to the initiator."""
        sk = sk or self._sk
        _check_size(sk, self.secret_key_size, "secret key")
        _check_size(pk, self.public_key_size, "peer public key")
        _check_size(message, self.message_size, "message")
        _check_size(idi, self.identity_size, "initiator identity")
        _check_size(idj, self.identity_size, "responder identity")
        cdef bytearray response = bytearray(self.response_size)
        cdef bytearray key = bytearray(self.shared_secret_size)
        if self.name == "NEV_AKE_512_769_C":
            ref.pqmagic_nev_ake_512_769_c_std_ake_der_response(response, key, idi, idj, sk, pk, message)
        elif self.name == "NEV_AKE_1024_769_C":
            ref.pqmagic_nev_ake_1024_769_c_std_ake_der_response(response, key, idi, idj, sk, pk, message)
        elif self.name == "NEV_AKE_2048_769_C":
            ref.pqmagic_nev_ake_2048_769_c_std_ake_der_response(response, key, idi, idj, sk, pk, message)
        elif self.name == "NEV_AKE_512_1409":
            ref.pqmagic_nev_ake_512_1409_std_ake_der_response(response, key, idi, idj, sk, pk, message)
        elif self.name == "NEV_AKE_1024_1409":
            ref.pqmagic_nev_ake_1024_1409_std_ake_der_response(response, key, idi, idj, sk, pk, message)
        elif self.name == "NEV_AKE_2048_1409":
            ref.pqmagic_nev_ake_2048_1409_std_ake_der_response(response, key, idi, idj, sk, pk, message)
        elif self.name == "NEV_AKE_512_769":
            ref.pqmagic_nev_ake_512_769_std_ake_der_response(response, key, idi, idj, sk, pk, message)
        elif self.name == "NEV_AKE_1024_769":
            ref.pqmagic_nev_ake_1024_769_std_ake_der_response(response, key, idi, idj, sk, pk, message)
        elif self.name == "NEV_AKE_2048_769":
            ref.pqmagic_nev_ake_2048_769_std_ake_der_response(response, key, idi, idj, sk, pk, message)
        return bytes(response), bytes(key)

    def finalize(self, bytes state, bytes response, bytes idi, bytes idj, bytes pk, bytes sk=b''):
        """Initiator: derive the shared secret; pk belongs to the responder."""
        sk = sk or self._sk
        _check_size(sk, self.secret_key_size, "secret key")
        _check_size(pk, self.public_key_size, "peer public key")
        _check_size(state, self.state_size, "state")
        _check_size(response, self.response_size, "response")
        _check_size(idi, self.identity_size, "initiator identity")
        _check_size(idj, self.identity_size, "responder identity")
        cdef bytearray key = bytearray(self.shared_secret_size)
        if self.name == "NEV_AKE_512_769_C":
            ref.pqmagic_nev_ake_512_769_c_std_ake_der_init(key, idi, idj, sk, pk, state, response)
        elif self.name == "NEV_AKE_1024_769_C":
            ref.pqmagic_nev_ake_1024_769_c_std_ake_der_init(key, idi, idj, sk, pk, state, response)
        elif self.name == "NEV_AKE_2048_769_C":
            ref.pqmagic_nev_ake_2048_769_c_std_ake_der_init(key, idi, idj, sk, pk, state, response)
        elif self.name == "NEV_AKE_512_1409":
            ref.pqmagic_nev_ake_512_1409_std_ake_der_init(key, idi, idj, sk, pk, state, response)
        elif self.name == "NEV_AKE_1024_1409":
            ref.pqmagic_nev_ake_1024_1409_std_ake_der_init(key, idi, idj, sk, pk, state, response)
        elif self.name == "NEV_AKE_2048_1409":
            ref.pqmagic_nev_ake_2048_1409_std_ake_der_init(key, idi, idj, sk, pk, state, response)
        elif self.name == "NEV_AKE_512_769":
            ref.pqmagic_nev_ake_512_769_std_ake_der_init(key, idi, idj, sk, pk, state, response)
        elif self.name == "NEV_AKE_1024_769":
            ref.pqmagic_nev_ake_1024_769_std_ake_der_init(key, idi, idj, sk, pk, state, response)
        elif self.name == "NEV_AKE_2048_769":
            ref.pqmagic_nev_ake_2048_769_std_ake_der_init(key, idi, idj, sk, pk, state, response)
        return bytes(key)

