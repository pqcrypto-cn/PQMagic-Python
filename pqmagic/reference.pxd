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

from libc.stdint cimport uint8_t

cdef extern from "pqmagic_reference_api.h":
    int PQMAGIC_AIGIS_ENC_PLUS_1_PUBLICKEYBYTES
    int PQMAGIC_AIGIS_ENC_PLUS_1_SECRETKEYBYTES
    int PQMAGIC_AIGIS_ENC_PLUS_1_CIPHERTEXTBYTES
    int PQMAGIC_AIGIS_ENC_PLUS_1_BYTES
    int pqmagic_aigis_enc_plus_1_std_mkem_keygen(uint8_t *pk, uint8_t *sk)
    int pqmagic_aigis_enc_plus_1_std_mkem_enc(uint8_t *pk, uint8_t *ss, uint8_t *ct)
    int pqmagic_aigis_enc_plus_1_std_mdkem_enc(uint8_t *pk, uint8_t *rnd, uint8_t *ss, uint8_t *ct)
    int pqmagic_aigis_enc_plus_1_std_mkem_dec(uint8_t *sk, uint8_t *ct, uint8_t *ss)
    int PQMAGIC_AIGIS_ENC_PLUS_2_PUBLICKEYBYTES
    int PQMAGIC_AIGIS_ENC_PLUS_2_SECRETKEYBYTES
    int PQMAGIC_AIGIS_ENC_PLUS_2_CIPHERTEXTBYTES
    int PQMAGIC_AIGIS_ENC_PLUS_2_BYTES
    int pqmagic_aigis_enc_plus_2_std_mkem_keygen(uint8_t *pk, uint8_t *sk)
    int pqmagic_aigis_enc_plus_2_std_mkem_enc(uint8_t *pk, uint8_t *ss, uint8_t *ct)
    int pqmagic_aigis_enc_plus_2_std_mdkem_enc(uint8_t *pk, uint8_t *rnd, uint8_t *ss, uint8_t *ct)
    int pqmagic_aigis_enc_plus_2_std_mkem_dec(uint8_t *sk, uint8_t *ct, uint8_t *ss)
    int PQMAGIC_AIGIS_ENC_PLUS_3_PUBLICKEYBYTES
    int PQMAGIC_AIGIS_ENC_PLUS_3_SECRETKEYBYTES
    int PQMAGIC_AIGIS_ENC_PLUS_3_CIPHERTEXTBYTES
    int PQMAGIC_AIGIS_ENC_PLUS_3_BYTES
    int pqmagic_aigis_enc_plus_3_std_mkem_keygen(uint8_t *pk, uint8_t *sk)
    int pqmagic_aigis_enc_plus_3_std_mkem_enc(uint8_t *pk, uint8_t *ss, uint8_t *ct)
    int pqmagic_aigis_enc_plus_3_std_mdkem_enc(uint8_t *pk, uint8_t *rnd, uint8_t *ss, uint8_t *ct)
    int pqmagic_aigis_enc_plus_3_std_mkem_dec(uint8_t *sk, uint8_t *ct, uint8_t *ss)
    int PQMAGIC_NEV_512_769_C_PUBLICKEYBYTES
    int PQMAGIC_NEV_512_769_C_SECRETKEYBYTES
    int PQMAGIC_NEV_512_769_C_CIPHERTEXTBYTES
    int PQMAGIC_NEV_512_769_C_BYTES
    int pqmagic_nev_512_769_c_std_kem_cca_keygen(uint8_t *pk, uint8_t *sk)
    int pqmagic_nev_512_769_c_std_kem_cca_enc(uint8_t *ss, uint8_t *ct, const uint8_t *pk)
    int pqmagic_nev_512_769_c_std_kem_cca_dec(uint8_t *ss, uint8_t *ct, uint8_t *sk)
    int PQMAGIC_NEV_1024_769_C_PUBLICKEYBYTES
    int PQMAGIC_NEV_1024_769_C_SECRETKEYBYTES
    int PQMAGIC_NEV_1024_769_C_CIPHERTEXTBYTES
    int PQMAGIC_NEV_1024_769_C_BYTES
    int pqmagic_nev_1024_769_c_std_kem_cca_keygen(uint8_t *pk, uint8_t *sk)
    int pqmagic_nev_1024_769_c_std_kem_cca_enc(uint8_t *ss, uint8_t *ct, const uint8_t *pk)
    int pqmagic_nev_1024_769_c_std_kem_cca_dec(uint8_t *ss, uint8_t *ct, uint8_t *sk)
    int PQMAGIC_NEV_2048_769_C_PUBLICKEYBYTES
    int PQMAGIC_NEV_2048_769_C_SECRETKEYBYTES
    int PQMAGIC_NEV_2048_769_C_CIPHERTEXTBYTES
    int PQMAGIC_NEV_2048_769_C_BYTES
    int pqmagic_nev_2048_769_c_std_kem_cca_keygen(uint8_t *pk, uint8_t *sk)
    int pqmagic_nev_2048_769_c_std_kem_cca_enc(uint8_t *ss, uint8_t *ct, const uint8_t *pk)
    int pqmagic_nev_2048_769_c_std_kem_cca_dec(uint8_t *ss, uint8_t *ct, uint8_t *sk)
    int PQMAGIC_NEV_512_1409_PUBLICKEYBYTES
    int PQMAGIC_NEV_512_1409_SECRETKEYBYTES
    int PQMAGIC_NEV_512_1409_CIPHERTEXTBYTES
    int PQMAGIC_NEV_512_1409_BYTES
    int pqmagic_nev_512_1409_std_kem_cca_keygen(uint8_t *pk, uint8_t *sk)
    int pqmagic_nev_512_1409_std_kem_cca_enc(uint8_t *ss, uint8_t *ct, const uint8_t *pk)
    int pqmagic_nev_512_1409_std_kem_cca_dec(uint8_t *ss, uint8_t *ct, uint8_t *sk)
    int PQMAGIC_NEV_1024_1409_PUBLICKEYBYTES
    int PQMAGIC_NEV_1024_1409_SECRETKEYBYTES
    int PQMAGIC_NEV_1024_1409_CIPHERTEXTBYTES
    int PQMAGIC_NEV_1024_1409_BYTES
    int pqmagic_nev_1024_1409_std_kem_cca_keygen(uint8_t *pk, uint8_t *sk)
    int pqmagic_nev_1024_1409_std_kem_cca_enc(uint8_t *ss, uint8_t *ct, const uint8_t *pk)
    int pqmagic_nev_1024_1409_std_kem_cca_dec(uint8_t *ss, uint8_t *ct, uint8_t *sk)
    int PQMAGIC_NEV_2048_1409_PUBLICKEYBYTES
    int PQMAGIC_NEV_2048_1409_SECRETKEYBYTES
    int PQMAGIC_NEV_2048_1409_CIPHERTEXTBYTES
    int PQMAGIC_NEV_2048_1409_BYTES
    int pqmagic_nev_2048_1409_std_kem_cca_keygen(uint8_t *pk, uint8_t *sk)
    int pqmagic_nev_2048_1409_std_kem_cca_enc(uint8_t *ss, uint8_t *ct, const uint8_t *pk)
    int pqmagic_nev_2048_1409_std_kem_cca_dec(uint8_t *ss, uint8_t *ct, uint8_t *sk)
    int PQMAGIC_NEV_512_3329_PUBLICKEYBYTES
    int PQMAGIC_NEV_512_3329_SECRETKEYBYTES
    int PQMAGIC_NEV_512_3329_CIPHERTEXTBYTES
    int PQMAGIC_NEV_512_3329_BYTES
    int pqmagic_nev_512_3329_std_kem_cca_keygen(uint8_t *pk, uint8_t *sk)
    int pqmagic_nev_512_3329_std_kem_cca_enc(uint8_t *ss, uint8_t *ct, const uint8_t *pk)
    int pqmagic_nev_512_3329_std_kem_cca_dec(uint8_t *ss, uint8_t *ct, uint8_t *sk)
    int PQMAGIC_NEV_1024_3329_PUBLICKEYBYTES
    int PQMAGIC_NEV_1024_3329_SECRETKEYBYTES
    int PQMAGIC_NEV_1024_3329_CIPHERTEXTBYTES
    int PQMAGIC_NEV_1024_3329_BYTES
    int pqmagic_nev_1024_3329_std_kem_cca_keygen(uint8_t *pk, uint8_t *sk)
    int pqmagic_nev_1024_3329_std_kem_cca_enc(uint8_t *ss, uint8_t *ct, const uint8_t *pk)
    int pqmagic_nev_1024_3329_std_kem_cca_dec(uint8_t *ss, uint8_t *ct, uint8_t *sk)
    int PQMAGIC_NEV_2048_3329_PUBLICKEYBYTES
    int PQMAGIC_NEV_2048_3329_SECRETKEYBYTES
    int PQMAGIC_NEV_2048_3329_CIPHERTEXTBYTES
    int PQMAGIC_NEV_2048_3329_BYTES
    int pqmagic_nev_2048_3329_std_kem_cca_keygen(uint8_t *pk, uint8_t *sk)
    int pqmagic_nev_2048_3329_std_kem_cca_enc(uint8_t *ss, uint8_t *ct, const uint8_t *pk)
    int pqmagic_nev_2048_3329_std_kem_cca_dec(uint8_t *ss, uint8_t *ct, uint8_t *sk)
    int PQMAGIC_NEV_512_769_PUBLICKEYBYTES
    int PQMAGIC_NEV_512_769_SECRETKEYBYTES
    int PQMAGIC_NEV_512_769_CIPHERTEXTBYTES
    int PQMAGIC_NEV_512_769_BYTES
    int pqmagic_nev_512_769_std_kem_cca_keygen(uint8_t *pk, uint8_t *sk)
    int pqmagic_nev_512_769_std_kem_cca_enc(uint8_t *ss, uint8_t *ct, const uint8_t *pk)
    int pqmagic_nev_512_769_std_kem_cca_dec(uint8_t *ss, uint8_t *ct, uint8_t *sk)
    int PQMAGIC_NEV_1024_769_PUBLICKEYBYTES
    int PQMAGIC_NEV_1024_769_SECRETKEYBYTES
    int PQMAGIC_NEV_1024_769_CIPHERTEXTBYTES
    int PQMAGIC_NEV_1024_769_BYTES
    int pqmagic_nev_1024_769_std_kem_cca_keygen(uint8_t *pk, uint8_t *sk)
    int pqmagic_nev_1024_769_std_kem_cca_enc(uint8_t *ss, uint8_t *ct, const uint8_t *pk)
    int pqmagic_nev_1024_769_std_kem_cca_dec(uint8_t *ss, uint8_t *ct, uint8_t *sk)
    int PQMAGIC_NEV_2048_769_PUBLICKEYBYTES
    int PQMAGIC_NEV_2048_769_SECRETKEYBYTES
    int PQMAGIC_NEV_2048_769_CIPHERTEXTBYTES
    int PQMAGIC_NEV_2048_769_BYTES
    int pqmagic_nev_2048_769_std_kem_cca_keygen(uint8_t *pk, uint8_t *sk)
    int pqmagic_nev_2048_769_std_kem_cca_enc(uint8_t *ss, uint8_t *ct, const uint8_t *pk)
    int pqmagic_nev_2048_769_std_kem_cca_dec(uint8_t *ss, uint8_t *ct, uint8_t *sk)
    int PQMAGIC_NEV_AKE_512_769_C_PUBLICKEYBYTES
    int PQMAGIC_NEV_AKE_512_769_C_SECRETKEYBYTES
    int PQMAGIC_NEV_AKE_512_769_C_M1_BYTES
    int PQMAGIC_NEV_AKE_512_769_C_M2_BYTES
    int PQMAGIC_NEV_AKE_512_769_C_STATE_BYTES
    int PQMAGIC_NEV_AKE_512_769_C_BYTES
    int pqmagic_nev_ake_512_769_c_std_ake_party_keygen(uint8_t *pk, uint8_t *sk)
    void pqmagic_nev_ake_512_769_c_std_ake_keygen(uint8_t *pki, uint8_t *ski, uint8_t *pkj, uint8_t *skj)
    void pqmagic_nev_ake_512_769_c_std_ake_init(uint8_t *message, uint8_t *state, const uint8_t *ski, const uint8_t *pkj)
    void pqmagic_nev_ake_512_769_c_std_ake_der_response(uint8_t *response, uint8_t *key, const uint8_t *idi, const uint8_t *idj, const uint8_t *skj, const uint8_t *pki, const uint8_t *message)
    void pqmagic_nev_ake_512_769_c_std_ake_der_init(uint8_t *key, const uint8_t *idi, const uint8_t *idj, const uint8_t *ski, const uint8_t *pkj, const uint8_t *state, const uint8_t *response)
    int PQMAGIC_NEV_AKE_1024_769_C_PUBLICKEYBYTES
    int PQMAGIC_NEV_AKE_1024_769_C_SECRETKEYBYTES
    int PQMAGIC_NEV_AKE_1024_769_C_M1_BYTES
    int PQMAGIC_NEV_AKE_1024_769_C_M2_BYTES
    int PQMAGIC_NEV_AKE_1024_769_C_STATE_BYTES
    int PQMAGIC_NEV_AKE_1024_769_C_BYTES
    int pqmagic_nev_ake_1024_769_c_std_ake_party_keygen(uint8_t *pk, uint8_t *sk)
    void pqmagic_nev_ake_1024_769_c_std_ake_keygen(uint8_t *pki, uint8_t *ski, uint8_t *pkj, uint8_t *skj)
    void pqmagic_nev_ake_1024_769_c_std_ake_init(uint8_t *message, uint8_t *state, const uint8_t *ski, const uint8_t *pkj)
    void pqmagic_nev_ake_1024_769_c_std_ake_der_response(uint8_t *response, uint8_t *key, const uint8_t *idi, const uint8_t *idj, const uint8_t *skj, const uint8_t *pki, const uint8_t *message)
    void pqmagic_nev_ake_1024_769_c_std_ake_der_init(uint8_t *key, const uint8_t *idi, const uint8_t *idj, const uint8_t *ski, const uint8_t *pkj, const uint8_t *state, const uint8_t *response)
    int PQMAGIC_NEV_AKE_2048_769_C_PUBLICKEYBYTES
    int PQMAGIC_NEV_AKE_2048_769_C_SECRETKEYBYTES
    int PQMAGIC_NEV_AKE_2048_769_C_M1_BYTES
    int PQMAGIC_NEV_AKE_2048_769_C_M2_BYTES
    int PQMAGIC_NEV_AKE_2048_769_C_STATE_BYTES
    int PQMAGIC_NEV_AKE_2048_769_C_BYTES
    int pqmagic_nev_ake_2048_769_c_std_ake_party_keygen(uint8_t *pk, uint8_t *sk)
    void pqmagic_nev_ake_2048_769_c_std_ake_keygen(uint8_t *pki, uint8_t *ski, uint8_t *pkj, uint8_t *skj)
    void pqmagic_nev_ake_2048_769_c_std_ake_init(uint8_t *message, uint8_t *state, const uint8_t *ski, const uint8_t *pkj)
    void pqmagic_nev_ake_2048_769_c_std_ake_der_response(uint8_t *response, uint8_t *key, const uint8_t *idi, const uint8_t *idj, const uint8_t *skj, const uint8_t *pki, const uint8_t *message)
    void pqmagic_nev_ake_2048_769_c_std_ake_der_init(uint8_t *key, const uint8_t *idi, const uint8_t *idj, const uint8_t *ski, const uint8_t *pkj, const uint8_t *state, const uint8_t *response)
    int PQMAGIC_NEV_AKE_512_1409_PUBLICKEYBYTES
    int PQMAGIC_NEV_AKE_512_1409_SECRETKEYBYTES
    int PQMAGIC_NEV_AKE_512_1409_M1_BYTES
    int PQMAGIC_NEV_AKE_512_1409_M2_BYTES
    int PQMAGIC_NEV_AKE_512_1409_STATE_BYTES
    int PQMAGIC_NEV_AKE_512_1409_BYTES
    int pqmagic_nev_ake_512_1409_std_ake_party_keygen(uint8_t *pk, uint8_t *sk)
    void pqmagic_nev_ake_512_1409_std_ake_keygen(uint8_t *pki, uint8_t *ski, uint8_t *pkj, uint8_t *skj)
    void pqmagic_nev_ake_512_1409_std_ake_init(uint8_t *message, uint8_t *state, const uint8_t *ski, const uint8_t *pkj)
    void pqmagic_nev_ake_512_1409_std_ake_der_response(uint8_t *response, uint8_t *key, const uint8_t *idi, const uint8_t *idj, const uint8_t *skj, const uint8_t *pki, const uint8_t *message)
    void pqmagic_nev_ake_512_1409_std_ake_der_init(uint8_t *key, const uint8_t *idi, const uint8_t *idj, const uint8_t *ski, const uint8_t *pkj, const uint8_t *state, const uint8_t *response)
    int PQMAGIC_NEV_AKE_1024_1409_PUBLICKEYBYTES
    int PQMAGIC_NEV_AKE_1024_1409_SECRETKEYBYTES
    int PQMAGIC_NEV_AKE_1024_1409_M1_BYTES
    int PQMAGIC_NEV_AKE_1024_1409_M2_BYTES
    int PQMAGIC_NEV_AKE_1024_1409_STATE_BYTES
    int PQMAGIC_NEV_AKE_1024_1409_BYTES
    int pqmagic_nev_ake_1024_1409_std_ake_party_keygen(uint8_t *pk, uint8_t *sk)
    void pqmagic_nev_ake_1024_1409_std_ake_keygen(uint8_t *pki, uint8_t *ski, uint8_t *pkj, uint8_t *skj)
    void pqmagic_nev_ake_1024_1409_std_ake_init(uint8_t *message, uint8_t *state, const uint8_t *ski, const uint8_t *pkj)
    void pqmagic_nev_ake_1024_1409_std_ake_der_response(uint8_t *response, uint8_t *key, const uint8_t *idi, const uint8_t *idj, const uint8_t *skj, const uint8_t *pki, const uint8_t *message)
    void pqmagic_nev_ake_1024_1409_std_ake_der_init(uint8_t *key, const uint8_t *idi, const uint8_t *idj, const uint8_t *ski, const uint8_t *pkj, const uint8_t *state, const uint8_t *response)
    int PQMAGIC_NEV_AKE_2048_1409_PUBLICKEYBYTES
    int PQMAGIC_NEV_AKE_2048_1409_SECRETKEYBYTES
    int PQMAGIC_NEV_AKE_2048_1409_M1_BYTES
    int PQMAGIC_NEV_AKE_2048_1409_M2_BYTES
    int PQMAGIC_NEV_AKE_2048_1409_STATE_BYTES
    int PQMAGIC_NEV_AKE_2048_1409_BYTES
    int pqmagic_nev_ake_2048_1409_std_ake_party_keygen(uint8_t *pk, uint8_t *sk)
    void pqmagic_nev_ake_2048_1409_std_ake_keygen(uint8_t *pki, uint8_t *ski, uint8_t *pkj, uint8_t *skj)
    void pqmagic_nev_ake_2048_1409_std_ake_init(uint8_t *message, uint8_t *state, const uint8_t *ski, const uint8_t *pkj)
    void pqmagic_nev_ake_2048_1409_std_ake_der_response(uint8_t *response, uint8_t *key, const uint8_t *idi, const uint8_t *idj, const uint8_t *skj, const uint8_t *pki, const uint8_t *message)
    void pqmagic_nev_ake_2048_1409_std_ake_der_init(uint8_t *key, const uint8_t *idi, const uint8_t *idj, const uint8_t *ski, const uint8_t *pkj, const uint8_t *state, const uint8_t *response)
    int PQMAGIC_NEV_AKE_512_769_PUBLICKEYBYTES
    int PQMAGIC_NEV_AKE_512_769_SECRETKEYBYTES
    int PQMAGIC_NEV_AKE_512_769_M1_BYTES
    int PQMAGIC_NEV_AKE_512_769_M2_BYTES
    int PQMAGIC_NEV_AKE_512_769_STATE_BYTES
    int PQMAGIC_NEV_AKE_512_769_BYTES
    int pqmagic_nev_ake_512_769_std_ake_party_keygen(uint8_t *pk, uint8_t *sk)
    void pqmagic_nev_ake_512_769_std_ake_keygen(uint8_t *pki, uint8_t *ski, uint8_t *pkj, uint8_t *skj)
    void pqmagic_nev_ake_512_769_std_ake_init(uint8_t *message, uint8_t *state, const uint8_t *ski, const uint8_t *pkj)
    void pqmagic_nev_ake_512_769_std_ake_der_response(uint8_t *response, uint8_t *key, const uint8_t *idi, const uint8_t *idj, const uint8_t *skj, const uint8_t *pki, const uint8_t *message)
    void pqmagic_nev_ake_512_769_std_ake_der_init(uint8_t *key, const uint8_t *idi, const uint8_t *idj, const uint8_t *ski, const uint8_t *pkj, const uint8_t *state, const uint8_t *response)
    int PQMAGIC_NEV_AKE_1024_769_PUBLICKEYBYTES
    int PQMAGIC_NEV_AKE_1024_769_SECRETKEYBYTES
    int PQMAGIC_NEV_AKE_1024_769_M1_BYTES
    int PQMAGIC_NEV_AKE_1024_769_M2_BYTES
    int PQMAGIC_NEV_AKE_1024_769_STATE_BYTES
    int PQMAGIC_NEV_AKE_1024_769_BYTES
    int pqmagic_nev_ake_1024_769_std_ake_party_keygen(uint8_t *pk, uint8_t *sk)
    void pqmagic_nev_ake_1024_769_std_ake_keygen(uint8_t *pki, uint8_t *ski, uint8_t *pkj, uint8_t *skj)
    void pqmagic_nev_ake_1024_769_std_ake_init(uint8_t *message, uint8_t *state, const uint8_t *ski, const uint8_t *pkj)
    void pqmagic_nev_ake_1024_769_std_ake_der_response(uint8_t *response, uint8_t *key, const uint8_t *idi, const uint8_t *idj, const uint8_t *skj, const uint8_t *pki, const uint8_t *message)
    void pqmagic_nev_ake_1024_769_std_ake_der_init(uint8_t *key, const uint8_t *idi, const uint8_t *idj, const uint8_t *ski, const uint8_t *pkj, const uint8_t *state, const uint8_t *response)
    int PQMAGIC_NEV_AKE_2048_769_PUBLICKEYBYTES
    int PQMAGIC_NEV_AKE_2048_769_SECRETKEYBYTES
    int PQMAGIC_NEV_AKE_2048_769_M1_BYTES
    int PQMAGIC_NEV_AKE_2048_769_M2_BYTES
    int PQMAGIC_NEV_AKE_2048_769_STATE_BYTES
    int PQMAGIC_NEV_AKE_2048_769_BYTES
    int pqmagic_nev_ake_2048_769_std_ake_party_keygen(uint8_t *pk, uint8_t *sk)
    void pqmagic_nev_ake_2048_769_std_ake_keygen(uint8_t *pki, uint8_t *ski, uint8_t *pkj, uint8_t *skj)
    void pqmagic_nev_ake_2048_769_std_ake_init(uint8_t *message, uint8_t *state, const uint8_t *ski, const uint8_t *pkj)
    void pqmagic_nev_ake_2048_769_std_ake_der_response(uint8_t *response, uint8_t *key, const uint8_t *idi, const uint8_t *idj, const uint8_t *skj, const uint8_t *pki, const uint8_t *message)
    void pqmagic_nev_ake_2048_769_std_ake_der_init(uint8_t *key, const uint8_t *idi, const uint8_t *idj, const uint8_t *ski, const uint8_t *pkj, const uint8_t *state, const uint8_t *response)
    int PQMAGIC_AIGIS_SIG_PLUS_1_PUBLICKEYBYTES
    int PQMAGIC_AIGIS_SIG_PLUS_1_SECRETKEYBYTES
    int PQMAGIC_AIGIS_SIG_PLUS_1_SIGBYTES
    int pqmagic_aigis_sig_plus_1_std_msig_keygen(unsigned char *pk, unsigned char *sk)
    int pqmagic_aigis_sig_plus_1_std_msig_sign(unsigned char *sk, unsigned char *message, unsigned long long message_length, unsigned char *signature, unsigned long long *signature_length)
    int pqmagic_aigis_sig_plus_1_std_msig_verf(unsigned char *pk, unsigned char *signature, unsigned long long signature_length, unsigned char *message, unsigned long long message_length)
    int PQMAGIC_AIGIS_SIG_PLUS_2_PUBLICKEYBYTES
    int PQMAGIC_AIGIS_SIG_PLUS_2_SECRETKEYBYTES
    int PQMAGIC_AIGIS_SIG_PLUS_2_SIGBYTES
    int pqmagic_aigis_sig_plus_2_std_msig_keygen(unsigned char *pk, unsigned char *sk)
    int pqmagic_aigis_sig_plus_2_std_msig_sign(unsigned char *sk, unsigned char *message, unsigned long long message_length, unsigned char *signature, unsigned long long *signature_length)
    int pqmagic_aigis_sig_plus_2_std_msig_verf(unsigned char *pk, unsigned char *signature, unsigned long long signature_length, unsigned char *message, unsigned long long message_length)
    int PQMAGIC_AIGIS_SIG_PLUS_3_PUBLICKEYBYTES
    int PQMAGIC_AIGIS_SIG_PLUS_3_SECRETKEYBYTES
    int PQMAGIC_AIGIS_SIG_PLUS_3_SIGBYTES
    int pqmagic_aigis_sig_plus_3_std_msig_keygen(unsigned char *pk, unsigned char *sk)
    int pqmagic_aigis_sig_plus_3_std_msig_sign(unsigned char *sk, unsigned char *message, unsigned long long message_length, unsigned char *signature, unsigned long long *signature_length)
    int pqmagic_aigis_sig_plus_3_std_msig_verf(unsigned char *pk, unsigned char *signature, unsigned long long signature_length, unsigned char *message, unsigned long long message_length)
    int PQMAGIC_QIMEN_PIKE_NGCC_1_PUBLICKEYBYTES
    int PQMAGIC_QIMEN_PIKE_NGCC_1_SECRETKEYBYTES
    int PQMAGIC_QIMEN_PIKE_NGCC_1_CIPHERTEXTBYTES
    int PQMAGIC_QIMEN_PIKE_NGCC_1_BYTES
    int PQMAGIC_QIMEN_PIKE_NGCC_2_PUBLICKEYBYTES
    int PQMAGIC_QIMEN_PIKE_NGCC_2_SECRETKEYBYTES
    int PQMAGIC_QIMEN_PIKE_NGCC_2_CIPHERTEXTBYTES
    int PQMAGIC_QIMEN_PIKE_NGCC_2_BYTES
    int PQMAGIC_QIMEN_PIKE_NGCC_3_PUBLICKEYBYTES
    int PQMAGIC_QIMEN_PIKE_NGCC_3_SECRETKEYBYTES
    int PQMAGIC_QIMEN_PIKE_NGCC_3_CIPHERTEXTBYTES
    int PQMAGIC_QIMEN_PIKE_NGCC_3_BYTES
    unsigned long long pqmagic_qimen_pike_ngcc_1_std_kem_get_pk_len_bytes()
    unsigned long long pqmagic_qimen_pike_ngcc_1_std_kem_get_sk_len_bytes()
    unsigned long long pqmagic_qimen_pike_ngcc_1_std_kem_get_ss_len_bytes()
    unsigned long long pqmagic_qimen_pike_ngcc_1_std_kem_get_ct_len_bytes()
    int pqmagic_qimen_pike_ngcc_1_std_kem_keygen(unsigned char *pk, unsigned long long *pk_len_bytes, unsigned char *sk, unsigned long long *sk_len_bytes)
    int pqmagic_qimen_pike_ngcc_1_std_kem_enc(unsigned char *pk, unsigned long long pk_len_bytes, unsigned char *ss, unsigned long long *ss_len_bytes, unsigned char *ct, unsigned long long *ct_len_bytes)
    int pqmagic_qimen_pike_ngcc_1_std_kem_dec(unsigned char *sk, unsigned long long sk_len_bytes, unsigned char *ct, unsigned long long ct_len_bytes, unsigned char *ss, unsigned long long *ss_len_bytes)
    unsigned long long pqmagic_qimen_pike_ngcc_2_std_kem_get_pk_len_bytes()
    unsigned long long pqmagic_qimen_pike_ngcc_2_std_kem_get_sk_len_bytes()
    unsigned long long pqmagic_qimen_pike_ngcc_2_std_kem_get_ss_len_bytes()
    unsigned long long pqmagic_qimen_pike_ngcc_2_std_kem_get_ct_len_bytes()
    int pqmagic_qimen_pike_ngcc_2_std_kem_keygen(unsigned char *pk, unsigned long long *pk_len_bytes, unsigned char *sk, unsigned long long *sk_len_bytes)
    int pqmagic_qimen_pike_ngcc_2_std_kem_enc(unsigned char *pk, unsigned long long pk_len_bytes, unsigned char *ss, unsigned long long *ss_len_bytes, unsigned char *ct, unsigned long long *ct_len_bytes)
    int pqmagic_qimen_pike_ngcc_2_std_kem_dec(unsigned char *sk, unsigned long long sk_len_bytes, unsigned char *ct, unsigned long long ct_len_bytes, unsigned char *ss, unsigned long long *ss_len_bytes)
    unsigned long long pqmagic_qimen_pike_ngcc_3_std_kem_get_pk_len_bytes()
    unsigned long long pqmagic_qimen_pike_ngcc_3_std_kem_get_sk_len_bytes()
    unsigned long long pqmagic_qimen_pike_ngcc_3_std_kem_get_ss_len_bytes()
    unsigned long long pqmagic_qimen_pike_ngcc_3_std_kem_get_ct_len_bytes()
    int pqmagic_qimen_pike_ngcc_3_std_kem_keygen(unsigned char *pk, unsigned long long *pk_len_bytes, unsigned char *sk, unsigned long long *sk_len_bytes)
    int pqmagic_qimen_pike_ngcc_3_std_kem_enc(unsigned char *pk, unsigned long long pk_len_bytes, unsigned char *ss, unsigned long long *ss_len_bytes, unsigned char *ct, unsigned long long *ct_len_bytes)
    int pqmagic_qimen_pike_ngcc_3_std_kem_dec(unsigned char *sk, unsigned long long sk_len_bytes, unsigned char *ct, unsigned long long ct_len_bytes, unsigned char *ss, unsigned long long *ss_len_bytes)
    unsigned long long pqmagic_resolved_alpha_160f_std_sig_get_pk_len_bytes()
    unsigned long long pqmagic_resolved_alpha_160f_std_sig_get_sk_len_bytes()
    unsigned long long pqmagic_resolved_alpha_160f_std_sig_get_sn_len_bytes()
    int pqmagic_resolved_alpha_160f_std_sig_keygen(unsigned char *pk, unsigned long long *pk_length, unsigned char *sk, unsigned long long *sk_length)
    int pqmagic_resolved_alpha_160f_std_sig_sign(unsigned char *sk, unsigned long long sk_length, unsigned char *message, unsigned long long message_length, unsigned char *signature, unsigned long long *signature_length)
    int pqmagic_resolved_alpha_160f_std_sig_verify(unsigned char *pk, unsigned long long pk_length, unsigned char *signature, unsigned long long signature_length, unsigned char *message, unsigned long long message_length)
    unsigned long long pqmagic_resolved_alpha_160s_std_sig_get_pk_len_bytes()
    unsigned long long pqmagic_resolved_alpha_160s_std_sig_get_sk_len_bytes()
    unsigned long long pqmagic_resolved_alpha_160s_std_sig_get_sn_len_bytes()
    int pqmagic_resolved_alpha_160s_std_sig_keygen(unsigned char *pk, unsigned long long *pk_length, unsigned char *sk, unsigned long long *sk_length)
    int pqmagic_resolved_alpha_160s_std_sig_sign(unsigned char *sk, unsigned long long sk_length, unsigned char *message, unsigned long long message_length, unsigned char *signature, unsigned long long *signature_length)
    int pqmagic_resolved_alpha_160s_std_sig_verify(unsigned char *pk, unsigned long long pk_length, unsigned char *signature, unsigned long long signature_length, unsigned char *message, unsigned long long message_length)
    unsigned long long pqmagic_resolved_alpha_256f_std_sig_get_pk_len_bytes()
    unsigned long long pqmagic_resolved_alpha_256f_std_sig_get_sk_len_bytes()
    unsigned long long pqmagic_resolved_alpha_256f_std_sig_get_sn_len_bytes()
    int pqmagic_resolved_alpha_256f_std_sig_keygen(unsigned char *pk, unsigned long long *pk_length, unsigned char *sk, unsigned long long *sk_length)
    int pqmagic_resolved_alpha_256f_std_sig_sign(unsigned char *sk, unsigned long long sk_length, unsigned char *message, unsigned long long message_length, unsigned char *signature, unsigned long long *signature_length)
    int pqmagic_resolved_alpha_256f_std_sig_verify(unsigned char *pk, unsigned long long pk_length, unsigned char *signature, unsigned long long signature_length, unsigned char *message, unsigned long long message_length)
    unsigned long long pqmagic_resolved_alpha_256s_std_sig_get_pk_len_bytes()
    unsigned long long pqmagic_resolved_alpha_256s_std_sig_get_sk_len_bytes()
    unsigned long long pqmagic_resolved_alpha_256s_std_sig_get_sn_len_bytes()
    int pqmagic_resolved_alpha_256s_std_sig_keygen(unsigned char *pk, unsigned long long *pk_length, unsigned char *sk, unsigned long long *sk_length)
    int pqmagic_resolved_alpha_256s_std_sig_sign(unsigned char *sk, unsigned long long sk_length, unsigned char *message, unsigned long long message_length, unsigned char *signature, unsigned long long *signature_length)
    int pqmagic_resolved_alpha_256s_std_sig_verify(unsigned char *pk, unsigned long long pk_length, unsigned char *signature, unsigned long long signature_length, unsigned char *message, unsigned long long message_length)
    unsigned long long pqmagic_resolved_alpha_384f_std_sig_get_pk_len_bytes()
    unsigned long long pqmagic_resolved_alpha_384f_std_sig_get_sk_len_bytes()
    unsigned long long pqmagic_resolved_alpha_384f_std_sig_get_sn_len_bytes()
    int pqmagic_resolved_alpha_384f_std_sig_keygen(unsigned char *pk, unsigned long long *pk_length, unsigned char *sk, unsigned long long *sk_length)
    int pqmagic_resolved_alpha_384f_std_sig_sign(unsigned char *sk, unsigned long long sk_length, unsigned char *message, unsigned long long message_length, unsigned char *signature, unsigned long long *signature_length)
    int pqmagic_resolved_alpha_384f_std_sig_verify(unsigned char *pk, unsigned long long pk_length, unsigned char *signature, unsigned long long signature_length, unsigned char *message, unsigned long long message_length)
    unsigned long long pqmagic_resolved_alpha_384s_std_sig_get_pk_len_bytes()
    unsigned long long pqmagic_resolved_alpha_384s_std_sig_get_sk_len_bytes()
    unsigned long long pqmagic_resolved_alpha_384s_std_sig_get_sn_len_bytes()
    int pqmagic_resolved_alpha_384s_std_sig_keygen(unsigned char *pk, unsigned long long *pk_length, unsigned char *sk, unsigned long long *sk_length)
    int pqmagic_resolved_alpha_384s_std_sig_sign(unsigned char *sk, unsigned long long sk_length, unsigned char *message, unsigned long long message_length, unsigned char *signature, unsigned long long *signature_length)
    int pqmagic_resolved_alpha_384s_std_sig_verify(unsigned char *pk, unsigned long long pk_length, unsigned char *signature, unsigned long long signature_length, unsigned char *message, unsigned long long message_length)
    unsigned long long pqmagic_resolved_alpha_512f_std_sig_get_pk_len_bytes()
    unsigned long long pqmagic_resolved_alpha_512f_std_sig_get_sk_len_bytes()
    unsigned long long pqmagic_resolved_alpha_512f_std_sig_get_sn_len_bytes()
    int pqmagic_resolved_alpha_512f_std_sig_keygen(unsigned char *pk, unsigned long long *pk_length, unsigned char *sk, unsigned long long *sk_length)
    int pqmagic_resolved_alpha_512f_std_sig_sign(unsigned char *sk, unsigned long long sk_length, unsigned char *message, unsigned long long message_length, unsigned char *signature, unsigned long long *signature_length)
    int pqmagic_resolved_alpha_512f_std_sig_verify(unsigned char *pk, unsigned long long pk_length, unsigned char *signature, unsigned long long signature_length, unsigned char *message, unsigned long long message_length)
    unsigned long long pqmagic_resolved_alpha_512s_std_sig_get_pk_len_bytes()
    unsigned long long pqmagic_resolved_alpha_512s_std_sig_get_sk_len_bytes()
    unsigned long long pqmagic_resolved_alpha_512s_std_sig_get_sn_len_bytes()
    int pqmagic_resolved_alpha_512s_std_sig_keygen(unsigned char *pk, unsigned long long *pk_length, unsigned char *sk, unsigned long long *sk_length)
    int pqmagic_resolved_alpha_512s_std_sig_sign(unsigned char *sk, unsigned long long sk_length, unsigned char *message, unsigned long long message_length, unsigned char *signature, unsigned long long *signature_length)
    int pqmagic_resolved_alpha_512s_std_sig_verify(unsigned char *pk, unsigned long long pk_length, unsigned char *signature, unsigned long long signature_length, unsigned char *message, unsigned long long message_length)
