### BINSEC/Rel constant-time verification

- Overall: **pass** (29 passed, 0 failed)
- BINSEC: `Binsec version dfe4739` (`bitwuzla:native`, `control-flow,memory-access,dividend,divisor`)
- Build: `BLOOD_CPU=x86-64` `BLOOD_LTO=off`

| Target | Expected | Verdict | Status | Time (s) | Insns | CF | Mem | Div | SE | Note |
| --- | --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `selftest_branch_leak` | insecure | insecure | pass | 0.045 | 55 | 9/10 | 6/6 | 0/0 | 0/0 |  |
| `selftest_mem_leak` | insecure | insecure | pass | 0.049 | 130 | 11/11 | 68/69 | 0/0 | 0/0 |  |
| `selftest_bit_leak` | insecure | insecure | pass | 0.044 | 28 | 4/5 | 5/5 | 0/0 | 0/0 |  |
| `selftest_erasure_leak` | insecure | insecure | pass | 0.129 | 20 | 4/4 | 3/3 | 0/0 | 0/1 |  |
| `wipe_sipkey_unwiped` | insecure | insecure | pass | 0.246 | 233 | 13/13 | 103/103 | 0/0 | 0/1 |  |
| `wipe_sha1_unwiped` | insecure | insecure | pass | 0.747 | 210 | 24/24 | 161/161 | 0/0 | 0/1 |  |
| `wipe_sha256_unwiped` | insecure | insecure | pass | 0.681 | 197 | 24/24 | 157/157 | 0/0 | 0/1 |  |
| `wipe_sha384_unwiped` | insecure | insecure | pass | 3.414 | 215 | 25/25 | 224/224 | 0/0 | 0/1 |  |
| `wipe_sha512_unwiped` | insecure | insecure | pass | 2.987 | 201 | 23/23 | 189/189 | 0/0 | 0/1 |  |
| `wipe_hmac_sha256_unwiped` | insecure | insecure | pass | 0.884 | 7120 | 77/77 | 1361/1361 | 0/0 | 0/1 |  |
| `wipe_hmac_sha384_unwiped` | insecure | insecure | pass | 3.680 | 8170 | 895/895 | 2936/2936 | 0/0 | 0/1 |  |
| `wipe_hmac_sha512_unwiped` | insecure | insecure | pass | 3.949 | 8209 | 901/901 | 2960/2960 | 0/0 | 0/1 |  |
| `wipe_blake3_unwiped` | insecure | insecure | pass | 1.571 | 234 | 1747/1747 | 1943/1943 | 0/0 | 0/1 |  |
| `wipe_tls_aead_chacha20_unwiped` | insecure | insecure | pass | 0.302 | 261 | 845/845 | 1022/1022 | 0/0 | 0/1 |  |
| `wipe_tls_sha256_unwiped` | insecure | insecure | pass | 0.754 | 297 | 29/29 | 386/386 | 0/0 | 0/1 |  |
| `wipe_tls_sha384_unwiped` | insecure | insecure | pass | 3.419 | 254 | 25/25 | 312/312 | 0/0 | 0/1 |  |
| `wipe_tls_sha512_unwiped` | insecure | insecure | pass | 3.648 | 281 | 590/590 | 1443/1443 | 0/0 | 0/1 |  |
| `wipe_tls_hmac_sha256_unwiped` | insecure | insecure | pass | 3.841 | 7243 | 758/758 | 2942/2942 | 0/0 | 0/1 |  |
| `wipe_tls_hmac_sha384_unwiped` | insecure | insecure | pass | 4.208 | 8316 | 1575/1575 | 4529/4529 | 0/0 | 0/1 |  |
| `wipe_tls_hmac_sha512_unwiped` | insecure | insecure | pass | 4.249 | 8341 | 2691/2691 | 6760/6760 | 0/0 | 0/1 |  |
| `wipe_blake2b_unwiped` | insecure | insecure | pass | 0.459 | 223 | 20/20 | 197/197 | 0/0 | 0/1 |  |
| `wipe_blake2s_unwiped` | insecure | insecure | pass | 0.378 | 225 | 26/26 | 170/170 | 0/0 | 0/1 |  |
| `wipe_sha3_256_unwiped` | insecure | insecure | pass | 0.552 | 261 | 37/37 | 158/158 | 0/0 | 0/1 |  |
| `wipe_keccak256_unwiped` | insecure | insecure | pass | 0.551 | 263 | 37/37 | 160/160 | 0/0 | 0/1 |  |
| `wipe_sha3_224_unwiped` | insecure | insecure | pass | 0.559 | 261 | 37/37 | 158/158 | 0/0 | 0/1 |  |
| `wipe_sha3_384_unwiped` | insecure | insecure | pass | 0.551 | 261 | 37/37 | 158/158 | 0/0 | 0/1 |  |
| `wipe_sha3_512_unwiped` | insecure | insecure | pass | 0.563 | 263 | 37/37 | 160/160 | 0/0 | 0/1 |  |
| `wipe_shake128_unwiped` | insecure | insecure | pass | 0.551 | 261 | 37/37 | 158/158 | 0/0 | 0/1 |  |
| `wipe_shake256_unwiped` | insecure | insecure | pass | 0.557 | 263 | 37/37 | 160/160 | 0/0 | 0/1 |  |
