### BINSEC/Rel constant-time verification

- Overall: **pass** (49 passed, 0 failed)
- BINSEC: `Binsec version dfe4739` (`bitwuzla:native`, `control-flow,memory-access,dividend,divisor`)
- Build: `BLOOD_CPU=x86-64` `BLOOD_LTO=off`

| Target | Expected | Verdict | Status | Time (s) | Insns | CF | Mem | Div | SE | Note |
| --- | --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `selftest_branch_leak` | insecure | insecure | pass | 0.042 | 55 | 9/10 | 6/6 | 0/0 | 0/0 |  |
| `selftest_mem_leak` | insecure | insecure | pass | 0.045 | 130 | 11/11 | 68/69 | 0/0 | 0/0 |  |
| `selftest_bit_leak` | insecure | insecure | pass | 0.035 | 28 | 4/5 | 5/5 | 0/0 | 0/0 |  |
| `selftest_erasure_leak` | insecure | insecure | pass | 0.135 | 20 | 4/4 | 3/3 | 0/0 | 0/1 |  |
| `wipe_sipkey_unwiped` | insecure | insecure | pass | 0.225 | 233 | 13/13 | 103/103 | 0/0 | 0/1 |  |
| `x25519_public` | secure | secure | pass | 2.112 | 134271 | 395/395 | 37617/37617 | 0/0 | 0/0 |  |
| `x25519` | secure | secure | pass | 1.647 | 389919 | 430/430 | 73137/73137 | 510/510 | 0/0 |  |
| `chacha20_poly1305_seal` | secure | secure | pass | 1.389 | 3175 | 87/87 | 886/886 | 0/0 | 0/0 |  |
| `wipe_sha1_unwiped` | insecure | insecure | pass | 0.743 | 210 | 24/24 | 161/161 | 0/0 | 0/1 |  |
| `wipe_sha256_unwiped` | insecure | insecure | pass | 0.658 | 197 | 24/24 | 157/157 | 0/0 | 0/1 |  |
| `wipe_sha384_unwiped` | insecure | insecure | pass | 2.798 | 215 | 25/25 | 224/224 | 0/0 | 0/1 |  |
| `wipe_sha512_unwiped` | insecure | insecure | pass | 2.810 | 201 | 23/23 | 189/189 | 0/0 | 0/1 |  |
| `wipe_hmac_sha256_unwiped` | insecure | insecure | pass | 0.857 | 7120 | 77/77 | 1361/1361 | 0/0 | 0/1 |  |
| `wipe_hmac_sha384_unwiped` | insecure | insecure | pass | 3.669 | 8170 | 895/895 | 2936/2936 | 0/0 | 0/1 |  |
| `wipe_hmac_sha512_unwiped` | insecure | insecure | pass | 3.735 | 8209 | 901/901 | 2960/2960 | 0/0 | 0/1 |  |
| `aes128_gcm_seal` | secure | secure | pass | 2.415 | 103375 | 18080/18080 | 89771/89771 | 0/0 | 0/0 |  |
| `aes256_gcm_seal` | secure | secure | pass | 2.531 | 133294 | 19208/19208 | 104872/104872 | 0/0 | 0/0 |  |
| `p256_shared` | secure | secure | pass | 4.162 | 805923 | 5284/5284 | 165554/165554 | 0/0 | 0/0 |  |
| `p256_public` | secure | secure | pass | 2.911 | 266773 | 63777/63777 | 178124/178124 | 128/128 | 0/0 |  |
| `wipe_blake3_unwiped` | insecure | insecure | pass | 1.454 | 234 | 1747/1747 | 1943/1943 | 0/0 | 0/1 |  |
| `wipe_tls_aead_chacha20` | secure | secure | pass | 0.102 | 297 | 1120/1120 | 1373/1373 | 0/0 | 1/1 |  |
| `wipe_tls_aead_chacha20_unwiped` | insecure | insecure | pass | 0.284 | 261 | 845/845 | 1022/1022 | 0/0 | 0/1 |  |
| `wipe_tls_sha256` | secure | secure | pass | 0.513 | 320 | 33/33 | 420/420 | 0/0 | 1/1 |  |
| `wipe_tls_sha256_unwiped` | insecure | insecure | pass | 0.714 | 297 | 29/29 | 386/386 | 0/0 | 0/1 |  |
| `wipe_tls_sha384` | secure | secure | pass | 2.738 | 287 | 31/31 | 370/370 | 0/0 | 1/1 |  |
| `wipe_tls_sha384_unwiped` | insecure | insecure | pass | 2.882 | 254 | 25/25 | 312/312 | 0/0 | 0/1 |  |
| `wipe_tls_sha512_unwiped` | insecure | insecure | pass | 2.971 | 281 | 590/590 | 1443/1443 | 0/0 | 0/1 |  |
| `wipe_tls_hmac_sha256` | secure | secure | pass | 3.286 | 7286 | 766/766 | 3010/3010 | 0/0 | 1/1 |  |
| `wipe_tls_hmac_sha256_unwiped` | insecure | insecure | pass | 3.905 | 7243 | 758/758 | 2942/2942 | 0/0 | 0/1 |  |
| `tls_halfconn_chacha20` | secure | secure | pass | 4.641 | 27738 | 1357/1357 | 5140/5140 | 0/0 | 0/0 |  |
| `tls_halfconn_rekey_chacha20` | secure | secure | pass | 4.444 | 55340 | 1880/1880 | 9325/9325 | 0/0 | 0/0 |  |
| `tls_halfconn_aes128` | secure | secure | pass | 5.980 | 65572 | 9485/9485 | 30899/30899 | 0/0 | 0/0 |  |
| `tls_halfconn_aes256` | secure | secure | pass | 6.284 | 86548 | 10510/10510 | 41870/41870 | 0/0 | 0/0 |  |
| `tls_key_schedule_sha256` | secure | secure | pass | 4.455 | 68866 | 766/766 | 9957/9957 | 0/0 | 0/0 |  |
| `tls_key_schedule_sha384` | secure | secure | pass | 4.611 | 83072 | 550/550 | 14238/14238 | 0/0 | 0/0 |  |
| `tls_halfconn_rekey_aes128` | secure | secure | pass | 6.305 | 131021 | 18684/18684 | 61943/61943 | 0/0 | 0/0 |  |
| `tls_halfconn_rekey_aes256` | secure | secure | pass | 6.418 | 172899 | 19115/19115 | 80584/80584 | 0/0 | 0/0 |  |
| `wipe_tls_hmac_sha384` | secure | secure | pass | 3.981 | 8379 | 1585/1585 | 4647/4647 | 0/0 | 1/1 |  |
| `wipe_tls_hmac_sha384_unwiped` | insecure | insecure | pass | 4.098 | 8316 | 1575/1575 | 4529/4529 | 0/0 | 0/1 |  |
| `wipe_tls_hmac_sha512_unwiped` | insecure | insecure | pass | 4.294 | 8341 | 2691/2691 | 6760/6760 | 0/0 | 0/1 |  |
| `wipe_blake2b_unwiped` | insecure | insecure | pass | 0.453 | 223 | 20/20 | 197/197 | 0/0 | 0/1 |  |
| `wipe_blake2s_unwiped` | insecure | insecure | pass | 0.375 | 225 | 26/26 | 170/170 | 0/0 | 0/1 |  |
| `wipe_sha3_256_unwiped` | insecure | insecure | pass | 0.546 | 261 | 37/37 | 158/158 | 0/0 | 0/1 |  |
| `wipe_keccak256_unwiped` | insecure | insecure | pass | 0.550 | 263 | 37/37 | 160/160 | 0/0 | 0/1 |  |
| `wipe_sha3_224_unwiped` | insecure | insecure | pass | 0.555 | 261 | 37/37 | 158/158 | 0/0 | 0/1 |  |
| `wipe_sha3_384_unwiped` | insecure | insecure | pass | 0.556 | 261 | 37/37 | 158/158 | 0/0 | 0/1 |  |
| `wipe_sha3_512_unwiped` | insecure | insecure | pass | 0.557 | 263 | 37/37 | 160/160 | 0/0 | 0/1 |  |
| `wipe_shake128_unwiped` | insecure | insecure | pass | 0.550 | 261 | 37/37 | 158/158 | 0/0 | 0/1 |  |
| `wipe_shake256_unwiped` | insecure | insecure | pass | 0.550 | 263 | 37/37 | 160/160 | 0/0 | 0/1 |  |
