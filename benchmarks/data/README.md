# Library comparison

Median time in **microseconds per operation** for default builds. Lower is faster.
A dash means the library has no measurement. The adapters do different work.
See [comparison limits](../README.md#read-the-results) and [ranges and all builds](summary.csv).

[Login](#complete-login) · [Receipt](#receive-a-response) · [Issuance](#issue-a-response) · [Other operations](#other-operations) · [Rust memory](#rust-memory)

## Complete login

| Case (µs/op) | saml-rs | Gamlastan |
| --- | ---: | ---: |
| RSA | 1,168.73 | 1,134.47 |
| 100 groups | 1,329.10 | 1,333.93 |
| 500 groups | 2,219.89 | 2,362.13 |
| Signed request | 2,240.62 | 2,163.66 |
| Two signatures | 2,260.79 | 2,244.38 |
| Two signatures, 500 groups | 3,977.36 | 4,126.10 |
| Encrypted assertion | 2,548.33 | 2,245.07 |
| Encrypted assertion, 500 groups | 4,646.48 | 4,139.07 |

## Receive a response

| Case (µs/op) | saml-rs | Gamlastan | Crewjam |
| --- | ---: | ---: | ---: |
| RSA | 64.60 | 57.47 | 397.05 |
| 100 groups | 126.20 | 128.93 | 1,781.86 |
| 500 groups | 400.84 | 442.33 | 7,962.14 |
| Two signatures | 115.90 | 110.98 | 675.57 |
| Two signatures, 500 groups | 649.91 | 646.24 | — |
| Encrypted assertion | 1,131.72 | 1,098.01 | 1,211.40 |
| Encrypted assertion, 500 groups | 2,396.66 | 1,946.86 | — |
| ECDSA P-256 | 126.06 | 121.16 | — |

## Issue a response

| Case (µs/op) | saml-rs | Gamlastan |
| --- | ---: | ---: |
| RSA | 1,053.76 | 1,042.61 |
| 100 groups | 1,180.31 | 1,196.17 |
| 500 groups | 1,670.13 | 1,757.94 |
| Two signatures | 2,115.89 | 2,110.66 |
| Two signatures, 500 groups | 3,338.61 | 3,496.89 |
| Encrypted assertion | 1,139.71 | 1,097.80 |
| Encrypted assertion, 500 groups | 1,800.15 | 1,804.50 |
| ECDSA P-256 | 74.05 | 64.05 |

## Other operations

| Case (µs/op) | saml-rs | Gamlastan | Crewjam | OpenSAML |
| --- | ---: | ---: | ---: | ---: |
| `request/post-signed` | 1,035.15 | 1,032.42 | 692.04 | — |
| `request/post-unsigned` | 2.19 | 0.83 | 3.70 | — |
| `redirect/signed` | 1,028.71 | 1,029.94 | 804.09 | — |
| `redirect/unsigned` | 13.52 | 9.37 | 142.54 | — |
| `receive/post-signed` | 46.86 | 49.81 | 225.82 | — |
| `receive/post-unsigned` | 2.49 | 1.74 | 22.65 | — |
| `receive/redirect-signed` | 38.57 | 36.60 | 66.01 | — |
| `receive/redirect-unsigned` | 6.76 | 6.39 | 31.41 | — |
| `post/resolve-idp` | 60.84 | 60.99 | — | — |
| `post/signatures-1` | 60.74 | 54.44 | 408.56 | — |
| `post/signatures-2` | 113.19 | 103.17 | 634.18 | — |
| `logout/post` | 2,195.71 | 2,171.15 | — | — |
| `logout/redirect` | 2,152.35 | 2,132.20 | — | — |
| `logout/soap` | 2,253.33 | 2,182.45 | — | — |
| `reject/base64` | 0.15 | 0.02 | 0.14 | — |
| `reject/replay` | 60.13 | 53.95 | 389.56 | — |
| `reject/signature` | 61.20 | 53.28 | 277.82 | — |
| `attribute-query/build` | 2.08 | 0.95 | — | — |
| `attribute-query/finish` | 10.36 | 3.29 | — | — |
| `binding/base64` | 1.05 | 2.40 | 1.50 | 12.38 |
| `binding/deflate` | 10.09 | 8.66 | 96.02 | 8.11 |
| `binding/inflate` | 4.00 | 4.38 | 7.44 | 2.32 |
| `cache/duplicate-10000` | 0.08 | 0.03 | — | — |
| `cache/insert-pair` | 0.12 | 0.11 | — | — |
| `crypto/decrypt` | 1,043.96 | 1,037.26 | 728.14 | — |
| `crypto/encrypt` | 74.77 | 65.77 | 76.80 | — |
| `crypto/sign` | 1,002.16 | 1,005.52 | 655.83 | 557.67 |
| `crypto/verify` | 49.21 | 29.05 | 20.35 | 22.60 |
| `keys/cert` | 10.50 | 10.08 | 3.91 | 7.27 |
| `keys/private` | 67.62 | 66.82 | 98.44 | 10.80 |
| `metadata/aggregate-1000` | 842.58 | 713.91 | 5,541.64 | 3,222.36 |
| `metadata/idp` | 5.58 | 3.20 | 97.79 | 14.24 |
| `metadata/lookup-1000` | 0.66 | 2.51 | — | — |
| `metadata/sp` | 3.93 | 2.16 | 68.55 | 10.53 |
| `metadata/verify` | 47.58 | 44.01 | — | — |
| `parse/groups-100` | 14.20 | 22.23 | 214.97 | 158.14 |
| `parse/groups-500` | 28.40 | 89.45 | 881.95 | 771.35 |
| `parse/rsa` | 9.49 | 4.28 | 45.79 | 26.29 |
| `parse/signatures-1` | 8.21 | 4.02 | 41.69 | 24.16 |
| `parse/signatures-2` | 10.94 | 5.17 | 61.44 | 29.02 |
| `verify/groups-100` | 112.52 | 111.48 | 601.84 | 263.72 |
| `verify/groups-500` | 331.06 | 355.32 | 2,417.15 | 1,085.93 |
| `verify/rsa` | 58.47 | 51.19 | 161.09 | 57.22 |
| `verify/signatures-1` | 55.20 | 50.02 | 153.71 | 55.30 |
| `verify/signatures-2` | 113.09 | 97.30 | 303.83 | 95.61 |

## Rust memory

Cumulative bytes include freed allocations. Peak counts the largest increase in live heap on the measured thread.

<details>
<summary>Cumulative bytes per operation</summary>

| Operation | saml-rs | Gamlastan |
| --- | ---: | ---: |
| `login/rsa` | 1,100,688 | 1,080,211 |
| `login/groups-100` | 1,829,903 | 1,888,605 |
| `login/groups-500` | 4,674,078 | 5,063,307 |
| `login/signed-request` | 1,521,884 | 1,497,190 |
| `login/two-signatures` | 1,801,460 | 1,741,026 |
| `login/two-signatures-groups-500` | 7,898,712 | 8,535,474 |
| `login/encrypted-assertion` | 1,780,182 | 1,708,283 |
| `login/encrypted-groups-500` | 8,545,618 | 8,651,863 |
| `finish/rsa` | 103,461 | 82,842 |
| `finish/groups-100` | 292,213 | 268,365 |
| `finish/groups-500` | 1,013,294 | 987,926 |
| `finish/two-signatures` | 170,112 | 144,050 |
| `finish/two-signatures-groups-500` | 1,267,854 | 1,140,947 |
| `finish/encrypted-assertion` | 636,274 | 568,824 |
| `finish/encrypted-groups-500` | 3,709,602 | 3,230,102 |
| `finish/ecdsa-p256` | 84,997 | 64,628 |
| `issue/rsa` | 587,809 | 558,331 |
| `issue/groups-100` | 1,128,257 | 1,167,300 |
| `issue/groups-500` | 3,251,366 | 3,566,492 |
| `issue/two-signatures` | 1,221,378 | 1,159,930 |
| `issue/two-signatures-groups-500` | 6,221,311 | 6,886,601 |
| `issue/encrypted-assertion` | 733,894 | 701,985 |
| `issue/encrypted-groups-500` | 4,427,120 | 4,913,691 |
| `issue/ecdsa-p256` | 163,344 | 141,275 |
| `request/post-signed` | 521,229 | 506,693 |
| `request/post-unsigned` | 3,949 | 3,113 |
| `redirect/signed` | 766,383 | 765,239 |
| `redirect/unsigned` | 359,589 | 357,454 |
| `receive/post-signed` | 69,106 | 72,264 |
| `receive/post-unsigned` | 5,068 | 3,865 |
| `receive/redirect-signed` | 65,060 | 91,247 |
| `receive/redirect-unsigned` | 50,633 | 81,879 |
| `post/resolve-idp` | 100,775 | 97,324 |
| `post/signatures-1` | 100,750 | 81,807 |
| `post/signatures-2` | 167,625 | 143,271 |
| `logout/post` | 1,232,407 | 1,158,452 |
| `logout/redirect` | 1,669,290 | 1,713,123 |
| `logout/soap` | 1,301,048 | 1,169,333 |
| `reject/base64` | 270 | 3 |
| `reject/replay` | 99,855 | 80,570 |
| `reject/signature` | 117,773 | 76,289 |
| `attribute-query/build` | 4,120 | 3,589 |
| `attribute-query/finish` | 20,022 | 7,825 |
| `binding/base64` | 4,365 | 4,365 |
| `binding/deflate` | 352,501 | 352,517 |
| `binding/inflate` | 46,552 | 77,285 |
| `cache/duplicate-10000` | 92 | 0 |
| `cache/insert-pair` | 954 | 255 |
| `crypto/decrypt` | 527,280 | 487,849 |
| `crypto/encrypt` | 138,126 | 123,068 |
| `crypto/sign` | 404,187 | 404,187 |
| `crypto/verify` | 23,687 | 8,293 |
| `keys/cert` | 8,293 | 8,293 |
| `keys/private` | 111,537 | 111,537 |
| `metadata/aggregate-1000` | 1,515,622 | 5,790,348 |
| `metadata/idp` | 22,899 | 14,404 |
| `metadata/lookup-1000` | 1,430 | 17,098 |
| `metadata/sp` | 15,357 | 9,972 |
| `metadata/verify` | 74,305 | 63,629 |
| `parse/groups-100` | 46,097 | 94,584 |
| `parse/groups-500` | 132,113 | 376,744 |
| `parse/rsa` | 17,601 | 14,102 |
| `parse/signatures-1` | 16,270 | 13,396 |
| `parse/signatures-2` | 22,022 | 17,476 |
| `verify/groups-100` | 204,749 | 226,643 |
| `verify/groups-500` | 683,142 | 816,604 |
| `verify/rsa` | 78,218 | 73,574 |
| `verify/signatures-1` | 76,404 | 72,710 |
| `verify/signatures-2` | 135,124 | 131,951 |

</details>

<details>
<summary>Peak heap growth in bytes per operation</summary>

| Operation | saml-rs | Gamlastan |
| --- | ---: | ---: |
| `login/rsa` | 353,283 | 355,803 |
| `login/groups-100` | 353,283 | 370,005 |
| `login/groups-500` | 705,766 | 961,753 |
| `login/signed-request` | 353,283 | 355,803 |
| `login/two-signatures` | 353,283 | 355,803 |
| `login/two-signatures-groups-500` | 840,252 | 1,071,373 |
| `login/encrypted-assertion` | 353,284 | 355,803 |
| `login/encrypted-groups-500` | 1,419,160 | 1,548,120 |
| `finish/rsa` | 45,429 | 35,474 |
| `finish/groups-100` | 163,300 | 157,362 |
| `finish/groups-500` | 577,149 | 646,466 |
| `finish/two-signatures` | 63,997 | 47,432 |
| `finish/two-signatures-groups-500` | 708,575 | 657,042 |
| `finish/encrypted-assertion` | 64,194 | 62,362 |
| `finish/encrypted-groups-500` | 1,245,647 | 1,304,845 |
| `finish/ecdsa-p256` | 41,244 | 32,469 |
| `issue/rsa` | 35,041 | 39,307 |
| `issue/groups-100` | 166,884 | 211,812 |
| `issue/groups-500` | 684,068 | 890,324 |
| `issue/two-signatures` | 53,160 | 57,396 |
| `issue/two-signatures-groups-500` | 728,249 | 1,000,016 |
| `issue/encrypted-assertion` | 65,661 | 74,636 |
| `issue/encrypted-groups-500` | 1,203,011 | 1,245,369 |
| `issue/ecdsa-p256` | 33,175 | 37,038 |
| `request/post-signed` | 24,109 | 28,185 |
| `request/post-unsigned` | 1,843 | 2,792 |
| `redirect/signed` | 353,445 | 354,982 |
| `redirect/unsigned` | 353,446 | 354,982 |
| `receive/post-signed` | 29,669 | 30,674 |
| `receive/post-unsigned` | 3,507 | 3,468 |
| `receive/redirect-signed` | 46,744 | 77,474 |
| `receive/redirect-unsigned` | 45,410 | 77,484 |
| `post/resolve-idp` | 43,986 | 49,529 |
| `post/signatures-1` | 43,986 | 34,076 |
| `post/signatures-2` | 62,208 | 46,018 |
| `logout/post` | 40,223 | 37,157 |
| `logout/redirect` | 355,397 | 357,261 |
| `logout/soap` | 44,879 | 37,149 |
| `reject/base64` | 251 | 3 |
| `reject/replay` | 43,986 | 34,076 |
| `reject/signature` | 43,986 | 34,076 |
| `attribute-query/build` | 2,341 | 3,172 |
| `attribute-query/finish` | 4,805 | 5,032 |
| `binding/base64` | 4,365 | 4,365 |
| `binding/deflate` | 352,501 | 352,517 |
| `binding/inflate` | 46,145 | 77,285 |
| `cache/duplicate-10000` | 92 | 0 |
| `cache/insert-pair` | 954 | 255 |
| `crypto/decrypt` | 53,073 | 39,874 |
| `crypto/encrypt` | 67,017 | 67,871 |
| `crypto/sign` | 6,990 | 6,990 |
| `crypto/verify` | 11,894 | 6,480 |
| `keys/cert` | 5,953 | 5,953 |
| `keys/private` | 6,129 | 6,129 |
| `metadata/aggregate-1000` | 1,255,308 | 5,606,892 |
| `metadata/idp` | 18,680 | 14,092 |
| `metadata/lookup-1000` | 1,366 | 12,288 |
| `metadata/sp` | 12,002 | 9,972 |
| `metadata/verify` | 32,687 | 23,251 |
| `parse/groups-100` | 33,763 | 78,480 |
| `parse/groups-500` | 98,275 | 315,184 |
| `parse/rsa` | 13,011 | 14,038 |
| `parse/signatures-1` | 12,288 | 13,332 |
| `parse/signatures-2` | 15,880 | 17,412 |
| `verify/groups-100` | 136,887 | 134,409 |
| `verify/groups-500` | 471,392 | 550,313 |
| `verify/rsa` | 39,428 | 30,869 |
| `verify/signatures-1` | 38,305 | 29,711 |
| `verify/signatures-2` | 53,992 | 39,430 |

</details>

<details>
<summary>Allocations per operation</summary>

| Operation | saml-rs | Gamlastan |
| --- | ---: | ---: |
| `login/rsa` | 2,643 | 2,242 |
| `login/groups-100` | 3,327 | 3,319 |
| `login/groups-500` | 5,772 | 7,362 |
| `login/signed-request` | 4,305 | 3,895 |
| `login/two-signatures` | 4,882 | 4,253 |
| `login/two-signatures-groups-500` | 11,079 | 11,455 |
| `login/encrypted-assertion` | 4,848 | 4,051 |
| `login/encrypted-groups-500` | 7,913 | 7,082 |
| `finish/rsa` | 421 | 290 |
| `finish/groups-100` | 549 | 714 |
| `finish/groups-500` | 962 | 2,327 |
| `finish/two-signatures` | 652 | 466 |
| `finish/two-signatures-groups-500` | 2,196 | 2,505 |
| `finish/encrypted-assertion` | 2,332 | 1,990 |
| `finish/encrypted-groups-500` | 4,876 | 4,017 |
| `finish/ecdsa-p256` | 387 | 258 |
| `issue/rsa` | 2,113 | 1,872 |
| `issue/groups-100` | 2,669 | 2,425 |
| `issue/groups-500` | 4,701 | 4,457 |
| `issue/two-signatures` | 4,119 | 3,717 |
| `issue/two-signatures-groups-500` | 8,774 | 8,378 |
| `issue/encrypted-assertion` | 2,405 | 1,978 |
| `issue/encrypted-groups-500` | 2,930 | 2,480 |
| `issue/ecdsa-p256` | 525 | 286 |
| `request/post-signed` | 1,878 | 1,799 |
| `request/post-unsigned` | 42 | 10 |
| `redirect/signed` | 1,657 | 1,621 |
| `redirect/unsigned` | 65 | 26 |
| `receive/post-signed` | 257 | 227 |
| `receive/post-unsigned` | 38 | 24 |
| `receive/redirect-signed` | 116 | 100 |
| `receive/redirect-unsigned` | 47 | 42 |
| `post/resolve-idp` | 415 | 300 |
| `post/signatures-1` | 414 | 283 |
| `post/signatures-2` | 640 | 460 |
| `logout/post` | 4,613 | 4,042 |
| `logout/redirect` | 3,665 | 3,440 |
| `logout/soap` | 5,024 | 4,058 |
| `reject/base64` | 7 | 1 |
| `reject/replay` | 410 | 270 |
| `reject/signature` | 373 | 255 |
| `attribute-query/build` | 39 | 14 |
| `attribute-query/finish` | 161 | 40 |
| `binding/base64` | 1 | 1 |
| `binding/deflate` | 8 | 8 |
| `binding/inflate` | 5 | 3 |
| `cache/duplicate-10000` | 4 | 0 |
| `cache/insert-pair` | 8 | 4 |
| `crypto/decrypt` | 1,908 | 1,748 |
| `crypto/encrypt` | 375 | 245 |
| `crypto/sign` | 1,590 | 1,590 |
| `crypto/verify` | 103 | 34 |
| `keys/cert` | 39 | 39 |
| `keys/private` | 803 | 803 |
| `metadata/aggregate-1000` | 8,032 | 12,030 |
| `metadata/idp` | 86 | 32 |
| `metadata/lookup-1000` | 23 | 16 |
| `metadata/sp` | 62 | 25 |
| `metadata/verify` | 286 | 204 |
| `parse/groups-100` | 122 | 163 |
| `parse/groups-500` | 124 | 567 |
| `parse/rsa` | 112 | 48 |
| `parse/signatures-1` | 107 | 45 |
| `parse/signatures-2` | 128 | 45 |
| `verify/groups-100` | 327 | 585 |
| `verify/groups-500` | 340 | 1,798 |
| `verify/rsa` | 304 | 263 |
| `verify/signatures-1` | 300 | 256 |
| `verify/signatures-2` | 480 | 433 |

</details>
