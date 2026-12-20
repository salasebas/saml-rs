# Library comparison

Median time in **microseconds per operation** for default builds. Lower is faster.
A dash means the library has no measurement. The adapters do different work.
See [comparison limits](../README.md#read-the-results) and [ranges and all builds](summary.csv).

[Login](#complete-login) · [Receipt](#receive-a-response) · [Issuance](#issue-a-response) · [Other operations](#other-operations) · [Rust memory](#rust-memory)

## Complete login

| Case (µs/op) | saml-rs | Gamlastan |
| --- | ---: | ---: |
| RSA | 1,142.82 | 1,123.00 |
| 100 groups | 1,397.95 | 1,357.23 |
| 500 groups | 2,229.49 | 2,238.59 |
| Signed request | 2,244.96 | 2,211.97 |
| Two signatures | 2,405.37 | 2,288.85 |
| Two signatures, 500 groups | 4,125.80 | 4,194.86 |
| Encrypted assertion | 2,733.67 | 2,385.55 |
| Encrypted assertion, 500 groups | 4,145.06 | 3,806.89 |

## Receive a response

| Case (µs/op) | saml-rs | Gamlastan | Crewjam |
| --- | ---: | ---: | ---: |
| RSA | 65.74 | 58.91 | 397.05 |
| 100 groups | 133.39 | 140.70 | 1,781.86 |
| 500 groups | 401.92 | 448.98 | 7,962.14 |
| Two signatures | 118.48 | 110.55 | 675.57 |
| Two signatures, 500 groups | 684.24 | 644.39 | — |
| Encrypted assertion | 1,257.43 | 1,294.56 | 1,211.40 |
| Encrypted assertion, 500 groups | 2,149.75 | 1,871.56 | — |
| ECDSA P-256 | 145.32 | 139.23 | — |

## Issue a response

| Case (µs/op) | saml-rs | Gamlastan |
| --- | ---: | ---: |
| RSA | 1,080.18 | 1,024.84 |
| 100 groups | 1,190.93 | 1,199.58 |
| 500 groups | 1,700.95 | 1,791.64 |
| Two signatures | 2,145.80 | 2,130.44 |
| Two signatures, 500 groups | 3,396.79 | 3,637.89 |
| Encrypted assertion | 1,206.02 | 1,156.91 |
| Encrypted assertion, 500 groups | 1,825.05 | 1,880.38 |
| ECDSA P-256 | 79.37 | 72.76 |

## Other operations

| Case (µs/op) | saml-rs | Gamlastan | Crewjam | OpenSAML |
| --- | ---: | ---: | ---: | ---: |
| `request/post-signed` | 1,074.74 | 1,028.43 | 692.04 | — |
| `request/post-unsigned` | 2.42 | 0.85 | 3.70 | — |
| `redirect/signed` | 1,025.91 | 1,015.81 | 804.09 | — |
| `redirect/unsigned` | 15.92 | 10.23 | 142.54 | — |
| `receive/post-signed` | 50.29 | 50.12 | 225.82 | — |
| `receive/post-unsigned` | 2.74 | 1.76 | 22.65 | — |
| `receive/redirect-signed` | 40.74 | 37.46 | 66.01 | — |
| `receive/redirect-unsigned` | 7.09 | 6.45 | 31.41 | — |
| `post/resolve-idp` | 62.56 | 60.81 | — | — |
| `post/signatures-1` | 62.20 | 54.67 | 408.56 | — |
| `post/signatures-2` | 117.23 | 105.08 | 634.18 | — |
| `logout/post` | 2,241.95 | 2,174.95 | — | — |
| `logout/redirect` | 2,164.61 | 2,124.83 | — | — |
| `logout/soap` | 2,259.41 | 2,175.90 | — | — |
| `reject/base64` | 0.13 | 0.02 | 0.14 | — |
| `reject/replay` | 62.05 | 54.49 | 389.56 | — |
| `reject/signature` | 64.51 | 54.09 | 277.82 | — |
| `attribute-query/build` | 2.30 | 0.95 | — | — |
| `attribute-query/finish` | 8.72 | 3.39 | — | — |
| `binding/base64` | 1.04 | 2.40 | 1.50 | 12.38 |
| `binding/deflate` | 10.05 | 9.13 | 96.02 | 8.11 |
| `binding/inflate` | 4.02 | 4.38 | 7.44 | 2.32 |
| `cache/duplicate-10000` | 0.08 | 0.04 | — | — |
| `cache/insert-pair` | 0.13 | 0.12 | — | — |
| `crypto/decrypt` | 1,073.30 | 1,061.26 | 728.14 | — |
| `crypto/encrypt` | 77.61 | 70.80 | 76.80 | — |
| `crypto/sign` | 1,021.22 | 1,006.92 | 655.83 | 557.67 |
| `crypto/verify` | 48.98 | 29.47 | 20.35 | 22.60 |
| `keys/cert` | 10.65 | 10.24 | 3.91 | 7.27 |
| `keys/private` | 68.07 | 66.83 | 98.44 | 10.80 |
| `metadata/aggregate-1000` | 898.83 | 719.91 | 5,541.64 | 3,222.36 |
| `metadata/idp` | 5.81 | 3.28 | 97.79 | 14.24 |
| `metadata/lookup-1000` | 0.68 | 2.57 | — | — |
| `metadata/sp` | 4.01 | 2.26 | 68.55 | 10.53 |
| `metadata/verify` | 48.92 | 45.72 | — | — |
| `parse/groups-100` | 13.89 | 23.10 | 214.97 | 158.14 |
| `parse/groups-500` | 29.87 | 93.68 | 881.95 | 771.35 |
| `parse/rsa` | 9.18 | 4.51 | 45.79 | 26.29 |
| `parse/signatures-1` | 8.45 | 4.12 | 41.69 | 24.16 |
| `parse/signatures-2` | 10.83 | 5.44 | 61.44 | 29.02 |
| `verify/groups-100` | 115.71 | 117.30 | 601.84 | 263.72 |
| `verify/groups-500` | 338.17 | 364.97 | 2,417.15 | 1,085.93 |
| `verify/rsa` | 58.08 | 53.29 | 161.09 | 57.22 |
| `verify/signatures-1` | 55.25 | 51.00 | 153.71 | 55.30 |
| `verify/signatures-2` | 104.48 | 100.30 | 303.83 | 95.61 |

## Rust memory

Cumulative bytes include freed allocations. Peak counts the largest increase in live heap on the measured thread.

<details>
<summary>Cumulative bytes per operation</summary>

| Operation | saml-rs | Gamlastan |
| --- | ---: | ---: |
| `login/rsa` | 913,778 | 1,080,202 |
| `login/groups-100` | 1,642,960 | 1,888,587 |
| `login/groups-500` | 4,486,674 | 5,063,331 |
| `login/signed-request` | 1,335,144 | 1,497,238 |
| `login/two-signatures` | 1,614,018 | 1,741,026 |
| `login/two-signatures-groups-500` | 7,712,130 | 8,535,956 |
| `login/encrypted-assertion` | 1,593,240 | 1,708,738 |
| `login/encrypted-groups-500` | 8,359,274 | 8,651,830 |
| `finish/rsa` | 103,521 | 82,842 |
| `finish/groups-100` | 292,273 | 268,365 |
| `finish/groups-500` | 1,013,354 | 987,926 |
| `finish/two-signatures` | 170,172 | 144,050 |
| `finish/two-signatures-groups-500` | 1,267,914 | 1,140,947 |
| `finish/encrypted-assertion` | 636,366 | 568,824 |
| `finish/encrypted-groups-500` | 3,709,694 | 3,230,102 |
| `finish/ecdsa-p256` | 85,057 | 64,628 |
| `issue/rsa` | 587,833 | 558,331 |
| `issue/groups-100` | 1,128,289 | 1,167,300 |
| `issue/groups-500` | 3,250,886 | 3,565,980 |
| `issue/two-signatures` | 1,221,402 | 1,159,418 |
| `issue/two-signatures-groups-500` | 6,221,855 | 6,886,089 |
| `issue/encrypted-assertion` | 733,918 | 701,985 |
| `issue/encrypted-groups-500` | 4,426,640 | 4,913,691 |
| `issue/ecdsa-p256` | 163,368 | 141,275 |
| `request/post-signed` | 521,069 | 506,693 |
| `request/post-unsigned` | 3,789 | 3,113 |
| `redirect/signed` | 579,361 | 765,285 |
| `redirect/unsigned` | 172,583 | 357,482 |
| `receive/post-signed` | 69,106 | 72,264 |
| `receive/post-unsigned` | 5,068 | 3,865 |
| `receive/redirect-signed` | 64,916 | 91,259 |
| `receive/redirect-unsigned` | 50,554 | 81,871 |
| `post/resolve-idp` | 100,672 | 97,324 |
| `post/signatures-1` | 100,647 | 81,807 |
| `post/signatures-2` | 167,522 | 143,271 |
| `logout/post` | 1,231,383 | 1,158,452 |
| `logout/redirect` | 1,294,953 | 1,713,135 |
| `logout/soap` | 1,294,410 | 1,169,333 |
| `reject/base64` | 110 | 3 |
| `reject/replay` | 99,752 | 80,570 |
| `reject/signature` | 117,613 | 76,289 |
| `attribute-query/build` | 4,260 | 3,589 |
| `attribute-query/finish` | 19,194 | 7,825 |
| `binding/base64` | 4,365 | 4,365 |
| `binding/deflate` | 165,818 | 352,517 |
| `binding/inflate` | 44,932 | 77,285 |
| `cache/duplicate-10000` | 92 | 0 |
| `cache/insert-pair` | 954 | 255 |
| `crypto/decrypt` | 524,768 | 487,849 |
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
| `login/rsa` | 166,354 | 355,803 |
| `login/groups-100` | 194,317 | 370,005 |
| `login/groups-500` | 705,766 | 961,753 |
| `login/signed-request` | 166,354 | 355,803 |
| `login/two-signatures` | 166,354 | 355,803 |
| `login/two-signatures-groups-500` | 840,252 | 1,071,373 |
| `login/encrypted-assertion` | 166,354 | 355,803 |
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
| `request/post-signed` | 24,077 | 28,185 |
| `request/post-unsigned` | 1,843 | 2,792 |
| `redirect/signed` | 166,544 | 354,982 |
| `redirect/unsigned` | 166,544 | 354,982 |
| `receive/post-signed` | 29,669 | 30,674 |
| `receive/post-unsigned` | 3,507 | 3,468 |
| `receive/redirect-signed` | 46,689 | 77,476 |
| `receive/redirect-unsigned` | 45,379 | 77,476 |
| `post/resolve-idp` | 43,986 | 49,529 |
| `post/signatures-1` | 43,986 | 34,076 |
| `post/signatures-2` | 62,208 | 46,018 |
| `logout/post` | 40,223 | 37,157 |
| `logout/redirect` | 168,520 | 357,261 |
| `logout/soap` | 44,879 | 37,149 |
| `reject/base64` | 107 | 3 |
| `reject/replay` | 43,986 | 34,076 |
| `reject/signature` | 43,986 | 34,076 |
| `attribute-query/build` | 2,481 | 3,172 |
| `attribute-query/finish` | 4,805 | 5,032 |
| `binding/base64` | 4,365 | 4,365 |
| `binding/deflate` | 165,818 | 352,517 |
| `binding/inflate` | 44,932 | 77,285 |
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
| `login/rsa` | 2,637 | 2,242 |
| `login/groups-100` | 3,321 | 3,319 |
| `login/groups-500` | 5,764 | 7,362 |
| `login/signed-request` | 4,300 | 3,895 |
| `login/two-signatures` | 4,874 | 4,253 |
| `login/two-signatures-groups-500` | 11,075 | 11,457 |
| `login/encrypted-assertion` | 4,843 | 4,053 |
| `login/encrypted-groups-500` | 7,910 | 7,082 |
| `finish/rsa` | 422 | 290 |
| `finish/groups-100` | 550 | 714 |
| `finish/groups-500` | 963 | 2,327 |
| `finish/two-signatures` | 653 | 466 |
| `finish/two-signatures-groups-500` | 2,197 | 2,505 |
| `finish/encrypted-assertion` | 2,334 | 1,990 |
| `finish/encrypted-groups-500` | 4,878 | 4,017 |
| `finish/ecdsa-p256` | 388 | 258 |
| `issue/rsa` | 2,113 | 1,872 |
| `issue/groups-100` | 2,669 | 2,425 |
| `issue/groups-500` | 4,699 | 4,455 |
| `issue/two-signatures` | 4,119 | 3,715 |
| `issue/two-signatures-groups-500` | 8,776 | 8,376 |
| `issue/encrypted-assertion` | 2,405 | 1,978 |
| `issue/encrypted-groups-500` | 2,928 | 2,480 |
| `issue/ecdsa-p256` | 525 | 286 |
| `request/post-signed` | 1,877 | 1,799 |
| `request/post-unsigned` | 41 | 10 |
| `redirect/signed` | 1,650 | 1,621 |
| `redirect/unsigned` | 58 | 26 |
| `receive/post-signed` | 257 | 227 |
| `receive/post-unsigned` | 38 | 24 |
| `receive/redirect-signed` | 116 | 100 |
| `receive/redirect-unsigned` | 47 | 42 |
| `post/resolve-idp` | 415 | 300 |
| `post/signatures-1` | 414 | 283 |
| `post/signatures-2` | 640 | 460 |
| `logout/post` | 4,609 | 4,042 |
| `logout/redirect` | 3,650 | 3,440 |
| `logout/soap` | 4,957 | 4,058 |
| `reject/base64` | 6 | 1 |
| `reject/replay` | 410 | 270 |
| `reject/signature` | 372 | 255 |
| `attribute-query/build` | 40 | 14 |
| `attribute-query/finish` | 135 | 40 |
| `binding/base64` | 1 | 1 |
| `binding/deflate` | 2 | 8 |
| `binding/inflate` | 4 | 3 |
| `cache/duplicate-10000` | 4 | 0 |
| `cache/insert-pair` | 8 | 4 |
| `crypto/decrypt` | 1,899 | 1,748 |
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
