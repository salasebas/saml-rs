# Heap allocations per operation

Each cell starts with **total bytes allocated**. Rust reports **bytes / allocations /
peak net bytes** on the measuring thread. Go reports **bytes / allocations**.
Java reports **bytes** from the JMH GC profiler. The peak measures the largest
increase in live heap bytes during the call. It excludes pre-existing inputs.
These figures do not measure resident memory. See [timings](RESULTS.md).

Rows are grouped by the implementations measured. See the
[inputs, environment and coverage limits](README.md#comparison-limits).

## saml-rs, Gamlastan, Crewjam, OpenSAML

| Operation | saml-rs | Gamlastan | Crewjam | OpenSAML |
| --- | ---: | ---: | ---: | ---: |
| `binding/base64` | 10,185 / 2 / 10,185 | 4,365 / 1 / 4,365 | 4,864 / 1 | 18,464 |
| `binding/deflate` | 352,501 / 8 / 352,501 | 352,517 / 8 / 352,517 | 1,143,480 / 17 | 1,600 |
| `binding/inflate` | 78,913 / 5 / 78,506 | 77,285 / 3 / 77,285 | 42,576 / 9 | 17,920 |
| `crypto/sign` | 404,187 / 1,590 / 6,990 | 404,187 / 1,590 / 6,990 | 2,080 / 7 | 60,914 |
| `crypto/verify` | 23,535 / 101 / 10,509 | 8,293 / 34 / 6,480 | 2,528 / 13 | 15,368 |
| `keys/cert` | 9,526 / 40 / 7,186 | 8,293 / 39 / 5,953 | 4,752 / 51 | 7,955 |
| `keys/private` | 111,537 / 803 / 6,129 | 111,537 / 803 / 6,129 | 12,104 / 78 | 23,616 |
| `metadata/aggregate-1000` | 4,029,759 / 35,046 / 2,614,429 | 5,790,348 / 12,030 / 5,606,892 | 4,301,744 / 60,060 | 7,210,116 |
| `metadata/idp` | 51,668 / 390 / 25,027 | 14,404 / 32 / 14,092 | 69,154 / 882 | 48,161 |
| `metadata/sp` | 33,963 / 289 / 16,051 | 9,972 / 25 / 9,972 | 53,600 / 611 | 38,458 |
| `parse/groups-100` | 144,392 / 1,690 / 71,880 | 94,584 / 163 / 78,480 | 136,856 / 2,682 | 375,593 |
| `parse/groups-500` | 564,552 / 7,292 / 277,160 | 376,744 / 567 / 315,184 | 547,097 / 11,084 | 1,602,882 |
| `parse/rsa` | 30,613 / 276 / 18,658 | 14,102 / 48 / 14,038 | 30,264 / 562 | 66,652 |
| `parse/signatures-1` | 27,810 / 243 / 16,966 | 13,396 / 45 / 13,332 | 29,040 / 525 | 63,140 |
| `parse/signatures-2` | 35,709 / 311 / 22,383 | 17,476 / 45 / 17,412 | 37,992 / 702 | 72,444 |
| `verify/groups-100` | 375,530 / 2,251 / 194,836 | 226,643 / 585 / 134,409 | 790,142 / 9,237 | 518,406 |
| `verify/groups-500` | 1,424,083 / 8,673 / 743,807 | 816,604 / 1,798 / 550,313 | 3,161,227 / 37,650 | 2,112,163 |
| `verify/rsa` | 116,857 / 617 / 49,326 | 73,574 / 263 / 30,869 | 181,513 / 2,070 | 116,953 |
| `verify/signatures-1` | 122,813 / 591 / 46,905 | 72,710 / 256 / 29,711 | 170,943 / 1,902 | 109,313 |
| `verify/signatures-2` | 187,863 / 829 / 61,931 | 131,951 / 433 / 39,430 | 339,232 / 3,733 | 169,181 |

## saml-rs, Gamlastan, Crewjam

| Operation | saml-rs | Gamlastan | Crewjam |
| --- | ---: | ---: | ---: |
| `crypto/decrypt` | 576,196 / 2,159 / 56,193 | 488,361 / 1,750 / 39,874 | 88,523 / 882 |
| `crypto/encrypt` | 167,293 / 513 / 77,814 | 123,068 / 245 / 67,871 | 73,398 / 665 |
| `finish/encrypted-assertion` | 1,501,559 / 8,760 / 107,259 | 568,824 / 1,990 / 62,362 | 497,468 / 5,521 |
| `finish/groups-100` | 2,331,212 / 17,207 / 693,040 | 268,365 / 714 / 157,362 | 2,001,329 / 25,490 |
| `finish/groups-500` | 9,413,589 / 71,253 / 3,056,400 | 987,926 / 2,327 / 646,466 | 8,190,751 / 106,317 |
| `finish/rsa` | 474,809 / 3,523 / 92,941 | 82,842 / 290 / 35,474 | 397,087 / 5,097 |
| `finish/two-signatures` | 685,515 / 4,428 / 167,336 | 144,050 / 466 / 47,432 | 681,314 / 8,491 |
| `post/signatures-1` | 422,805 / 3,250 / 88,306 | 81,807 / 283 / 34,076 | 373,571 / 4,675 |
| `post/signatures-2` | 615,574 / 4,085 / 159,563 | 143,271 / 460 / 46,018 | 648,544 / 7,898 |
| `receive/post-signed` | 152,065 / 981 / 42,623 | 72,264 / 227 / 30,674 | 211,802 / 2,231 |
| `receive/post-unsigned` | 22,634 / 377 / 9,463 | 3,865 / 24 / 3,468 | 20,816 / 245 |
| `receive/redirect-signed` | 144,509 / 575 / 79,178 | 91,259 / 100 / 77,476 | 76,904 / 340 |
| `receive/redirect-unsigned` | 100,396 / 389 / 77,865 | 81,869 / 42 / 77,474 | 63,144 / 257 |
| `redirect/signed` | 1,095,812 / 4,027 / 357,564 | 765,277 / 1,621 / 354,982 | 1,160,620 / 81 |
| `redirect/unsigned` | 363,028 / 93 / 353,556 | 357,450 / 26 / 354,982 | 1,155,419 / 65 |
| `reject/base64` | 279 / 9 / 259 | 3 / 1 / 3 | 384 / 8 |
| `reject/replay` | 421,780 / 3,243 / 88,306 | 80,570 / 270 / 34,076 | 374,520 / 4,676 |
| `reject/signature` | 204,288 / 1,072 / 71,749 | 71,453 / 215 / 34,076 | 211,994 / 2,521 |
| `request/post-signed` | 862,826 / 4,301 / 44,014 | 506,693 / 1,799 / 28,185 | 54,119 / 372 |
| `request/post-unsigned` | 5,426 / 57 / 2,236 | 3,113 / 10 / 2,792 | 9,201 / 44 |

## saml-rs, Gamlastan

| Operation | saml-rs | Gamlastan |
| --- | ---: | ---: |
| `attribute-query/build` | 9,316 / 97 / 4,001 | 3,589 / 14 / 3,172 |
| `attribute-query/finish` | 35,006 / 307 / 10,163 | 7,825 / 40 / 5,032 |
| `cache/duplicate-10000` | 348 / 5 / 339 | 0 / 0 / 0 |
| `cache/insert-pair` | 1,273 / 12 / 1,209 | 255 / 4 / 255 |
| `finish/ecdsa-p256` | 428,510 / 3,420 / 90,334 | 64,628 / 258 / 32,469 |
| `issue/ecdsa-p256` | 211,581 / 888 / 54,913 | 141,275 / 286 / 37,038 |
| `issue/encrypted-assertion` | 1,170,246 / 5,107 / 91,832 | 701,985 / 1,978 / 74,636 |
| `issue/groups-100` | 1,863,607 / 8,666 / 336,601 | 1,167,300 / 2,425 / 211,812 |
| `issue/groups-500` | 5,334,908 / 23,898 / 1,360,265 | 3,566,492 / 4,457 / 890,324 |
| `issue/rsa` | 960,844 / 4,790 / 66,843 | 558,331 / 1,872 / 39,307 |
| `issue/two-signatures` | 1,645,911 / 7,242 / 91,048 | 1,159,930 / 3,717 / 57,396 |
| `login/encrypted-assertion` | 3,134,660 / 14,347 / 353,378 | 1,708,244 / 4,051 / 355,803 |
| `login/rsa` | 1,897,932 / 8,791 / 353,376 | 1,079,717 / 2,240 / 355,803 |
| `login/signed-request` | 2,674,927 / 12,912 / 357,386 | 1,497,055 / 3,895 / 355,803 |
| `login/two-signatures` | 2,793,794 / 12,149 / 353,378 | 1,741,059 / 4,253 / 355,803 |
| `logout/post` | 2,103,630 / 10,952 / 56,278 | 1,158,964 / 4,044 / 37,157 |
| `logout/redirect` | 2,482,396 / 9,125 / 359,695 | 1,713,681 / 3,442 / 357,261 |
| `metadata/lookup-1000` | 8,208 / 102 / 3,418 | 17,098 / 16 / 12,288 |
| `metadata/verify` | 168,416 / 958 / 54,374 | 63,629 / 204 / 23,251 |
| `post/resolve-idp` | 452,881 / 3,496 / 88,331 | 97,324 / 300 / 49,529 |

## saml-rs

| Operation | saml-rs |
| --- | ---: |
| `artifact/roundtrip` | 1,754,980 / 9,238 / 131,511 |
| `cache/expire-10000` | 613 / 10 / 339 |
| `discovery/request` | 375 / 4 / 300 |
| `discovery/response` | 33 / 2 / 25 |
| `finish/encrypted-attributes` | 2,586,355 / 13,261 / 162,144 |
| `finish/encrypted-name-id` | 1,518,541 / 9,311 / 106,486 |
| `finish/simple-sign` | 384,900 / 2,931 / 87,041 |
| `issue/encrypted-attributes` | 1,465,103 / 5,790 / 156,018 |
| `issue/encrypted-name-id` | 1,165,056 / 5,240 / 98,770 |
| `issue/simple-sign` | 869,460 / 4,923 / 25,384 |
| `metadata/build-idp` | 410,951 / 2,722 / 23,718 |
| `metadata/cached-mdq` | 0 / 0 / 0 |
| `metadata/sign` | 919,541 / 4,448 / 50,851 |
| `name-id-management/redirect-roundtrip` | 2,471,412 / 8,950 / 359,425 |
| `pending/load` | 117 / 5 / 117 |
| `pending/save` | 991 / 7 / 863 |
| `post/render-html` | 20,286 / 6 / 15,456 |
| `receive/simple-sign` | 69,515 / 553 / 14,525 |
| `request/simple-sign` | 735,882 / 3,991 / 16,977 |
| `xml/extract` | 49,011 / 567 / 26,464 |
| `xml/extract-groups-100` | 279,304 / 3,429 / 126,525 |
| `xml/extract-groups-500` | 1,119,624 / 14,633 / 489,085 |
| `xml/extract-rsa` | 52,106 / 601 / 27,913 |
| `xml/fields` | 23,619 / 92 / 23,619 |
| `xml/fields-groups-100` | 245,199 / 92 / 245,199 |
| `xml/fields-groups-500` | 1,123,599 / 92 / 1,123,599 |
| `xml/fields-rsa` | 25,035 / 92 / 25,035 |
| `xml/profile` | 7,175 / 143 / 1,456 |
| `xml/profile-groups-100` | 17,352 / 463 / 1,438 |
| `xml/profile-groups-500` | 54,152 / 1,663 / 1,438 |
| `xml/profile-rsa` | 7,804 / 156 / 1,438 |
| `xml/status` | 2,983 / 40 / 994 |
| `xml/status-groups-100` | 9,511 / 143 / 908 |
| `xml/status-groups-500` | 35,111 / 543 / 908 |
| `xml/status-rsa` | 3,047 / 42 / 908 |
