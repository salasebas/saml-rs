# Receiving an AuthnRequest

On the same unsigned POST request, the identity provider (IdP) went
from **6.018 to 4.066 µs** per request. Throughput rose from
166,172 to 245,925 requests/s (+48.0%). Allocations fell from
144 to 48.
Unsigned Redirect went from **11.122 to 9.561 µs** (+16.3% requests/s)
and from 157 to 58 allocations. Peak net heap use for Redirect fell
from 77,863 to 45,387 bytes.

Gamlastan still processed about twice as many unsigned POST requests
per second as Opt. On unsigned Redirect, Opt processed 24.7% fewer
requests per second but used 41.6% less peak heap space. Signed receipt
gained 4.5% in POST throughput and 7.1% in Redirect throughput. Signature
verification still runs on every signed request.

**Login and regressions.** Median time for a complete login fell 1.7%
with an unsigned request and rose 1.4% with a signed request. Both paired
ranges cross zero. A signed request alone took about 1 ms to produce.
These runs do not establish a speedup for the full exchange.

The clearest slowdown was rejecting a response with a damaged signature.
That took 88.114 µs before and 96.411 µs with Opt, up 9.4%. All three
pairs were slower by 2.9% to 9.4%. This response fails verification
before field extraction. The measurements do not establish the cause.
The separate invalid request signature cases had lower medians.
Other public cases with higher median times were signed SP lookup,
invalid POST Base64 and XML, unsigned Redirect creation and response
replay rejection. Each had at least one faster pair. None of the public
cases increased median allocations, cumulative bytes or peak net bytes.

[Receipt](#same-request-on-all-three-builds) · [Login](#login-and-request-creation) ·
[Rejections](#invalid-inputs-and-replay) · [Stages](#cost-by-stage) ·
[Run conditions](#run-conditions)

## Same request on all three builds

Before is saml-rs `6c3ed96d6`. The base of the change, `33883a01b`, has
identical library code, fixtures and benchmark files. Opt is saml-rs
`11632b396`. Gamlastan is 0.12.0. ACS means assertion consumer service.
The last two columns show the percentage
change from each reference to Opt in the same order as the values.
Negative time and positive throughput changes both mean faster processing.
We computed rates and changes before rounding. Paired changes compare
times within each round. The ranges show variation across rounds.

**Time in µs / operations per second**

| Case | Before | Opt | Gamlastan | Opt vs before | Opt vs Gamlastan |
| --- | ---: | ---: | ---: | ---: | ---: |
| `post-unsigned` | 6.018 / 166,172 | 4.066 / 245,925 | 2.032 / 492,096 | -32.4% / +48.0% | +100.1% / -50.0% |
| `redirect-unsigned` | 11.122 / 89,909 | 9.561 / 104,589 | 7.201 / 138,873 | -14.0% / +16.3% | +32.8% / -24.7% |
| `post-signed` | 83.749 / 11,940 | 80.161 / 12,475 | 52.150 / 19,176 | -4.3% / +4.5% | +53.7% / -34.9% |
| `redirect-signed` | 71.424 / 14,001 | 66.676 / 14,998 | 38.337 / 26,084 | -6.6% / +7.1% | +73.9% / -42.5% |
| `sp-lookup-unsigned` | 11.133 / 89,822 | 9.080 / 110,137 | 7.113 / 140,595 | -18.4% / +22.6% | +27.7% / -21.7% |
| `sp-lookup-signed` | 70.357 / 14,213 | 71.144 / 14,056 | 38.733 / 25,818 | +1.1% / -1.1% | +83.7% / -45.6% |

**Allocations / cumulative bytes / peak net bytes**

| Case | Before | Opt | Gamlastan | Opt vs before | Opt vs Gamlastan |
| --- | ---: | ---: | ---: | ---: | ---: |
| `post-unsigned` | 144 / 11,256 / 5,462 | 48 / 6,851 / 3,695 | 21 / 3,772 / 3,636 | -66.7% / -39.1% / -32.4% | +128.6% / +81.6% / +1.6% |
| `redirect-unsigned` | 157 / 89,305 / 77,863 | 58 / 52,409 / 45,387 | 39 / 81,914 / 77,660 | -63.1% / -41.3% / -41.7% | +48.7% / -36.0% / -41.6% |
| `post-signed` | 492 / 107,703 / 32,398 | 394 / 100,957 / 32,398 | 227 / 72,670 / 30,998 | -19.9% / -6.3% / 0% | +73.6% / +38.9% / +4.5% |
| `redirect-signed` | 339 / 133,012 / 79,197 | 232 / 96,059 / 46,724 | 100 / 91,643 / 77,672 | -31.6% / -27.8% / -41.0% | +132.0% / +4.8% / -39.8% |
| `sp-lookup-unsigned` | 158 / 89,332 / 77,863 | 59 / 52,436 / 45,387 | 39 / 81,914 / 77,660 | -62.7% / -41.3% / -41.7% | +51.3% / -36.0% / -41.6% |
| `sp-lookup-signed` | 340 / 133,039 / 79,197 | 233 / 96,086 / 46,724 | 100 / 91,643 / 77,672 | -31.5% / -27.8% / -41.0% | +133.0% / +4.8% / -39.8% |

**Time across rounds**

| Case | Before (µs) | Opt (µs) | Gamlastan (µs) | Paired Δ vs before |
| --- | ---: | ---: | ---: | ---: |
| `post-unsigned` | 5.666 to 6.436 | 3.959 to 4.214 | 2.004 to 2.171 | -34.5% to -28.2% |
| `redirect-unsigned` | 10.898 to 11.962 | 8.832 to 9.866 | 6.647 to 7.417 | -19.0% to -14.0% |
| `post-signed` | 76.105 to 83.751 | 77.566 to 81.591 | 52.041 to 58.581 | -4.3% to +1.9% |
| `redirect-signed` | 67.238 to 74.042 | 65.661 to 68.818 | 38.182 to 42.518 | -8.1% to -0.8% |
| `sp-lookup-unsigned` | 10.923 to 12.438 | 8.845 to 9.205 | 6.644 to 7.217 | -27.0% to -15.7% |
| `sp-lookup-signed` | 65.813 to 74.729 | 62.607 to 73.848 | 37.705 to 41.385 | -11.0% to +12.2% |

## Login and request creation

Only `login` runs the complete local exchange. The `request` and
`redirect` rows stop after preparing the message at the service provider
(SP). The saml-rs SP creates pending state at that point. The IdP does
not create pending state when receiving an AuthnRequest. Both login
cases include fresh signatures, which account for much more time than
receiving an unsigned request.

**Time in µs / operations per second**

| Case | Before | Opt | Gamlastan | Opt vs before | Opt vs Gamlastan |
| --- | ---: | ---: | ---: | ---: | ---: |
| `login/rsa` | 1,212.614 / 825 | 1,192.219 / 839 | 1,293.625 / 773 | -1.7% / +1.7% | -7.8% / +8.5% |
| `login/signed-request` | 2,294.229 / 436 | 2,325.459 / 430 | 2,200.959 / 454 | +1.4% / -1.3% | +5.7% / -5.4% |
| `request/post-unsigned` | 2.800 / 357,202 | 2.657 / 376,407 | 0.940 / 1,064,000 | -5.1% / +5.4% | +182.7% / -64.6% |
| `request/post-signed` | 1,055.864 / 947 | 1,045.677 / 956 | 1,126.292 / 888 | -1.0% / +1.0% | -7.2% / +7.7% |
| `redirect/unsigned` | 16.558 / 60,395 | 17.197 / 58,148 | 11.476 / 87,139 | +3.9% / -3.7% | +49.9% / -33.3% |
| `redirect/signed` | 1,051.167 / 951 | 1,039.531 / 962 | 1,104.761 / 905 | -1.1% / +1.1% | -5.9% / +6.3% |

**Allocations / cumulative bytes / peak net bytes**

| Case | Before | Opt | Gamlastan | Opt vs before | Opt vs Gamlastan |
| --- | ---: | ---: | ---: | ---: | ---: |
| `login/rsa` | 3,070 / 1,199,147 / 353,378 | 2,837 / 1,158,719 / 353,378 | 2,240 / 1,079,723 / 355,803 | -7.6% / -3.4% / 0% | +26.7% / +7.3% / -0.7% |
| `login/signed-request` | 4,853 / 1,651,509 / 353,378 | 4,612 / 1,611,230 / 353,378 | 3,893 / 1,496,635 / 355,803 | -5.0% / -2.4% / 0% | +18.5% / +7.7% / -0.7% |
| `request/post-unsigned` | 57 / 5,426 / 2,236 | 54 / 5,370 / 2,236 | 10 / 3,113 / 2,792 | -5.3% / -1.0% / 0% | +440.0% / +72.5% / -19.9% |
| `request/post-signed` | 1,900 / 533,533 / 34,744 | 1,897 / 533,477 / 34,744 | 1,799 / 506,693 / 28,185 | -0.2% / −<0.05% / 0% | +5.4% / +5.3% / +23.3% |
| `redirect/unsigned` | 93 / 362,957 / 353,557 | 90 / 362,948 / 353,557 | 26 / 357,458 / 354,982 | -3.2% / −<0.05% / 0% | +246.2% / +1.5% / -0.4% |
| `redirect/signed` | 1,694 / 771,907 / 353,557 | 1,691 / 771,795 / 353,557 | 1,621 / 765,229 / 354,982 | -0.2% / −<0.05% / 0% | +4.3% / +0.9% / -0.4% |

**Time across rounds**

| Case | Before (µs) | Opt (µs) | Gamlastan (µs) | Paired Δ vs before |
| --- | ---: | ---: | ---: | ---: |
| `login/rsa` | 1,188.812 to 1,290.115 | 1,170.552 to 1,331.948 | 1,134.719 to 1,301.906 | -3.5% to +3.2% |
| `login/signed-request` | 2,263.000 to 2,301.062 | 2,241.271 to 2,676.021 | 2,184.771 to 2,491.959 | -2.3% to +16.3% |
| `request/post-unsigned` | 2.756 to 2.866 | 2.637 to 2.964 | 0.927 to 0.992 | -5.8% to +3.4% |
| `request/post-signed` | 1,041.896 to 1,065.219 | 1,024.438 to 1,159.938 | 1,030.302 to 1,184.302 | -3.0% to +8.9% |
| `redirect/unsigned` | 16.304 to 21.092 | 17.031 to 17.693 | 9.973 to 12.220 | -16.1% to +5.5% |
| `redirect/signed` | 1,020.781 to 1,102.364 | 1,022.250 to 1,104.844 | 1,027.677 to 1,145.000 | -2.8% to +1.8% |

## Invalid inputs and replay

Each adapter rejected invalid Base64 (`!`), an incomplete XML document
(`<R>`), duplicate Redirect parameters, an altered `AllowCreate` value in
signed POST XML and a change in the case of percent escapes in signed
Redirect data. The last change preserves the decoded bytes. The replay
case resubmits the same signed Redirect to a populated cache. Early
failures in Gamlastan measure just the decoder or XML reader that rejects
the message. saml-rs enters through the public IdP API.

**Time in µs / operations per second**

| Case | Before | Opt | Gamlastan | Opt vs before | Opt vs Gamlastan |
| --- | ---: | ---: | ---: | ---: | ---: |
| `post-bad-base64` | 0.119 / 8,372,533 | 0.124 / 8,090,948 | 0.020 / 48,998,109 | +3.5% / -3.4% | +505.6% / -83.5% |
| `post-bad-xml` | 0.421 / 2,378,040 | 0.441 / 2,267,577 | 0.102 / 9,841,286 | +4.9% / -4.6% | +334.0% / -77.0% |
| `redirect-bad-base64` | 0.351 / 2,845,042 | 0.303 / 3,301,645 | 0.412 / 2,428,159 | -13.8% / +16.0% | -26.5% / +36.0% |
| `redirect-duplicate` | 0.490 / 2,040,042 | 0.350 / 2,855,392 | 0.259 / 3,859,675 | -28.6% / +40.0% | +35.2% / -26.0% |
| `post-bad-signature` | 33.126 / 30,188 | 29.963 / 33,375 | 13.108 / 76,290 | -9.5% / +10.6% | +128.6% / -56.3% |
| `redirect-bad-signature` | 78.497 / 12,739 | 70.283 / 14,228 | 38.131 / 26,225 | -10.5% / +11.7% | +84.3% / -45.7% |
| `redirect-replay` | 82.833 / 12,073 | 63.320 / 15,793 | 38.098 / 26,248 | -23.6% / +30.8% | +66.2% / -39.8% |

**Allocations / cumulative bytes / peak net bytes**

| Case | Before | Opt | Gamlastan | Opt vs before | Opt vs Gamlastan |
| --- | ---: | ---: | ---: | ---: | ---: |
| `post-bad-base64` | 5 / 79 / 76 | 5 / 79 / 76 | 1 / 3 / 3 | 0% / 0% / 0% | +400.0% / +2533.3% / +2433.3% |
| `post-bad-xml` | 15 / 1,030 / 975 | 15 / 1,030 / 975 | 3 / 811 / 811 | 0% / 0% / 0% | +400.0% / +27.0% / +20.2% |
| `redirect-bad-base64` | 13 / 729 / 441 | 9 / 685 / 441 | 16 / 977 / 139 | -30.8% / -6.0% / 0% | -43.8% / -29.9% / +217.3% |
| `redirect-duplicate` | 15 / 567 / 263 | 7 / 479 / 253 | 9 / 450 / 139 | -53.3% / -15.5% / -3.8% | -22.2% / +6.4% / +82.0% |
| `post-bad-signature` | 261 / 67,966 / 32,222 | 261 / 67,966 / 32,222 | 97 / 37,408 / 28,633 | 0% / 0% / 0% | +169.1% / +81.7% / +12.5% |
| `redirect-bad-signature` | 251 / 140,895 / 79,197 | 239 / 108,318 / 46,724 | 94 / 91,259 / 77,672 | -4.8% / -23.1% / -41.0% | +154.3% / +18.7% / -39.8% |
| `redirect-replay` | 334 / 132,075 / 79,197 | 227 / 95,122 / 46,724 | 97 / 91,366 / 77,672 | -32.0% / -28.0% / -41.0% | +134.0% / +4.1% / -39.8% |

**Time across rounds**

| Case | Before (µs) | Opt (µs) | Gamlastan (µs) | Paired Δ vs before |
| --- | ---: | ---: | ---: | ---: |
| `post-bad-base64` | 0.118 to 0.137 | 0.121 to 0.128 | 0.018 to 0.021 | -9.6% to +7.2% |
| `post-bad-xml` | 0.416 to 0.492 | 0.429 to 0.463 | 0.096 to 0.108 | -10.4% to +10.1% |
| `redirect-bad-base64` | 0.344 to 0.414 | 0.288 to 0.308 | 0.386 to 0.413 | -26.8% to -10.5% |
| `redirect-duplicate` | 0.489 to 0.525 | 0.323 to 0.367 | 0.249 to 0.269 | -34.2% to -28.4% |
| `post-bad-signature` | 32.333 to 33.568 | 27.883 to 34.780 | 12.484 to 13.179 | -16.9% to +7.6% |
| `redirect-bad-signature` | 76.298 to 85.777 | 62.103 to 75.400 | 37.578 to 38.162 | -27.6% to -3.9% |
| `redirect-replay` | 73.174 to 85.825 | 61.358 to 71.253 | 37.878 to 38.332 | -28.5% to -2.6% |

## Other users of shared code

These cases use the repository's existing adapters. They show the cost of
complete operations, including work outside request receipt. For example,
`post/resolve-idp` selects an IdP at the SP while accepting a response.
It does not measure the SP lookup at the IdP in the first table.

**Time in µs / operations per second**

| Case | Before | Opt | Gamlastan | Opt vs before | Opt vs Gamlastan |
| --- | ---: | ---: | ---: | ---: | ---: |
| `logout/post` | 2,463.521 / 406 | 2,300.875 / 435 | 2,499.021 / 400 | -6.6% / +7.1% | -7.9% / +8.6% |
| `logout/redirect` | 2,360.875 / 424 | 2,355.396 / 425 | 2,309.250 / 433 | -0.2% / +0.2% | +2.0% / -2.0% |
| `attribute-query/finish` | 14.767 / 67,719 | 14.415 / 69,370 | 3.437 / 290,914 | -2.4% / +2.4% | +319.4% / -76.2% |
| `post/resolve-idp` | 92.596 / 10,800 | 91.436 / 10,937 | 70.973 / 14,090 | -1.3% / +1.3% | +28.8% / -22.4% |
| `reject/replay` | 92.748 / 10,782 | 94.991 / 10,527 | 63.863 / 15,659 | +2.4% / -2.4% | +48.7% / -32.8% |
| `reject/signature` | 88.114 / 11,349 | 96.411 / 10,372 | 54.227 / 18,441 | +9.4% / -8.6% | +77.8% / -43.8% |

**Allocations / cumulative bytes / peak net bytes**

| Case | Before | Opt | Gamlastan | Opt vs before | Opt vs Gamlastan |
| --- | ---: | ---: | ---: | ---: | ---: |
| `logout/post` | 5,139 / 1,349,371 / 45,999 | 5,043 / 1,342,226 / 43,486 | 4,042 / 1,158,452 / 37,157 | -1.9% / -0.5% / -5.5% | +24.8% / +15.9% / +17.0% |
| `logout/redirect` | 4,112 / 1,812,372 / 355,689 | 3,992 / 1,744,493 / 355,454 | 3,440 / 1,713,202 / 357,261 | -2.9% / -3.7% / -0.1% | +16.0% / +1.8% / -0.5% |
| `attribute-query/finish` | 190 / 28,968 / 9,249 | 190 / 28,968 / 9,249 | 40 / 7,825 / 5,032 | 0% / 0% / 0% | +375.0% / +270.2% / +83.8% |
| `post/resolve-idp` | 710 / 140,065 / 51,565 | 559 / 135,878 / 51,565 | 300 / 97,324 / 49,529 | -21.3% / -3.0% / 0% | +86.3% / +39.6% / +4.1% |
| `reject/replay` | 702 / 139,015 / 51,565 | 551 / 134,828 / 51,565 | 270 / 80,570 / 34,076 | -21.5% / -3.0% / 0% | +104.1% / +67.3% / +51.3% |
| `reject/signature` | 504 / 151,450 / 51,565 | 503 / 151,442 / 51,565 | 215 / 71,453 / 34,076 | -0.2% / −<0.05% / 0% | +134.0% / +111.9% / +51.3% |

**Time across rounds**

| Case | Before (µs) | Opt (µs) | Gamlastan (µs) | Paired Δ vs before |
| --- | ---: | ---: | ---: | ---: |
| `logout/post` | 2,303.188 to 2,577.875 | 2,280.938 to 2,455.125 | 2,413.271 to 2,626.750 | -11.5% to -0.1% |
| `logout/redirect` | 2,234.875 to 2,379.812 | 2,206.084 to 2,373.709 | 2,307.833 to 2,364.500 | -6.6% to +5.4% |
| `attribute-query/finish` | 14.572 to 15.615 | 13.844 to 14.670 | 3.401 to 3.474 | -6.2% to -1.1% |
| `post/resolve-idp` | 92.586 to 104.727 | 86.659 to 95.525 | 62.702 to 73.374 | -17.3% to +3.2% |
| `reject/replay` | 92.319 to 93.524 | 87.158 to 97.413 | 58.893 to 71.684 | -6.0% to +4.2% |
| `reject/signature` | 87.227 to 90.132 | 89.758 to 96.549 | 53.567 to 68.197 | +2.9% to +9.4% |

## Control with independently generated requests

The adapters from the [original comparison](README.md) generate their
own requests. Gamlastan records unsigned IDs in this control. Compare
these results with the historical rows below or use the fixed-input
rows above to compare identical messages. Both fixed-input adapters
record only authenticated requests.

**Time in µs / operations per second**

| Case | Before | Opt | Gamlastan | Opt vs before | Opt vs Gamlastan |
| --- | ---: | ---: | ---: | ---: | ---: |
| `receive/post-unsigned` | 6.505 / 153,725 | 3.775 / 264,928 | 1.750 / 571,518 | -42.0% / +72.3% | +115.7% / -53.6% |
| `receive/redirect-unsigned` | 12.360 / 80,905 | 9.121 / 109,637 | 6.420 / 155,760 | -26.2% / +35.5% | +42.1% / -29.6% |
| `receive/post-signed` | 85.033 / 11,760 | 79.098 / 12,643 | 53.152 / 18,814 | -7.0% / +7.5% | +48.8% / -32.8% |
| `receive/redirect-signed` | 73.613 / 13,585 | 68.168 / 14,670 | 39.974 / 25,016 | -7.4% / +8.0% | +70.5% / -41.4% |

**Allocations / cumulative bytes / peak net bytes**

| Case | Before | Opt | Gamlastan | Opt vs before | Opt vs Gamlastan |
| --- | ---: | ---: | ---: | ---: | ---: |
| `receive/post-unsigned` | 144 / 11,256 / 5,462 | 48 / 6,851 / 3,695 | 24 / 3,865 / 3,468 | -66.7% / -39.1% / -32.4% | +100.0% / +77.3% / +6.5% |
| `receive/redirect-unsigned` | 157 / 89,281 / 77,859 | 58 / 52,387 / 45,385 | 42 / 81,883 / 77,488 | -63.1% / -41.3% / -41.7% | +38.1% / -36.0% / -41.4% |
| `receive/post-signed` | 492 / 107,703 / 32,398 | 394 / 100,957 / 32,398 | 227 / 72,264 / 30,674 | -19.9% / -6.3% / 0% | +73.6% / +39.7% / +5.6% |
| `receive/redirect-signed` | 339 / 132,946 / 79,166 | 232 / 95,973 / 46,689 | 100 / 91,247 / 77,478 | -31.6% / -27.8% / -41.0% | +132.0% / +5.2% / -39.7% |

**Time across rounds**

| Case | Before (µs) | Opt (µs) | Gamlastan (µs) | Paired Δ vs before |
| --- | ---: | ---: | ---: | ---: |
| `receive/post-unsigned` | 5.763 to 6.922 | 3.500 to 4.057 | 1.747 to 1.793 | -49.4% to -29.6% |
| `receive/redirect-unsigned` | 11.974 to 12.869 | 7.989 to 9.817 | 6.316 to 7.219 | -37.9% to -18.0% |
| `receive/post-signed` | 74.363 to 85.611 | 72.824 to 84.413 | 50.245 to 55.124 | -7.6% to -0.7% |
| `receive/redirect-signed` | 67.307 to 74.625 | 62.637 to 71.734 | 38.109 to 44.531 | -8.7% to -2.6% |

## Historical results

The [published times](RESULTS.md) and [memory measurements](MEMORY.md)
used saml-rs `622da310e` and Gamlastan 0.12.0. They predate the changes to
[XML parsing](XML.md) and [SSO acceptance](SSO.md). They are separate
from the new samples and do not enter the percentage changes above.

| Case | Library | µs | Operations/s | Allocations | Cumulative bytes | Peak net bytes |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| POST unsigned | saml-rs | 10.733 | 93,171 | 324 | 17,487 | 9,199 |
| POST unsigned | Gamlastan | 1.678 | 595,948 | 24 | 3,865 | 3,468 |
| Redirect unsigned | saml-rs | 15.608 | 64,070 | 336 | 95,231 | 77,868 |
| Redirect unsigned | Gamlastan | 6.425 | 155,642 | 42 | 81,869 | 77,474 |

## Cost by stage

Each entry gives **nanoseconds / allocations / cumulative bytes / peak
net bytes**. These measurements overlap. For example, `post-decode`
includes Base64, and parameter preparation includes the initial copy.
The XML profile check starts with an existing tree. Extraction starts
with a tree and selectors. The repeated cases add 17 or 500 short
`AuthnContextClassRef` values. Conversion starts with extracted data.
`convert-address` omits request content when reading addressing fields.

| Operation | Before | Opt | Time Δ |
| --- | ---: | ---: | ---: |
| `post-copy` | 64 / 3 / 715 / 715 | 67 / 3 / 715 / 715 | +4.0% |
| `post-relay` | 1.8 / 0 / 0 / 0 | 1.8 / 0 / 0 / 0 | -0.9% |
| `post-params` | 72 / 3 / 715 / 715 | 73 / 3 / 715 / 715 | +1.8% |
| `redirect-copy` | 20 / 1 / 438 / 438 | 23 / 1 / 438 / 438 | +12.9% |
| `redirect-relay` | 469 / 4 / 672 / 650 | 278 / 2 / 650 / 650 | -40.7% |
| `redirect-params` | 525 / 7 / 1,313 / 1,291 | 366 / 5 / 1,291 / 1,291 | -30.2% |
| `inflate` | 4,073 / 4 / 76,940 / 76,940 | 4,260 / 4 / 44,464 / 44,464 | +4.6% |
| `base64` | 145 / 1 / 492 / 492 | 145 / 1 / 492 / 492 | -0.6% |
| `post-decode` | 322 / 3 / 542 / 542 | 327 / 3 / 542 / 542 | +1.4% |
| `dom` | 1,798 / 26 / 3,825 / 3,155 | 1,795 / 26 / 3,825 / 3,155 | -0.1% |
| `profile` | 64 / 2 / 24 / 24 | 65 / 2 / 24 / 24 | +1.6% |
| `selectors` | 26 / 1 / 1,368 / 1,368 | 0.2 / 0 / 0 / 0 | -99.1% |
| `extract` | 2,281 / 96 / 4,312 / 2,347 | 324 / 6 / 1,519 / 1,519 | -85.8% |
| `extract-signed` | 2,392 / 98 / 6,653 / 4,679 | 335 / 6 / 1,519 / 1,519 | -86.0% |
| `extract-repeated-17` | 2,929 / 121 / 6,870 / 4,569 | 558 / 8 / 3,295 / 3,295 | -80.9% |
| `extract-repeated-500` | 15,515 / 608 / 70,095 / 63,954 | 4,757 / 8 / 52,078 / 52,078 | -69.3% |
| `convert` | 695 / 8 / 226 / 180 | 712 / 8 / 226 / 180 | +2.5% |
| `convert-address` | 327 / 5 / 136 / 136 | 330 / 5 / 136 / 136 | +0.9% |
| `destinations` | 131 / 5 / 244 / 220 | 32 / 0 / 0 / 0 | -75.4% |
| `pending-selected` | 47 / 2 / 69 / 69 | 51 / 2 / 69 / 69 | +9.2% |
| `pending` | 60 / 3 / 91 / 91 | 67 / 3 / 91 / 91 | +12.2% |

The `pending-selected` case moves the selected ACS into the pending state,
as the [SP does when starting login](../src/api/sp.rs). It copies the
request ID and peer ID. The `pending` case also clones the ACS.
The first measurement rose from 47 to 51 ns with the same two
allocations and 69 bytes. The pending-state constructor did not change.
Destination selection measures a single matching SSO endpoint.
Neither the component measurements nor the login times include network
traffic, authentication of a user or an external replay store.

A 101-fold increase in unsigned POST throughput would leave 59.6 ns
for the entire call. Reading its bounded XML tree alone took
1,795 ns. Avoiding extraction entirely would still leave that read,
the protocol checks and conversion into owned request fields.

## Where the allocations came from

On an unsigned POST, extracting fields from the parsed XML accounted for
96 of the 144 allocations before this change. Six attribute names alone
accounted for 59. The extractor converted names such as
`AssertionConsumerServiceURL` to lookup keys on each request, built a
vector of selectors and collected matching nodes before reading them.

The extractor now borrows the lookup keys from its field definitions.
Selectors for requests and logout are constant slices. The response
selectors still refer to the assertion selected for this response. The
extractor visits matches in document order, holding the first result
directly until it needs an array. A single attribute still comes from
the first matching element that has it. Grouped attributes still produce
one object per element, including empty objects.

The signature verifier runs before field extraction. It receives the same
XML or signed Redirect bytes. The extractor no longer copies signature XML
into unused request and logout fields. It still captures the original XML
where a consumer needs it, including a requested subject.

On Redirect, [flate2 1.1.11](https://docs.rs/flate2/1.1.11/src/flate2/deflate/read.rs.html)
allocated 32 KiB to read a 292-byte compressed request. The decoder now
takes a buffer as long as its input, capped at 32 KiB. Changing
the read boundaries can change which error the caller sees. With an
oversized output followed by a corrupt block,
reading directly from the slice reported corruption first in 153 of 1,177
limit checks. The capped reader agreed with the original reader on all
1,177 and on 60,396 other comparisons of valid, truncated and malformed
streams and output limits.

## Alternatives and compatibility checks

An initial rewrite of the attribute-name conversion reduced unsigned
POST allocations from 144 to 91. Defining each key next to its XML name
cut that to 64 and removed conversion from this path. Constant selectors
saved another allocation and 1,368 bytes. Visiting matching nodes directly
brought the count to 59. These intermediate builds used the same request
as the primary comparison.

The extractor keeps short values inline using the XML tree's
`CompactString` representation. Public request fields still own their
data. We tried growing an array as matches arrived. With 257 class
references of 65 bytes each, this raised peak heap use during extraction
from 62,223 to 73,699 bytes. Collecting references to matching nodes
first took 6.17 µs and peaked at 59,395 bytes. Counting matches only
when a second node appears took 6.65 µs and peaked at 57,347 bytes,
down from the original 9.13 µs. We chose the extra walk for repeated
fields to allocate the result array once. These experiments used four
rounds of five batches each with a 7 ms calibration threshold.

The IdP now borrows the published locations for the binding. Repeated identical locations still select one endpoint.
Different locations still require the caller to identify the recipient.
The explicit choice still has to appear in the metadata.

The query reader matches plain parameter names in place and copies runs
of ordinary bytes between form escapes. It preserves encoded values for
signature verification. Combining the two Redirect reads would move
some errors ahead of metadata checks. Replacing the field lookup algorithm
did not give a consistent improvement.

In a separate form-decoder check, copying even empty runs more than
doubled the cost of 4,096 plus signs. Handling adjacent escapes directly
brought that case to 2.00 µs, compared with 2.10 µs before. The saved
request parameter took 173 ns instead of 318 ns. A synthetic mix of
malformed escapes and short runs still got slower, from 2.81 to 3.47 µs.
These are medians of eight batches in one round of the decoder alone.

The old and new readers agreed on raw bytes and parameter matches for
138,053 form inputs. A separate comparison ran 1,412 input and policy
combinations through the public saml-rs APIs on both revisions. It
compared the typed results, errors, repeated calls, issuer lookup and
replay cache operations. In 24 cases the receiver authenticated the request
and rejected the second call as a replay. The driver checked the key and
the [expiry deadline](../docs/conformance/metadata-and-replay.md) on each
attempt, including the separate issuer lookup. The output matched byte
for byte.

## Run conditions

These measurements use saml-rs 0.9.0, Gamlastan 0.12.0, Bergshamra 0.12.3
with RustCrypto, flate2 1.1.11 with miniz_oxide 0.9.1, and quick-xml 0.42.0.
Both saml-rs builds used the same [benchmark lockfile](Cargo.lock) and
default [benchmark features](Cargo.toml). The host was an Apple M5 Pro
with 18 cores and 48 GiB of memory running macOS 26.7.3 and rustc 1.99.1
on AArch64. We used release builds, the system allocator, one benchmark
thread and no network calls. We serialized runs with other local builds
and benchmarks and discarded rounds when sampled background load crossed
the load limits. We sampled before and after each round and about every
700 ms during the run. We rejected a round at 90% of one core for any other process,
340% for other processes together or 8% for recognized builds and
benchmarks. Short bursts can escape sampling on a shared host.

The primary measurements used the same four saved messages for all three
builds. The [login fixture](benches/sso/login.rs) generated the messages
once with its test keys, SP, IdP and ACS. POST carried a 491-byte unsigned
or 2,800-byte signed document in a single Base64 field. The unsigned
Redirect query was 438 bytes and the signed one was 888 bytes. The driver
checked the saved request IDs and the expected authentication outcome.
The driver used the fixture clock and a five-minute maximum request age.
saml-rs also allows five minutes of clock skew. Its replay deadline is
one microsecond after the last acceptable instant. The Gamlastan adapter
uses the five-minute age without the extra tolerance. All four saved
requests were fresh. The SP lookup cases resolve the issuer of the same
Redirect messages against a single configured SP.

saml-rs receives an owned POST field list and a raw Redirect query.
Gamlastan receives a borrowed Base64 field or the full URL. The driver
uses its secure XML parser, converts the request to an owned model,
verifies signatures and calls `process_authn_request`. It checks the
destination, issuer and expiry and writes replay state for authenticated
requests. Gamlastan selects the ACS during receipt. saml-rs selects it
when preparing the response. Matching bytes do not make the two
libraries' validation policies, limits or errors equivalent.

The [original adapters](README.md#what-each-row-measures) also ran as
controls. They generate messages independently, so lengths, IDs,
compression and signatures can differ between the libraries. The
Gamlastan adapter in this control writes replay state even on unsigned
requests. Login includes both roles, a Redirect request and a signed
POST response. The signed-request case signs the request too. Gamlastan
uses the wall clock for fresh requests. Its replay cache has a different
clock, and the fixture adjusts expiry for that cache. The
[comparison limits](README.md#comparison-limits) also apply to logout,
IdP lookup, replay and AttributeQuery. In particular, saml-rs still
validates assertion conditions on AttributeQuery.

We ran three short rounds of each case. We rotated the three builds so
each ran first, second and third once. Component measurements used only
the two saml-rs builds. Each round used the median time per operation
from seven batches, after doubling the number of iterations until a
warmup batch took at least 4 ms. Dropping the result counts toward time.
For saml-rs AttributeQuery,
each of eight batches accumulated at least 24 ms of finish calls with
setup and result drop outside the timer. The SP pending-state measurement
moved a preselected ACS into the constructor and timed seven batches of
245,760 calls. The reported times are medians across rounds. Ranges are
the smallest and largest round medians. They do not estimate the latency
of individual requests. Three rounds cannot reliably distinguish small
changes from noise on a shared machine.

Three separate passes used allocation-counter 0.8.1 around five single
calls each after warmup. The tables give the median of the 15 calls.
Cumulative bytes count all allocations during the call. The peak is the
largest net increase in live heap bytes on the measured thread. The
result stays live until after counting. Prebuilt fixtures, stack space,
allocator overhead and process RSS fall outside the counter.

## Repeating the controls

Use the same host and compiler for both revisions. From the
`benchmarks` directory of each revision, run the time and allocation
checks separately on an idle machine.

```sh
cargo bench --locked --bench sso -- 'receive/|login/' --noplot
cargo bench --locked --bench sso --features allocations -- --test
```

These commands run the original adapters. Criterion chooses its own
sample counts. The fixed-input and component tables used separate local
drivers with the sampling procedure above.
