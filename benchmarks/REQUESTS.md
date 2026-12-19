# Receiving an AuthnRequest

This study covers the revisions [listed below](#same-request-on-all-three-builds).
The [current reader](../src/model/authn.rs) builds the request directly
from the checked XML tree. The field map and its timings below refer to
the earlier implementation.

On the same unsigned POST request, the identity provider (IdP) went
from **5.652 to 3.431 µs** per request. Throughput rose from
176,920 to 291,487 requests/s (+64.8%). Allocations fell from
143 to 48.

Unsigned Redirect went from **10.938 to 7.928 µs** (+38.0% requests/s)
and from 156 to 58 allocations. Peak net heap use for Redirect fell
from 77,863 to 45,387 bytes.

Gamlastan handled more unsigned requests in all six rounds. Compared
with Gamlastan, Opt handled 47.9% fewer POST requests per second
(44.1% to 49.4% fewer across rounds) and 16.3% fewer Redirect requests
(12.6% to 17.6% fewer). The largest gap between individual stages
came from [building the XML tree](#what-still-separates-the-two-readers).
For signed requests, Opt handled 4.3% more POST requests and 5.6% fewer
Redirect requests per second than Gamlastan.

**Complete login.** Median time changed by −0.1% with an unsigned
request and −0.9% with a signed request. Both paired ranges crossed
zero. Producing a signed POST request alone took about 1 ms. These
measurements do not establish a speedup for the full exchange.

**Regressions.** Of the 56 cases below, only the isolated Base64 decoder
took longer in every round. Its median rose from 138.5 to 145.5 ns
(+5.0%, paired range +3.3% to +6.7%). The decoder did not change.
For invalid POST Base64, bad POST signatures and both POST creation
cases, the increases were below 1% and varied in direction. The first
study found a 9.4% slowdown when rejecting a response with a damaged
signature. The repeat measured −0.1% (−2.7% to +4.5%). Across these
56 cases, median allocation counts never rose. Unsigned Redirect creation
allocated 15 more bytes and the peak for RSA login rose by one byte.
Both operations generate fresh inputs.

[Receipt](#same-request-on-all-three-builds) · [Login](#login-and-request-creation) ·
[Rejections](#invalid-inputs-and-replay) · [Stages](#cost-by-stage) ·
[Run conditions](#run-conditions) · [Default benchmark](#default-rust-benchmark)

## Same request on all three builds

Before is saml-rs `286ec2527` and Opt is `26d6b4611`. Both include the
new metadata reader and the verification changes that reuse parsed
keys. Gamlastan is 0.12.0. ACS means assertion consumer service.
The two rightmost columns in the time and heap tables give percentage
changes from each reference to Opt in the same order as the values.
Negative time and positive throughput changes both mean faster processing.
We computed rates and changes before rounding. Paired changes compare
times within each round. The ranges show variation across rounds.

The `copy-control` row repeats unsigned POST. The Gamlastan adapter
clones the same one-field list as saml-rs before decoding the value.

**Time in µs / operations per second**

| Case | Before | Opt | Gamlastan | Opt vs before | Opt vs Gamlastan |
| --- | ---: | ---: | ---: | ---: | ---: |
| `post-unsigned` | 5.652 / 176,920 | 3.431 / 291,487 | 1.787 / 559,547 | -39.3% / +64.8% | +92.0% / -47.9% |
| `redirect-unsigned` | 10.938 / 91,428 | 7.928 / 126,138 | 6.639 / 150,634 | -27.5% / +38.0% | +19.4% / -16.3% |
| `post-signed` | 51.233 / 19,519 | 48.787 / 20,497 | 50.882 / 19,653 | -4.8% / +5.0% | -4.1% / +4.3% |
| `redirect-signed` | 43.735 / 22,865 | 40.292 / 24,819 | 38.045 / 26,285 | -7.9% / +8.5% | +5.9% / -5.6% |
| `sp-lookup-unsigned` | 10.924 / 91,544 | 7.933 / 126,063 | 6.589 / 151,758 | -27.4% / +37.7% | +20.4% / -16.9% |
| `sp-lookup-signed` | 43.750 / 22,857 | 40.543 / 24,665 | 37.828 / 26,436 | -7.3% / +7.9% | +7.2% / -6.7% |
| `copy-control` | 5.674 / 176,244 | 3.408 / 293,394 | 1.860 / 537,640 | -39.9% / +66.5% | +83.2% / -45.4% |

**Allocations / cumulative bytes / peak net bytes**

| Case | Before | Opt | Gamlastan | Opt vs before | Opt vs Gamlastan |
| --- | ---: | ---: | ---: | ---: | ---: |
| `post-unsigned` | 143 / 11,232 / 5,462 | 48 / 6,651 / 3,695 | 21 / 3,772 / 3,636 | -66.4% / -40.8% / -32.4% | +128.6% / +76.3% / +1.6% |
| `redirect-unsigned` | 156 / 89,281 / 77,863 | 58 / 52,209 / 45,387 | 39 / 81,914 / 77,660 | -62.8% / -41.5% / -41.7% | +48.7% / -36.3% / -41.6% |
| `post-signed` | 366 / 77,696 / 29,669 | 269 / 70,774 / 29,669 | 227 / 72,670 / 30,998 | -26.5% / -8.9% / 0% | +18.5% / -2.6% / -4.3% |
| `redirect-signed` | 235 / 103,832 / 79,197 | 129 / 66,703 / 46,724 | 100 / 91,643 / 77,672 | -45.1% / -35.8% / -41.0% | +29.0% / -27.2% / -39.8% |
| `sp-lookup-unsigned` | 157 / 89,308 / 77,863 | 59 / 52,236 / 45,387 | 39 / 81,914 / 77,660 | -62.4% / -41.5% / -41.7% | +51.3% / -36.2% / -41.6% |
| `sp-lookup-signed` | 236 / 103,859 / 79,197 | 130 / 66,730 / 46,724 | 100 / 91,643 / 77,672 | -44.9% / -35.7% / -41.0% | +30.0% / -27.2% / -39.8% |
| `copy-control` | 143 / 11,232 / 5,462 | 48 / 6,651 / 3,695 | 24 / 4,487 / 4,351 | -66.4% / -40.8% / -32.4% | +100.0% / +48.2% / -15.1% |

**Time across rounds**

| Case | Before (µs) | Opt (µs) | Gamlastan (µs) | Paired Δ vs before |
| --- | ---: | ---: | ---: | ---: |
| `post-unsigned` | 5.282 to 5.856 | 3.297 to 3.503 | 1.734 to 1.909 | -41.7% to -37.6% |
| `redirect-unsigned` | 9.974 to 11.099 | 7.446 to 8.071 | 6.163 to 6.682 | -30.7% to -25.3% |
| `post-signed` | 49.580 to 52.001 | 47.238 to 49.858 | 49.396 to 51.441 | -5.2% to -3.6% |
| `redirect-signed` | 42.151 to 44.188 | 38.896 to 40.860 | 36.692 to 38.360 | -8.0% to -6.8% |
| `sp-lookup-unsigned` | 10.089 to 11.168 | 7.487 to 8.145 | 6.126 to 6.741 | -28.7% to -25.4% |
| `sp-lookup-signed` | 42.161 to 44.308 | 38.830 to 42.831 | 36.614 to 38.852 | -8.0% to -2.2% |
| `copy-control` | 5.246 to 5.819 | 3.288 to 3.463 | 1.818 to 1.922 | -41.4% to -37.3% |

## What still separates the two readers

Copying the form list is a small part of the gap. Adding that copy
to Gamlastan raised its allocation count from 21 to 24. Opt still
handled 45.4% fewer POST requests per second in that control.
On Redirect, Opt reached decoded UTF-8 sooner than Gamlastan but
finished request processing later.

The largest isolated difference was reading the same XML document.
The [qualified reader](../src/xml/dom/reader.rs) took 1.608 µs and
26 allocations in Opt, compared with 0.465 µs and five allocations
in Gamlastan. The two saml-rs builds had the same allocation count
in this step. Neither build changed the reader.

Building an owned request from an existing tree took 1.027 µs with Opt
and 0.339 µs with Gamlastan. The changes reduced field extraction from
2,307 to 298 ns and from 96 to six allocations. Converting the extracted
fields into the public request still took 698 ns and eight allocations.
Only four of 18 request selectors match an element in this document.
There is no subject, scoping or requested authentication context. The
[extractor](../src/xml/extract.rs) stores the 14 absent fields as null
entries. The [lookup](../src/util.rs) splits each field path and
searches the entries by name.

The measurements support profiling storage for small XML trees and
testing a single read of the typed fields from the checked tree.
Any such change must retain the original source spans, validation order
and ownership of the public request.

**Time in µs / operations per second**

| Case | Before | Opt | Gamlastan | Opt vs before | Opt vs Gamlastan |
| --- | ---: | ---: | ---: | ---: | ---: |
| `wire-post` | 0.407 / 2,457,116 | 0.396 / 2,522,977 | 0.323 / 3,099,087 | -2.6% / +2.7% | +22.8% / -18.6% |
| `wire-redirect` | 5.352 / 186,843 | 4.606 / 217,128 | 5.057 / 197,753 | -13.9% / +16.2% | -8.9% / +9.8% |
| `tree` | 1.598 / 625,706 | 1.608 / 622,018 | 0.465 / 2,152,456 | +0.6% / -0.6% | +246.0% / -71.1% |
| `typed` | 3.136 / 318,834 | 1.027 / 973,893 | 0.339 / 2,952,061 | -67.3% / +205.5% | +203.1% / -67.0% |
| `tree-typed` | 4.803 / 208,198 | 2.709 / 369,143 | 0.833 / 1,201,089 | -43.6% / +77.3% | +225.4% / -69.3% |

**Allocations / cumulative bytes / peak net bytes**

| Case | Before | Opt | Gamlastan | Opt vs before | Opt vs Gamlastan |
| --- | ---: | ---: | ---: | ---: | ---: |
| `wire-post` | 6 / 1,257 / 1,207 | 6 / 1,257 / 1,207 | 1 / 492 / 492 | 0% / 0% / 0% | +500.0% / +155.5% / +145.3% |
| `wire-redirect` | 18 / 79,269 / 77,863 | 14 / 46,749 / 45,387 | 19 / 78,633 / 77,660 | -22.2% / -41.0% / -41.7% | -26.3% / -40.5% / -41.6% |
| `tree` | 26 / 3,825 / 3,155 | 26 / 3,825 / 3,155 | 5 / 1,488 / 1,488 | 0% / 0% / 0% | +420.0% / +157.1% / +112.0% |
| `typed` | 105 / 5,906 / 3,895 | 14 / 1,545 / 1,499 | 5 / 160 / 160 | -86.7% / -73.8% / -61.5% | +180.0% / +865.6% / +836.9% |
| `tree-typed` | 131 / 9,731 / 5,150 | 40 / 5,370 / 3,155 | 10 / 1,648 / 1,648 | -69.5% / -44.8% / -38.7% | +300.0% / +225.8% / +91.4% |

**Time across rounds**

| Case | Before (µs) | Opt (µs) | Gamlastan (µs) | Paired Δ vs before |
| --- | ---: | ---: | ---: | ---: |
| `wire-post` | 0.395 to 0.424 | 0.391 to 0.400 | 0.316 to 0.442 | -6.5% to +0.5% |
| `wire-redirect` | 4.975 to 5.432 | 4.320 to 4.723 | 4.749 to 5.177 | -14.6% to -12.1% |
| `tree` | 1.514 to 1.605 | 1.544 to 1.626 | 0.456 to 0.471 | -0.8% to +2.6% |
| `typed` | 2.943 to 3.190 | 0.971 to 1.083 | 0.326 to 0.350 | -67.7% to -66.1% |
| `tree-typed` | 4.460 to 4.904 | 2.566 to 2.753 | 0.792 to 0.839 | -44.2% to -42.0% |

The `wire` rows stop at decoded UTF-8. saml-rs includes form or query
preparation and relay-state handling. Gamlastan takes the borrowed POST
field or the full Redirect URL. The XML rows start from the saved
491-byte unsigned POST, independent of the binding.

- `tree` builds and drops a document with
  [saml-rs](../src/xml/dom/reader.rs) or Gamlastan's `parse_secure`.
- `typed` starts with that tree already built. saml-rs selects the
  [request fields](https://github.com/salasebas/saml-rs/blob/26d6b4611/src/xml/fields.rs), constructs an
  [AuthnRequest](../src/model/authn.rs) and drops the intermediate
  field map. Gamlastan parses an `AuthnRequestRef` and calls
  `to_owned`. Both adapters check the resulting ID before timing.
- `tree-typed` does both steps together. It omits binding handling and
  the rest of the [IdP path](../src/api/idp.rs), including the separate
  profile, signature, metadata and replay checks. The readers produce
  different representations and enforce different validation rules.
  The rows overlap. Their times cannot be added or used to predict a
  speedup from removing any one step.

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
| `login/rsa` | 1,179.075 / 848 | 1,178.057 / 849 | 1,138.711 / 878 | -0.1% / +0.1% | +3.5% / -3.3% |
| `login/signed-request` | 2,270.365 / 440 | 2,250.630 / 444 | 2,183.505 / 458 | -0.9% / +0.9% | +3.1% / -3.0% |
| `request/post-unsigned` | 2.470 / 404,836 | 2.472 / 404,462 | 0.875 / 1,143,239 | +0.1% / -0.1% | +182.7% / -64.6% |
| `request/post-signed` | 1,049.112 / 953 | 1,050.583 / 952 | 1,039.938 / 962 | +0.1% / -0.1% | +1.0% / -1.0% |
| `redirect/unsigned` | 16.852 / 59,340 | 16.512 / 60,563 | 10.018 / 99,816 | -2.0% / +2.1% | +64.8% / -39.3% |
| `redirect/signed` | 1,043.203 / 959 | 1,036.018 / 965 | 1,026.169 / 974 | -0.7% / +0.7% | +1.0% / -1.0% |

**Allocations / cumulative bytes / peak net bytes**

| Case | Before | Opt | Gamlastan | Opt vs before | Opt vs Gamlastan |
| --- | ---: | ---: | ---: | ---: | ---: |
| `login/rsa` | 2,932 / 1,148,275 / 353,377 | 2,704 / 1,107,560 / 353,378 | 2,240 / 1,079,690 / 355,803 | -7.8% / -3.5% / <0.05% | +20.7% / +2.6% / -0.7% |
| `login/signed-request` | 4,613 / 1,571,677 / 353,378 | 4,376 / 1,530,880 / 353,378 | 3,893 / 1,496,654 / 355,803 | -5.1% / -2.6% / 0% | +12.4% / +2.3% / -0.7% |
| `request/post-unsigned` | 52 / 4,690 / 2,236 | 52 / 4,690 / 2,236 | 10 / 3,113 / 2,792 | 0% / 0% / 0% | +420.0% / +50.7% / -19.9% |
| `request/post-signed` | 1,892 / 522,234 / 24,204 | 1,892 / 522,234 / 24,204 | 1,799 / 506,693 / 28,185 | 0% / 0% / 0% | +5.2% / +3.1% / -14.1% |
| `redirect/unsigned` | 90 / 362,948 / 353,557 | 90 / 362,963 / 353,557 | 26 / 357,458 / 354,982 | 0% / <0.05% / 0% | +246.2% / +1.5% / -0.4% |
| `redirect/signed` | 1,691 / 771,726 / 353,557 | 1,691 / 771,661 / 353,556 | 1,621 / 765,197 / 354,982 | 0% / −<0.05% / −<0.05% | +4.3% / +0.8% / -0.4% |

**Time across rounds**

| Case | Before (µs) | Opt (µs) | Gamlastan (µs) | Paired Δ vs before |
| --- | ---: | ---: | ---: | ---: |
| `login/rsa` | 1,130.870 to 1,201.161 | 1,163.120 to 1,189.188 | 1,118.578 to 1,149.885 | -1.5% to +3.3% |
| `login/signed-request` | 2,168.427 to 2,484.656 | 2,227.083 to 2,272.604 | 2,141.823 to 2,229.094 | -10.1% to +2.7% |
| `request/post-unsigned` | 2.286 to 2.494 | 2.349 to 2.505 | 0.817 to 0.893 | -3.1% to +8.5% |
| `request/post-signed` | 1,008.037 to 1,057.885 | 1,035.708 to 1,058.630 | 1,028.714 to 1,070.370 | -0.4% to +3.3% |
| `redirect/unsigned` | 15.699 to 17.031 | 15.668 to 16.833 | 9.642 to 10.072 | -3.6% to -0.2% |
| `redirect/signed` | 1,004.932 to 1,056.875 | 1,006.031 to 1,056.849 | 1,024.156 to 1,037.917 | -1.9% to +0.9% |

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
| `post-bad-base64` | 0.119 / 8,398,171 | 0.119 / 8,370,995 | 0.018 / 54,353,831 | +0.3% / -0.3% | +549.3% / -84.6% |
| `post-bad-xml` | 0.447 / 2,237,774 | 0.426 / 2,349,339 | 0.100 / 10,016,328 | -4.7% / +5.0% | +326.3% / -76.5% |
| `redirect-bad-base64` | 0.352 / 2,837,845 | 0.278 / 3,595,668 | 0.401 / 2,491,453 | -21.1% / +26.7% | -30.7% / +44.3% |
| `redirect-duplicate` | 0.452 / 2,212,634 | 0.325 / 3,073,423 | 0.260 / 3,847,308 | -28.0% / +38.9% | +25.2% / -20.1% |
| `post-bad-signature` | 12.956 / 77,187 | 13.058 / 76,580 | 12.425 / 80,482 | +0.8% / -0.8% | +5.1% / -4.8% |
| `redirect-bad-signature` | 43.518 / 22,979 | 41.758 / 23,947 | 37.828 / 26,435 | -4.0% / +4.2% | +10.4% / -9.4% |
| `redirect-replay` | 43.621 / 22,925 | 40.146 / 24,909 | 37.925 / 26,368 | -8.0% / +8.7% | +5.9% / -5.5% |

**Allocations / cumulative bytes / peak net bytes**

| Case | Before | Opt | Gamlastan | Opt vs before | Opt vs Gamlastan |
| --- | ---: | ---: | ---: | ---: | ---: |
| `post-bad-base64` | 5 / 79 / 76 | 5 / 79 / 76 | 1 / 3 / 3 | 0% / 0% / 0% | +400.0% / +2533.3% / +2433.3% |
| `post-bad-xml` | 15 / 1,030 / 975 | 15 / 1,030 / 975 | 3 / 811 / 811 | 0% / 0% / 0% | +400.0% / +27.0% / +20.2% |
| `redirect-bad-base64` | 13 / 729 / 441 | 9 / 685 / 441 | 16 / 977 / 139 | -30.8% / -6.0% / 0% | -43.8% / -29.9% / +217.3% |
| `redirect-duplicate` | 15 / 567 / 263 | 7 / 479 / 253 | 9 / 450 / 139 | -53.3% / -15.5% / -3.8% | -22.2% / +6.4% / +82.0% |
| `post-bad-signature` | 164 / 42,939 / 29,670 | 164 / 42,939 / 29,670 | 97 / 37,408 / 28,633 | 0% / 0% / 0% | +69.1% / +14.8% / +3.6% |
| `redirect-bad-signature` | 148 / 111,739 / 79,197 | 136 / 79,162 / 46,724 | 94 / 91,259 / 77,672 | -8.1% / -29.2% / -41.0% | +44.7% / -13.3% / -39.8% |
| `redirect-replay` | 230 / 102,895 / 79,197 | 124 / 65,766 / 46,724 | 97 / 91,366 / 77,672 | -46.1% / -36.1% / -41.0% | +27.8% / -28.0% / -39.8% |

**Time across rounds**

| Case | Before (µs) | Opt (µs) | Gamlastan (µs) | Paired Δ vs before |
| --- | ---: | ---: | ---: | ---: |
| `post-bad-base64` | 0.116 to 0.122 | 0.118 to 0.122 | 0.018 to 0.019 | -2.8% to +4.7% |
| `post-bad-xml` | 0.429 to 0.456 | 0.417 to 0.436 | 0.099 to 0.102 | -7.6% to +1.5% |
| `redirect-bad-base64` | 0.330 to 0.356 | 0.272 to 0.286 | 0.399 to 0.413 | -23.7% to -17.3% |
| `redirect-duplicate` | 0.439 to 0.464 | 0.312 to 0.335 | 0.254 to 0.270 | -31.1% to -25.8% |
| `post-bad-signature` | 12.563 to 13.161 | 12.715 to 13.135 | 11.970 to 13.095 | -0.4% to +4.0% |
| `redirect-bad-signature` | 41.819 to 44.346 | 40.852 to 42.871 | 37.203 to 39.105 | -7.9% to -1.4% |
| `redirect-replay` | 43.056 to 44.082 | 38.936 to 40.912 | 37.257 to 38.294 | -10.7% to -6.6% |

## Other users of shared code

These cases use the repository's existing adapters. They show the cost of
complete operations, including work outside request receipt. For example,
`post/resolve-idp` selects an IdP at the SP while accepting a response.
It does not measure the SP lookup at the IdP in the first table.

**Time in µs / operations per second**

| Case | Before | Opt | Gamlastan | Opt vs before | Opt vs Gamlastan |
| --- | ---: | ---: | ---: | ---: | ---: |
| `logout/post` | 2,333.604 / 429 | 2,266.813 / 441 | 2,210.031 / 452 | -2.9% / +2.9% | +2.6% / -2.5% |
| `logout/redirect` | 2,250.062 / 444 | 2,214.568 / 452 | 2,166.667 / 462 | -1.6% / +1.6% | +2.2% / -2.2% |
| `attribute-query/finish` | 13.525 / 73,938 | 13.455 / 74,322 | 3.446 / 290,232 | -0.5% / +0.5% | +290.5% / -74.4% |
| `post/resolve-idp` | 68.595 / 14,578 | 64.415 / 15,524 | 63.117 / 15,844 | -6.1% / +6.5% | +2.1% / -2.0% |
| `reject/replay` | 67.908 / 14,726 | 64.333 / 15,544 | 55.390 / 18,054 | -5.3% / +5.6% | +16.1% / -13.9% |
| `reject/signature` | 64.760 / 15,442 | 64.697 / 15,457 | 52.972 / 18,878 | -0.1% / +0.1% | +22.1% / -18.1% |

**Allocations / cumulative bytes / peak net bytes**

| Case | Before | Opt | Gamlastan | Opt vs before | Opt vs Gamlastan |
| --- | ---: | ---: | ---: | ---: | ---: |
| `logout/post` | 4,885 / 1,265,481 / 42,770 | 4,787 / 1,257,696 / 40,177 | 4,044 / 1,158,964 / 37,157 | -2.0% / -0.6% / -6.1% | +18.4% / +8.5% / +8.1% |
| `logout/redirect` | 3,910 / 1,755,099 / 355,688 | 3,789 / 1,686,258 / 355,377 | 3,440 / 1,713,234 / 357,261 | -3.1% / -3.9% / -0.1% | +10.1% / -1.6% / -0.5% |
| `attribute-query/finish` | 189 / 22,277 / 6,123 | 189 / 22,277 / 6,123 | 40 / 7,825 / 5,032 | 0% / 0% / 0% | +372.5% / +184.7% / +21.7% |
| `post/resolve-idp` | 579 / 106,063 / 44,021 | 429 / 101,676 / 44,021 | 300 / 97,324 / 49,529 | -25.9% / -4.1% / 0% | +43.0% / +4.5% / -11.1% |
| `reject/replay` | 571 / 105,013 / 44,021 | 421 / 100,626 / 44,021 | 270 / 80,570 / 34,076 | -26.3% / -4.2% / 0% | +55.9% / +24.9% / +29.2% |
| `reject/signature` | 377 / 117,928 / 44,021 | 377 / 117,928 / 44,021 | 215 / 71,453 / 34,076 | 0% / 0% / 0% | +75.3% / +65.0% / +29.2% |

**Time across rounds**

| Case | Before (µs) | Opt (µs) | Gamlastan (µs) | Paired Δ vs before |
| --- | ---: | ---: | ---: | ---: |
| `logout/post` | 2,281.823 to 2,599.521 | 2,210.271 to 2,398.365 | 2,174.240 to 2,325.479 | -13.0% to +0.3% |
| `logout/redirect` | 2,186.281 to 2,324.417 | 2,162.573 to 2,258.708 | 2,148.906 to 2,493.146 | -5.0% to +3.3% |
| `attribute-query/finish` | 13.311 to 13.767 | 13.204 to 14.623 | 3.385 to 3.511 | -0.9% to +6.2% |
| `post/resolve-idp` | 67.101 to 69.605 | 62.436 to 65.790 | 61.347 to 67.062 | -9.2% to -5.0% |
| `reject/replay` | 67.060 to 69.679 | 61.180 to 64.924 | 53.588 to 58.171 | -10.6% to -4.1% |
| `reject/signature` | 62.504 to 66.725 | 63.480 to 65.295 | 52.183 to 57.065 | -2.7% to +4.5% |

## Control with independently generated requests

The adapters from the [original comparison](README.md) generate their
own requests. Gamlastan records unsigned IDs in this control. Compare
these results with the historical rows below or use the fixed-input
rows above to compare identical messages. Both fixed-input adapters
record only authenticated requests.

**Time in µs / operations per second**

| Case | Before | Opt | Gamlastan | Opt vs before | Opt vs Gamlastan |
| --- | ---: | ---: | ---: | ---: | ---: |
| `receive/post-unsigned` | 5.596 / 178,708 | 3.390 / 294,964 | 1.870 / 534,874 | -39.4% / +65.1% | +81.3% / -44.9% |
| `receive/redirect-unsigned` | 10.866 / 92,029 | 7.969 / 125,491 | 6.580 / 151,980 | -26.7% / +36.4% | +21.1% / -17.4% |
| `receive/post-signed` | 51.647 / 19,362 | 49.288 / 20,289 | 51.676 / 19,351 | -4.6% / +4.8% | -4.6% / +4.8% |
| `receive/redirect-signed` | 43.849 / 22,806 | 40.619 / 24,619 | 37.986 / 26,325 | -7.4% / +8.0% | +6.9% / -6.5% |

**Allocations / cumulative bytes / peak net bytes**

| Case | Before | Opt | Gamlastan | Opt vs before | Opt vs Gamlastan |
| --- | ---: | ---: | ---: | ---: | ---: |
| `receive/post-unsigned` | 143 / 11,232 / 5,462 | 48 / 6,651 / 3,695 | 24 / 3,865 / 3,468 | -66.4% / -40.8% / -32.4% | +100.0% / +72.1% / +6.5% |
| `receive/redirect-unsigned` | 156 / 89,251 / 77,857 | 58 / 52,193 / 45,387 | 42 / 81,889 / 77,494 | -62.8% / -41.5% / -41.7% | +38.1% / -36.3% / -41.4% |
| `receive/post-signed` | 366 / 77,696 / 29,669 | 269 / 70,774 / 29,669 | 227 / 72,264 / 30,674 | -26.5% / -8.9% / 0% | +18.5% / -2.1% / -3.3% |
| `receive/redirect-signed` | 235 / 103,690 / 79,143 | 129 / 66,651 / 46,701 | 100 / 91,255 / 77,480 | -45.1% / -35.7% / -41.0% | +29.0% / -27.0% / -39.7% |

**Time across rounds**

| Case | Before (µs) | Opt (µs) | Gamlastan (µs) | Paired Δ vs before |
| --- | ---: | ---: | ---: | ---: |
| `receive/post-unsigned` | 5.451 to 6.121 | 3.276 to 3.407 | 1.749 to 1.884 | -45.8% to -38.4% |
| `receive/redirect-unsigned` | 10.734 to 11.778 | 7.377 to 8.090 | 6.503 to 6.677 | -37.4% to -24.9% |
| `receive/post-signed` | 51.141 to 52.937 | 46.905 to 50.252 | 50.242 to 53.258 | -11.4% to -1.7% |
| `receive/redirect-signed` | 43.055 to 44.646 | 38.966 to 41.409 | 37.505 to 39.025 | -12.7% to -3.8% |

## Historical results

The first fixed-input comparison ran three short rounds with saml-rs
`6c3ed96d6`, Opt `11632b396` and Gamlastan 0.12.0. The following
rates are historical, in operations per second. Each build received the
same saved requests that we used in the new comparison.

| Case | Before | Opt | Gamlastan | Opt vs Gamlastan |
| --- | ---: | ---: | ---: | ---: |
| POST unsigned | 166,172 | 245,925 | 492,096 | −50.0% |
| Redirect unsigned | 89,909 | 104,589 | 138,873 | −24.7% |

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
| `post-copy` | 61 / 3 / 715 / 715 | 60 / 3 / 715 / 715 | -0.9% |
| `post-relay` | 1.8 / 0 / 0 / 0 | 1.8 / 0 / 0 / 0 | +0.1% |
| `post-params` | 70 / 3 / 715 / 715 | 68 / 3 / 715 / 715 | -3.5% |
| `redirect-copy` | 20 / 1 / 438 / 438 | 20 / 1 / 438 / 438 | -0.7% |
| `redirect-relay` | 454 / 4 / 672 / 650 | 276 / 2 / 650 / 650 | -39.3% |
| `redirect-params` | 520 / 7 / 1,313 / 1,291 | 344 / 5 / 1,291 / 1,291 | -33.9% |
| `inflate` | 4,060 / 4 / 76,940 / 76,940 | 3,634 / 4 / 44,464 / 44,464 | -10.5% |
| `base64` | 138 / 1 / 492 / 492 | 145 / 1 / 492 / 492 | +5.0% |
| `post-decode` | 309 / 3 / 542 / 542 | 312 / 3 / 542 / 542 | +1.0% |
| `dom` | 1,583 / 26 / 3,825 / 3,155 | 1,589 / 26 / 3,825 / 3,155 | +0.4% |
| `profile` | 64 / 2 / 24 / 24 | 63 / 2 / 24 / 24 | -2.3% |
| `selectors` | 26 / 1 / 1,368 / 1,368 | 0.2 / 0 / 0 / 0 | -99.1% |
| `extract` | 2,307 / 96 / 4,312 / 2,347 | 298 / 6 / 1,319 / 1,319 | -87.1% |
| `extract-signed` | 2,381 / 98 / 6,653 / 4,679 | 314 / 6 / 1,319 / 1,319 | -86.8% |
| `extract-repeated-17` | 2,904 / 121 / 6,870 / 4,569 | 553 / 8 / 3,095 / 3,095 | -80.9% |
| `extract-repeated-500` | 14,935 / 608 / 70,095 / 63,954 | 4,961 / 8 / 51,878 / 51,878 | -66.8% |
| `convert` | 695 / 8 / 226 / 180 | 698 / 8 / 226 / 180 | +0.4% |
| `convert-address` | 322 / 5 / 136 / 136 | 322 / 5 / 136 / 136 | −<0.05% |
| `destinations` | 87 / 4 / 220 / 196 | 9.7 / 0 / 0 / 0 | -88.8% |
| `pending-selected` | 46 / 2 / 69 / 69 | 46 / 2 / 69 / 69 | +0.3% |
| `pending` | 58 / 3 / 91 / 91 | 57 / 3 / 91 / 91 | -2.3% |

The `pending-selected` case moves the selected ACS into the pending state,
as the [SP does when starting login](../src/api/sp.rs). It copies the
request ID and peer ID. The `pending` case also clones the ACS.
The pending-state constructor did not change.
Destination selection measures a single matching SSO endpoint.
Neither the component measurements nor the login times include network
traffic, authentication of a user or an external replay store.

A 101-fold increase in unsigned POST throughput would leave 56.0 ns
for the entire call. Reading its bounded XML tree alone took
1,589 ns. Avoiding extraction entirely would still leave that read,
the protocol checks and conversion into owned request fields.

## Where the allocations came from

In the first study, extracting fields from the parsed XML accounted for
96 of 144 unsigned POST allocations. Converting six attribute names alone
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

## Alternatives in the first study

We measured the prototypes below against the previous base
(`6c3ed96d6`). They explain the implementation choices. None of these
samples contributes to the new measurements.

An initial rewrite of the attribute-name conversion reduced unsigned
POST allocations from 144 to 91. Defining each key next to its XML name
cut that to 64 and removed conversion from this path. Constant selectors
saved another allocation and 1,368 bytes. Visiting matching nodes directly
brought the count to 59. These intermediate builds used the same request
as the current comparison.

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

The IdP borrows the published locations for the binding. Repeated
identical locations still select one endpoint.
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

## Compatibility on the current revisions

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
Both builds used the same [benchmark lockfile](Cargo.lock) and
default [benchmark features](Cargo.toml). The host was an Apple M5 Pro
with 18 cores and 48 GiB of memory running macOS 26.7.3 and rustc 1.99.1
on AArch64. We used release builds, the system allocator, one benchmark
thread and no network calls. We serialized runs with other local builds
and benchmarks and discarded rounds when sampled background load crossed
the load limits. We sampled before and after each round and about every
450 ms during the run. We rejected a round at 90% of one core for any
other process, 340% for other processes together or 8% for recognized
builds and benchmarks. The fixed-input study and its controls kept 42 intervals and
discarded 15. Short bursts can escape sampling on a shared host.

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

We ran six rounds per case in the fixed-input study and its controls.
Each of the six possible build orders occurred once. For the saml-rs
components, each build ran first three times. Each round used the median
time per operation from seven batches. We doubled the iterations until a
warmup batch took at least 6 ms. Dropping the result counts toward time.
For saml-rs AttributeQuery,
each of eight batches accumulated at least 24 ms of finish calls with
setup and result drop outside the timer. The SP pending-state measurement
moved a preselected ACS into the constructor and timed seven batches of
245,760 calls. Times are medians of round medians. Ranges are
the smallest and largest round medians. They do not estimate the latency
of individual requests. Small changes can reflect noise on a shared machine.

Three separate passes used allocation-counter 0.8.1 around five single
calls each after warmup. The tables give the median of the 15 calls.
Cumulative bytes count all allocations during the call. The peak is the
largest net increase in live heap bytes on the measured thread. The
result stays live until after counting. Prebuilt fixtures, stack space,
allocator overhead and process RSS fall outside the counter.

## Default Rust benchmark

We ran every case in the [default Rust benchmark](run.py) separately
from the 56 cases above. The 150 operations include 70 public saml-rs
cases and 80 private components. Gamlastan has a counterpart for 69
of them. Both studies used the same locked dependencies, system
allocator and RustCrypto provider.

A local driver rotated the builds by group over three rounds.
Criterion used a 50 ms warmup, a 200 ms measurement target, 12 samples
and 1,000 resamples. For internal components, each saml-rs build used
the same saved response corpus. We took the median of seven batches
per round after calibrating to at least 50 ms. When a full internal
test exceeded the load threshold, we checked each operation from
calibration through its seventh batch. Only complete blocks below the
same thresholds contributed. The native heap counters measured three
calls, including the cost of dropping the result.

We took Gamlastan time and heap counts from the benchmark binary
built with the baseline. As a cross-check, we also ran the Gamlastan
heap counters with the Opt binary. At least one sample differed for
26 of its 69 cases. These adapters generate fresh inputs. We kept the
two sets of counts separate.

The original adapters confirmed both unsigned gaps in all three rounds.
Opt processed 46.3% fewer POST requests per second than Gamlastan
(40.3% to 51.9% fewer across rounds) and 16.4% fewer Redirect requests
(8.7% to 20.9% fewer). The following results use newly generated
messages. They do not enter the six-round medians above.

Across the 150 operations, Opt took less time in all three rounds for
39 cases and more time in all three for 18. The direction varied or
tied in the remaining 93. In total, 71 median times rose. The three largest
consistent increases occurred while parsing XML.

| Operation | Before (µs) | Opt (µs) | Median time Δ | Paired time Δ |
| --- | ---: | ---: | ---: | ---: |
| `parse-qualified/groups-100` | 13.622 | 14.992 | +10.1% | +2.7% to +10.6% |
| `aggregate/minimal-1000/nested/parse` | 813.980 | 889.026 | +9.2% | +3.8% to +12.7% |
| `parse-qualified/groups-500` | 28.552 | 30.957 | +8.4% | +2.4% to +8.4% |

The [tree reader](../src/xml/dom/reader.rs), metadata parser and
heap figures for these cases were unchanged. Three short rounds do
not isolate the cause of these time increases. The median for
`post/render-html` also rose 9.1%, with changes from −1.1% to +18.1%.
The two login medians rose 3.9% and 3.7%. Their paired ranges crossed
zero here as well.

Four operations with freshly generated inputs had higher median heap
figures. For `issue/simple-sign`, Opt made four more allocations and
allocated 1,024 more bytes. Signed Redirect creation allocated 230 more
bytes. Peak live bytes rose by one in each of the two RSA logins.

We repeated those four operations in two more processes per build,
three calls per process, keeping the original three-call figures in the
tables. Over all nine calls, both versions made a median of 1,767
allocations and allocated 427,201 bytes for SimpleSign issuance. Both
logins had the same median peak in both builds. The signed Redirect
difference fell to 69 bytes, with overlapping ranges of 771,508 to
772,385 bytes before and 771,525 to 772,510 bytes in Opt.

**Time in µs / operations per second**

| Case | Before | Opt | Gamlastan | Opt vs before | Opt vs Gamlastan |
| --- | ---: | ---: | ---: | ---: | ---: |
| `receive/post-unsigned` | 5.439 / 183,842 | 3.372 / 296,594 | 1.810 / 552,491 | -38.0% / +61.3% | +86.3% / -46.3% |
| `receive/redirect-unsigned` | 10.602 / 94,318 | 7.895 / 126,660 | 6.601 / 151,494 | -25.5% / +34.3% | +19.6% / -16.4% |
| `receive/post-signed` | 50.562 / 19,778 | 49.466 / 20,216 | 51.383 / 19,462 | -2.2% / +2.2% | -3.7% / +3.9% |
| `receive/redirect-signed` | 44.056 / 22,698 | 40.381 / 24,764 | 37.928 / 26,366 | -8.3% / +9.1% | +6.5% / -6.1% |
| `login/rsa` | 1,144.482 / 874 | 1,188.983 / 841 | 1,159.487 / 862 | +3.9% / -3.7% | +2.5% / -2.5% |
| `login/signed-request` | 2,191.451 / 456 | 2,272.428 / 440 | 2,235.377 / 447 | +3.7% / -3.6% | +1.7% / -1.6% |
| `reject/signature` | 64.329 / 15,545 | 64.346 / 15,541 | 52.743 / 18,960 | <0.05% / −<0.05% | +22.0% / -18.0% |

**Allocations / cumulative bytes / peak net bytes**

| Case | Before | Opt | Gamlastan | Opt vs before | Opt vs Gamlastan |
| --- | ---: | ---: | ---: | ---: | ---: |
| `receive/post-unsigned` | 143 / 11,232 / 5,462 | 48 / 6,651 / 3,695 | 24 / 3,865 / 3,468 | -66.4% / -40.8% / -32.4% | +100.0% / +72.1% / +6.5% |
| `receive/redirect-unsigned` | 156 / 89,242 / 77,852 | 58 / 52,218 / 45,400 | 42 / 81,863 / 77,468 | -62.8% / -41.5% / -41.7% | +38.1% / -36.2% / -41.4% |
| `receive/post-signed` | 366 / 77,696 / 29,669 | 269 / 70,774 / 29,669 | 227 / 72,264 / 30,674 | -26.5% / -8.9% / 0% | +18.5% / -2.1% / -3.3% |
| `receive/redirect-signed` | 235 / 103,769 / 79,171 | 129 / 66,630 / 46,691 | 100 / 91,249 / 77,478 | -45.1% / -35.8% / -41.0% | +29.0% / -27.0% / -39.7% |
| `login/rsa` | 2,934 / 1,148,786 / 353,377 | 2,706 / 1,108,058 / 353,378 | 2,242 / 1,080,247 / 355,803 | -7.8% / -3.5% / <0.05% | +20.7% / +2.6% / -0.7% |
| `login/signed-request` | 4,612 / 1,571,201 / 353,377 | 4,375 / 1,530,303 / 353,378 | 3,895 / 1,497,035 / 355,803 | -5.1% / -2.6% / <0.05% | +12.3% / +2.2% / -0.7% |
| `reject/signature` | 377 / 117,928 / 44,021 | 377 / 117,928 / 44,021 | 215 / 71,453 / 34,076 | 0% / 0% / 0% | +75.3% / +65.0% / +29.2% |

**Time across rounds**

| Case | Before (µs) | Opt (µs) | Gamlastan (µs) | Paired Δ vs before |
| --- | ---: | ---: | ---: | ---: |
| `receive/post-unsigned` | 5.180 to 5.473 | 3.126 to 3.728 | 1.794 to 1.867 | -39.6% to -31.5% |
| `receive/redirect-unsigned` | 10.135 to 10.741 | 7.232 to 8.126 | 6.426 to 6.606 | -28.6% to -23.4% |
| `receive/post-signed` | 48.811 to 51.656 | 46.779 to 49.521 | 50.175 to 51.453 | -4.2% to -2.1% |
| `receive/redirect-signed` | 41.610 to 44.594 | 38.067 to 40.709 | 37.926 to 37.973 | -9.4% to -7.6% |
| `login/rsa` | 1,126.504 to 1,195.479 | 1,115.600 to 1,194.326 | 1,091.120 to 1,165.936 | -1.0% to +3.9% |
| `login/signed-request` | 2,129.252 to 2,303.876 | 2,136.432 to 2,276.121 | 2,113.855 to 2,245.257 | -1.4% to +3.9% |
| `reject/signature` | 60.219 to 64.898 | 59.896 to 64.695 | 49.411 to 55.045 | -0.5% to <0.05% |

## Repeating the controls

Use the same host and compiler for both revisions. From the
`benchmarks` directory of each revision, run the time and allocation
checks separately on an idle machine.

```sh
cargo bench --locked --bench sso -- 'receive/|login/' --noplot
cargo bench --locked --bench sso --features allocations -- --test
```

The first command uses the [benchmark harness](benches/sso/main.rs)
with a one-second warmup, a three-second measurement target and 40
samples. The second runs the allocation counters in test mode.

To run the complete default Rust benchmark with the shorter settings
used in this study, run `python3 benchmarks/run.py --quick --rounds 3`
from the repository root. That command runs Criterion three times and
the internal components once. For the results above we ran the internal
components three times on the same saved corpus, rotated build order
and measured the fixed inputs separately.
