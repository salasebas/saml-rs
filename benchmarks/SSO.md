# SSO response acceptance

On the same signed 500-group response, `finish/groups-500` went from
**2,470.30 to 956.20 µs** per operation. That gives **2.58× throughput** (405
to 1,046 operations/s, +158.3%). The 12 pairs ranged from 2.24× to 2.84×.
Time per operation fell 61.3%. Allocations fell from 20,074 to 6,889
(−65.7%). Cumulative bytes fell from 3,182,682 to 1,404,786 (−55.9%). Peak
net heap usage fell from 880,555 to 743,025 bytes (−15.6%). With the session
still live, the net heap increase was 78,480 bytes in both runs.

Reaching 11× would leave 224.57 µs for the whole operation. The signature
verification call alone took 299.09 µs on a freshly parsed document inside
`finish`. The bounded XML read also exceeded that budget on its own.

Across 36 public operations with identical inputs, all median times fell. Two
runs of a complete POST logout with fresh messages took 4.8% and 3.1% longer.
The [logout measurements](#logout-and-complete-exchanges) separate the cost
of signing new messages from accepting them.

[Time by stage](#where-the-time-went) · [Signature
costs](#signature-verification) · [Alternatives](#alternatives) · [Run
conditions](#run-conditions)

## What changed

The service provider (SP) builds one bounded tree for each version of the
response. The tree retains namespace names, normalized attributes and source
ranges. The issuer resolver can read that tree before the schema callback.
Validation checks the profile, status and assertion against the same bytes.
When decryption changes the message, the receiver checks and uses a new tree.

The signature verifier shares its separate provider document with the CBC and
encrypted-element checks on the same input. The verifier asks Uppsala for XML
signature elements by namespace URI and local name. This avoids building a
list of every descendant for each signature search.

The SP checks the cache requirement before building the session. It reads
typed attributes from the selected assertion. Replay takes only the IDs and
bearer deadlines from the other direct assertions. It stores the keys
together after the pending-request checks, before refusing a matching
outstanding logout. Neither tree survives in the returned session.

Login requests and logout messages reuse the bounded tree when the verified
range covers the entire input. If the signed range omits the XML prolog or
trailing comments, the reader still parses that range separately so offsets
refer to the right bytes. SimpleSign releases the encoded message after
checking for a single field and decoding it. The verifier still compares the
signed octets with the XML, RelayState and signature algorithm.

## End-to-end measurements

For the headline result we alternated just the 500-group case under one
exclusive lock. The median and range in µs were 2,470.30 (2,435.68–2,790.29)
on the base and 956.20 (869.23–1,183.50) after the change.

Two earlier 12-pair runs used the same inputs. Before extending the change to
other POST messages, the base took 2,330.55 µs and `bdfb9314f` took 861.47 µs
(2.71×). Before narrowing the signature search, we measured 2,577.20 and
927.14 µs (2.78×) on the base and `5c61ca8c6`, respectively. Absolute times
varied, so we compare each build with its paired baseline.

The following tables come from a separate run covering all the cases. Times
are medians in µs. Parentheses give the range of eight pass medians. Each
heap cell gives **allocation calls / cumulative bytes / peak net bytes** per
operation. The peak excludes the input already in memory. We use the median
of three calls per heap metric.

| Operation | Base µs | After µs | Throughput | Base heap | After heap |
| --- | ---: | ---: | ---: | ---: | ---: |
| `finish/rsa` | 182.08 (174.32–202.32) | 108.24 (100.06–129.94) | 1.68× | 1,957 / 269,124 / 59,462 | 844 / 150,818 / 55,190 |
| `finish/groups-100` | 642.36 (615.35–917.81) | 261.20 (247.93–301.49) | 2.46× | 5,644 / 871,969 / 230,384 | 2,076 / 409,961 / 204,504 |
| `finish/groups-500` | 2,506.10 (2,401.55–2,871.95) | 886.86 (851.75–1,129.45) | 2.83× | 20,074 / 3,182,682 / 880,555 | 6,889 / 1,404,786 / 743,025 |
| `finish/multiple` | 230.55 (220.37–284.19) | 120.13 (117.36–131.58) | 1.92× | 2,502 / 344,942 / 82,497 | 996 / 181,582 / 76,793 |
| `finish/two-signatures` | 264.19 (254.54–403.23) | 164.41 (156.71–177.84) | 1.61× | 2,413 / 385,370 / 80,160 | 1,120 / 230,723 / 73,332 |
| `finish/encrypted-assertion` | 1,570.33 (1,376.14–1,785.35) | 1,292.62 (1,227.38–1,437.15) | 1.21× | 5,164 / 1,002,712 / 98,771 | 3,166 / 781,275 / 82,148 |
| `finish/encrypted-name-id` | 1,628.18 (1,474.61–2,451.51) | 1,337.05 (1,253.60–1,461.82) | 1.22× | 5,994 / 1,055,842 / 91,002 | 3,287 / 744,502 / 79,280 |
| `finish/encrypted-attributes` | 4,015.22 (3,695.74–6,036.76) | 3,614.90 (3,440.61–3,821.45) | 1.11× | 9,769 / 2,095,794 / 134,984 | 7,008 / 1,739,506 / 113,076 |
| `finish/simple-sign` | 130.93 (127.35–160.33) | 81.76 (78.68–101.76) | 1.60× | 1,516 / 192,754 / 33,929 | 619 / 113,710 / 28,652 |
| `finish/ecdsa-p256` | 240.68 (221.40–264.87) | 158.46 (152.09–189.92) | 1.52× | 1,854 / 225,953 / 53,121 | 741 / 113,135 / 49,893 |
| `post/signatures-1` | 165.61 (159.76–188.66) | 102.23 (97.92–105.16) | 1.62× | 1,897 / 234,558 / 56,903 | 835 / 147,534 / 52,759 |
| `post/resolve-idp` | 181.59 (175.57–206.88) | 101.84 (98.59–110.89) | 1.78× | 2,121 / 262,352 / 56,928 | 836 / 147,559 / 52,759 |
| `post/signatures-2` | 240.62 (235.54–307.15) | 160.34 (154.59–187.68) | 1.50× | 2,334 / 338,335 / 77,060 | 1,108 / 226,708 / 70,384 |

`multiple` has two direct bearer assertions with distinct IDs under one
response signature. We copied the RSA assertion, changed its ID and signed
the response again. `two-signatures` covers the response and the assertion.
`post/` uses the existing SimpleSAMLphp captures. Each successful cached
operation starts with a fresh in-memory cache.

### Cache policy and rejection

The replay case repeats a successful login against its populated cache.
`no-cache` passes `ReplayPolicy::NoCache` to `finish_sso`. The bearer
HTTP-POST cases require replay storage and return `ReplayCacheRequired`. The
SimpleSign case succeeds without the cache. All rows include form field
copies and the validation that precedes each outcome.

| Operation | Base µs | After µs | Throughput | Base heap | After heap |
| --- | ---: | ---: | ---: | ---: | ---: |
| `no-cache/rsa` | 141.22 (135.91–204.00) | 99.03 (94.69–115.59) | 1.43× | 1,373 / 199,160 / 59,462 | 750 / 139,395 / 55,190 |
| `replay/rsa` | 195.21 (172.33–289.98) | 104.26 (99.24–118.85) | 1.87× | 1,950 / 268,105 / 59,462 | 837 / 149,799 / 55,190 |
| `no-cache/groups-100` | 432.13 (416.69–544.51) | 244.30 (240.00–276.51) | 1.77× | 3,129 / 625,966 / 230,384 | 1,877 / 383,177 / 204,504 |
| `replay/groups-100` | 657.82 (614.52–775.38) | 253.83 (247.94–310.86) | 2.59× | 5,637 / 870,950 / 230,384 | 2,069 / 408,942 / 204,504 |
| `no-cache/groups-500` | 1,623.38 (1,552.36–2,229.73) | 881.68 (832.21–1,064.43) | 1.84× | 9,955 / 2,308,471 / 880,555 | 6,290 / 1,318,402 / 743,025 |
| `replay/groups-500` | 2,512.61 (2,389.52–3,083.42) | 899.75 (850.88–1,009.46) | 2.79× | 20,067 / 3,181,663 / 880,555 | 6,882 / 1,403,767 / 743,025 |
| `no-cache/multiple` | 169.34 (165.41–205.49) | 114.14 (111.26–119.14) | 1.48× | 1,671 / 251,666 / 82,497 | 896 / 169,815 / 76,793 |
| `replay/multiple` | 229.53 (223.13–260.18) | 120.19 (116.19–128.39) | 1.91× | 2,493 / 343,889 / 82,497 | 987 / 180,529 / 76,793 |
| `no-cache/two-signatures` | 214.94 (202.25–306.83) | 156.01 (151.98–186.57) | 1.38× | 1,702 / 299,453 / 80,160 | 1,025 / 219,251 / 73,332 |
| `replay/two-signatures` | 265.01 (250.33–406.86) | 161.19 (156.12–169.92) | 1.64× | 2,406 / 384,351 / 80,160 | 1,113 / 229,704 / 73,332 |
| `no-cache/encrypted-assertion` | 1,433.08 (1,336.63–1,727.15) | 1,309.52 (1,224.18–1,354.78) | 1.09× | 4,596 / 934,812 / 98,771 | 3,072 / 769,852 / 82,148 |
| `replay/encrypted-assertion` | 1,478.32 (1,372.71–2,265.71) | 1,308.19 (1,231.26–1,395.78) | 1.13× | 5,157 / 1,001,693 / 98,771 | 3,159 / 780,256 / 82,148 |
| `no-cache/encrypted-name-id` | 1,566.53 (1,415.08–1,994.08) | 1,329.59 (1,236.57–1,436.45) | 1.18× | 5,406 / 985,860 / 91,002 | 3,195 / 733,591 / 79,280 |
| `replay/encrypted-name-id` | 1,678.20 (1,453.45–2,429.19) | 1,343.74 (1,252.91–1,458.17) | 1.25× | 5,987 / 1,054,823 / 91,002 | 3,280 / 743,483 / 79,280 |
| `no-cache/encrypted-attributes` | 3,889.86 (3,632.02–5,684.53) | 3,665.16 (3,462.03–3,869.38) | 1.06× | 9,195 / 2,028,618 / 134,984 | 6,914 / 1,728,083 / 113,076 |
| `replay/encrypted-attributes` | 4,065.48 (3,652.06–4,574.21) | 3,643.71 (3,423.55–3,907.93) | 1.12× | 9,764 / 2,095,287 / 134,984 | 7,003 / 1,738,999 / 113,076 |
| `uncached/simple-sign` | 117.76 (113.38–127.66) | 80.42 (75.63–123.43) | 1.46× | 1,295 / 167,616 / 33,929 | 579 / 109,068 / 28,652 |
| `replay/simple-sign` | 135.98 (126.99–156.60) | 80.41 (77.47–103.48) | 1.69× | 1,509 / 191,735 / 33,929 | 612 / 112,691 / 28,652 |
| `no-cache/ecdsa-p256` | 201.40 (185.71–244.46) | 153.04 (146.92–166.06) | 1.32× | 1,270 / 157,551 / 53,121 | 647 / 101,710 / 49,893 |
| `replay/ecdsa-p256` | 238.60 (220.96–266.37) | 158.19 (152.40–166.45) | 1.51× | 1,847 / 224,934 / 53,121 | 734 / 112,116 / 49,893 |
| `reject/replay` | 164.28 (159.28–212.85) | 101.89 (97.97–124.29) | 1.61× | 1,890 / 233,533 / 56,903 | 828 / 146,509 / 52,759 |
| `reject/base64` | 0.211 (0.201–0.229) | 0.197 (0.191–0.209) | 1.07× | 9 / 279 / 259 | 8 / 278 / 259 |
| `reject/signature` | 114.35 (111.83–139.39) | 98.28 (94.08–105.74) | 1.16× | 806 / 174,172 / 56,903 | 620 / 157,926 / 52,759 |

### Checks with fresh and identical messages

All 36 public operations above had lower median times. Allocation counts,
cumulative bytes and peak bytes all stayed flat or fell. In the same run, 20
controls that call unchanged provider code also had lower medians. Their
base-to-new time ratios ranged from 1.002 to 1.120, with a median of 1.019.
For example, the Uppsala read for 500 groups went from 82.03 to 73.74 µs.
These controls show how much timings can move across runs. We use the
separate 12-pair series for the headline comparison.

We ran 14 controls with the repository's Criterion benchmark. Each process
generated new IDs and signatures. Times are the median and range of six runs.
The heap figures come from eight separate passes of the allocation benchmark,
each measuring three calls. All heap figures use the same order as above.

| Operation | Base µs | After µs | Throughput | Base heap | After heap |
| --- | ---: | ---: | ---: | ---: | ---: |
| `finish/groups-100` | 634.66 (605.12–906.19) | 258.98 (248.35–368.75) | 2.45× | 5,644 / 871,969 / 230,384 | 2,076 / 409,961 / 204,504 |
| `finish/groups-500` | 2,453.07 (2,379.15–3,430.25) | 879.18 (852.30–1,024.17) | 2.79× | 20,074 / 3,182,682 / 880,555 | 6,889 / 1,404,786 / 743,025 |
| `finish/rsa` | 176.37 (171.20–182.84) | 108.02 (99.55–123.72) | 1.63× | 1,957 / 269,124 / 59,462 | 844 / 150,818 / 55,190 |
| `login/rsa` | 1,367.86 (1,345.19–1,775.43) | 1,360.92 (1,266.14–1,571.37) | 1.01× | 4,601 / 1,337,908 / 353,378 | 3,326 / 1,214,142.5 / 353,378 |
| `logout/post` | 2,435.53 (2,386.26–2,849.12) | 2,552.83 (2,368.78–4,035.32) | 0.95× | 5,842 / 1,408,762 / 49,248 | 5,466 / 1,363,812 / 46,432 |
| `post/resolve-idp` | 176.66 (172.49–182.54) | 104.12 (97.83–165.76) | 1.70× | 2,121 / 262,352 / 56,928 | 836 / 147,559 / 52,759 |
| `receive/post-signed` | 97.78 (92.66–131.82) | 80.61 (77.95–89.63) | 1.21× | 834 / 136,100 / 35,880 | 541 / 110,051 / 32,853 |
| `receive/post-unsigned` | 11.28 (10.83–13.09) | 6.98 (6.53–7.69) | 1.62× | 324 / 17,487 / 9,199 | 162 / 11,744 / 5,613 |
| `receive/redirect-signed` | 74.78 (71.61–99.98) | 72.56 (67.32–104.45) | 1.03× | 522 / 139,326 / 79,160.5 | 360 / 133,835.5 / 79,172 |
| `receive/redirect-unsigned` | 16.43 (16.02–21.04) | 12.67 (11.69–14.01) | 1.30× | 336 / 95,216.5 / 77,857 | 174 / 89,757.5 / 77,862 |
| `receive/simple-sign` | 66.20 (65.20–70.92) | 63.58 (60.33–68.87) | 1.04× | 500 / 64,366 / 14,413 | 334 / 56,400 / 13,974 |
| `reject/base64` | 0.211 (0.206–0.217) | 0.197 (0.188–0.210) | 1.07× | 9 / 279 / 259 | 8 / 278 / 259 |
| `reject/replay` | 161.25 (157.13–166.90) | 103.25 (97.36–147.77) | 1.56× | 1,890 / 233,533 / 56,903 | 828 / 146,509 / 52,759 |
| `reject/signature` | 113.81 (109.35–122.77) | 98.90 (93.95–112.75) | 1.15× | 806 / 174,172 / 56,903 | 620 / 157,926 / 52,759 |

The public benchmark reproduced the improvement with 500 groups in all six
pairs (2.79× by the medians). The only higher median was the full
`logout/post` exchange, up 4.8%, with three of six pairs slower. Its
allocation count, cumulative bytes and peak all fell. We isolated the
individual logout steps below.

Of 60 allocation controls, 30 had fewer allocations, 30 allocated fewer bytes
and 19 had a smaller peak. Eight controls had at least one higher median. We
repeated those eight controls for 32 more pairs. None of the ten increases
persisted. The table shows changes in the medians relative to the base in
each run.

| Operation | Metric | First eight pairs | Next 32 pairs |
| --- | --- | ---: | ---: |
| `issue/encrypted-name-id` | Calls / bytes | +2 / +512 | 0 / 0 |
| `issue/groups-500` | Calls / bytes | +1 / +256 | 0 / 0 |
| `redirect/signed` | Bytes | +110 | −60 |
| `redirect/unsigned` | Bytes | +12.5 | 0 |
| `login/two-signatures` | Peak bytes | +0.5 | 0 |
| `logout/redirect` | Peak bytes | +6.5 | −2.5 |
| `receive/redirect-signed` | Peak bytes | +11.5 | −2 |
| `receive/redirect-unsigned` | Peak bytes | +5 | −5 |

To isolate receipt from message generation, we saved the raw queries and the
form fields once and reused them in eight alternating pairs. We checked the
authentication result before timing each case. All five outcomes matched the
signing policy. The two Redirect peaks matched exactly on identical inputs.

| Operation | Base µs | After µs | Throughput | Base heap | After heap |
| --- | ---: | ---: | ---: | ---: | ---: |
| `receive/post-signed` | 96.91 (93.50–132.63) | 82.91 (78.34–88.86) | 1.17× | 834 / 136,100 / 35,880 | 541 / 110,051 / 32,853 |
| `receive/post-unsigned` | 11.38 (10.97–15.34) | 6.85 (6.60–7.05) | 1.66× | 324 / 17,487 / 9,199 | 162 / 11,744 / 5,613 |
| `receive/redirect-signed` | 73.83 (72.17–90.30) | 69.61 (67.23–80.77) | 1.06× | 522 / 139,456 / 79,211 | 360 / 133,972 / 79,211 |
| `receive/redirect-unsigned` | 16.81 (16.24–21.25) | 12.04 (11.81–12.83) | 1.40× | 336 / 95,221 / 77,858 | 174 / 89,741 / 77,858 |
| `receive/simple-sign` | 67.06 (65.65–86.37) | 63.84 (60.34–71.52) | 1.05× | 500 / 64,366 / 14,413 | 334 / 56,400 / 13,974 |

### Logout and complete exchanges

In another eight pairs we replayed signed logout requests and responses with
fixed pending state. `slo/receive-*` ends when the IdP accepts the request.
`slo/finish-*` ends when the SP accepts the successful response. The three
other rows include generation and signing of fresh messages.

| Operation | Base µs | After µs | Throughput | Base heap | After heap |
| --- | ---: | ---: | ---: | ---: | ---: |
| `roundtrip/login-rsa` | 1,366.50 (1,349.88–1,632.44) | 1,277.48 (1,258.70–1,447.28) | 1.07× | 4,602 / 1,337,951 / 353,379 | 3,326 / 1,214,091 / 353,378 |
| `slo/exchange-post` | 2,421.22 (2,387.74–2,727.59) | 2,496.82 (2,375.91–2,663.76) | 0.97× | 5,841 / 1,408,506 / 49,248 | 5,464 / 1,363,300 / 46,432 |
| `slo/exchange-redirect` | 2,333.66 (2,268.70–2,507.26) | 2,318.39 (2,302.67–2,513.54) | 1.01× | 4,344 / 1,822,045 / 355,692 | 4,220 / 1,816,392 / 355,678 |
| `slo/finish-post` | 98.72 (97.04–107.52) | 85.54 (84.78–89.94) | 1.15× | 803 / 143,579 / 35,615 | 621 / 120,421 / 32,799 |
| `slo/finish-redirect` | 71.24 (70.91–73.98) | 68.98 (68.51–72.55) | 1.03× | 421 / 137,409 / 79,082 | 371 / 134,901 / 79,082 |
| `slo/receive-post` | 97.71 (96.16–101.42) | 83.49 (83.03–89.47) | 1.17× | 791 / 141,293 / 35,444 | 596 / 119,245 / 32,477 |
| `slo/receive-redirect` | 70.71 (70.14–75.75) | 68.47 (67.02–71.16) | 1.03× | 428 / 135,587 / 78,860 | 356 / 133,115 / 78,860 |

In that run the complete POST logout took 3.1% longer by median, with six of
eight pairs slower. Both fixed-input stages improved in all eight pairs.
Receiving the request took 14.6% less time and completing the response took
13.3% less.

To separate generation and acceptance in a complete POST logout, we timed the
four public calls in 12 more alternating pairs. Each process performed 20
warmups and 300 timed exchanges. The timer stopped after the SP completed
logout, before the driver checked the outcome and dropped the result.

| Signed POST logout | Base µs | After µs |
| --- | ---: | ---: |
| Generate the request | 1,162.51 (1,131.08–1,377.48) | 1,163.43 (1,114.77–1,297.58) |
| Receive the request | 146.89 (139.69–206.75) | 138.26 (117.31–165.48) |
| Generate the response | 1,161.50 (1,133.27–1,374.08) | 1,164.19 (1,119.40–1,289.21) |
| Finish logout | 148.94 (141.21–210.62) | 139.19 (114.83–169.00) |
| Whole exchange | 2,658.60 (2,577.90–3,194.73) | 2,632.89 (2,488.56–2,970.94) |

Generating and signing both messages accounted for 89.5% of the new total.
The two acceptance calls together fell from 303.07 to 280.83 µs. The full
exchange was slower in five of these 12 pairs. Its median fell 1.0%. The
observed 3.1% increase did not repeat in the trace. The effect on full logout
time remains uncertain.

## Where the time went

We timed six alternating pairs of instrumented builds. Each pass covered 500
operations after 20 warmups. A dash means the separate read was removed. The
table shows the median of the six pass medians. Some stages include cleanup
of temporary values. Use the uninstrumented runs above to compare total time.
Medians for individual stages need not add up to the median of their combined
cost.

| Stage | Base µs | After µs |
| --- | ---: | ---: |
| Bounded response read | 403.23 | 400.97 |
| Protocol profile | 150.38 | 6.88 |
| Status | 115.09 | 0.70 |
| Provider XML read | 82.45 | 80.96 |
| Signature preflight | 49.10 | 10.06 |
| Bergshamra verification after preflight | 288.61 | 299.09 |
| CBC check | 79.28 | 0.15 |
| Encrypted-element check | 81.73 | 0.12 |
| Selected conditions | 135.39 | 0.29 |
| Field extraction | 31.73 | 5.98 |
| Separate session read | 405.04 | — |
| Typed attributes | 15.93 | 13.80 |
| Separate replay read | 429.19 | — |
| Selected bearer deadline | 3.25 | 3.16 |
| Replay insert | 3.98 | 2.02 |

The bounded read took 403.23 (392.75–484.48) µs on the base and 400.97
(388.02–408.54) µs on the new revision. The two extra reads for session and
replay on the base took a combined 852.60 (828.06–1,009.54) µs. Preparing and
decoding the request fell from 136.59 to 33.07 µs.

The median time inside Bergshamra rose from 288.61 to 299.09 µs, with
overlapping ranges (278.98–335.15 and 286.50–310.85 µs). Uppsala 0.12.3
builds node views on first access. The old signature search requested a view
for every descendant during preflight. The new lookup can leave that work to
the verifier. Measured together per login, preflight and verification fell
from 341.11 to 310.57 µs.

The provider document now lives through both encryption checks. The interval
that ends after collecting signature evidence includes dropping that document
and rose from 0.77 to 12.11 µs. From the end of the Bergshamra call to the
start of field selection, the whole interval fell from 196.54 to 21.48 µs. It
includes the checks and the document cleanup on both revisions.

### What limits the speedup

In the instrumented runs the median fell from 2,743.65 to 987.93 µs. For each
login on the new revision, we added the bounded XML read, the provider's XML
read and the signature verification call. Together they took 802.27
(764.27–830.60) µs, or 81.6% of elapsed time. These intervals do not overlap.
We calculated the fraction per operation, then took the median in each pass
and across passes. The six pass medians ranged from 80.1% to 82.9%. We use
the traced total here because the instrumentation and separate runs affect
the absolute times.

In the traced runs, 11× would allow 249.42 µs for a login. Even the fastest
of the 3,000 combined observations took 705.34 µs. A faster session or replay
path alone cannot close that gap at these costs.

The two readers enforce different requirements. The first applies the
configured XML limits and preserves the namespace and source information used
for SAML. The second builds the document that Bergshamra uses for signature
verification. A shared reader would have to preserve both sets of checks.
These times depend on the input, provider and reader.

### Signature verification

The component table uses the same RSA response with 500 groups. We alternated
four pairs of component runs at `a736db633` and `d6d510b98`. Each pass used
seven batches after warmup. The components overlap with each other and with
`finish`.

| Component | µs | Calls / bytes / peak |
| --- | ---: | ---: |
| `parse` (base) | 391.78 (389.27–398.54) | 4,757 / 378,430 / 189,476 |
| `parse` | 403.53 (392.15–442.91) | 4,757 / 378,430 / 189,476 |
| `parse-qualified` | 404.15 (395.65–422.75) | 4,758 / 409,230 / 211,692 |
| `verify` (base) | 830.52 (791.35–888.41) | 6,136 / 1,237,833 / 656,067 |
| `verify` | 810.28 (781.89–916.83) | 6,102 / 1,046,143 / 632,673 |
| `verify-tree` | 383.11 (377.69–489.60) | 1,345 / 667,713 / 504,117 |
| `verify-provider` | 351.70 (343.25–385.61) | 1,208 / 642,540 / 501,441 |
| `verify-provider-keys` | 378.97 (364.69–412.77) | 1,300 / 661,508 / 504,117 |

Of 27 private benchmarks common to both versions, 14 had higher medians in
the four pairs. We ran another six pairs with the same binaries. The largest
initial increase, 7.2% for `verify/groups-100`, fell to −0.36% in the repeat.
Across all ten pairs that component went from 234.12 to 233.84 µs (−0.12%).

The following 11 components had higher medians across all ten pairs. Every
range overlapped its baseline. None of the 27 controls increased the
allocation count, cumulative bytes or peak usage. The `parse` controls use
the local-name reader. The response path now reads a qualified tree.

| Component | Base µs | After µs | Change | Slower pairs |
| --- | ---: | ---: | ---: | ---: |
| `parse/signatures-1` | 14.527 (14.259–19.600) | 14.942 (14.294–18.069) | +2.86% | 7/10 |
| `parse/groups-500` | 394.969 (389.269–559.734) | 405.235 (389.650–442.908) | +2.60% | 5/10 |
| `crypto/decrypt` | 1,116.574 (1,082.278–1,222.291) | 1,137.715 (1,078.202–1,228.893) | +1.89% | 5/10 |
| `binding/deflate` | 10.070 (9.687–12.344) | 10.218 (9.695–12.013) | +1.48% | 3/10 |
| `parse/rsa` | 15.984 (15.623–18.801) | 16.180 (15.705–19.199) | +1.22% | 7/10 |
| `parse/signatures-2` | 19.000 (18.719–20.596) | 19.226 (18.700–20.989) | +1.19% | 7/10 |
| `xml/extract-groups-500` | 816.068 (798.063–858.594) | 825.234 (797.243–873.979) | +1.12% | 5/10 |
| `keys/cert` | 10.766 (10.258–12.999) | 10.867 (10.451–13.050) | +0.95% | 6/10 |
| `crypto/encrypt` | 84.534 (82.465–107.713) | 85.181 (82.444–129.750) | +0.77% | 4/10 |
| `parse/groups-100` | 93.472 (90.862–103.175) | 93.734 (91.117–113.342) | +0.28% | 5/10 |
| `verify/rsa` | 89.450 (88.513–95.770) | 89.452 (86.380–98.654) | +0.003% | 4/10 |

The next table compares signature checks in µs across messages. The last
column compares `verify-tree` with the direct call including key loading.

| Input | Bergshamra, prepared keys | Bergshamra, load keys | `verify-tree` | Time vs. direct call with key loading |
| --- | ---: | ---: | ---: | ---: |
| `rsa` | 47.72 | 68.04 | 71.16 | +4.6% |
| `groups-100` | 107.13 | 128.99 | 132.18 | +2.5% |
| `signatures-1` | 47.00 | 68.47 | 73.31 | +7.1% |
| `signatures-2` | 95.53 | 114.95 | 120.83 | +5.1% |
| `groups-500` | 351.70 | 378.97 | 383.11 | +1.1% |

For 500 groups, the four component runs measured 383.11 µs for `verify-tree`
and 378.97 µs for Bergshamra's `verify_all` with key loading (+1.1%). The
saml-rs path checks signature placement, wrapping, algorithms, reference
coverage and work limits. Both paths had the same 504,117-byte peak. The
extra cost was 45 allocation calls and 6,205 cumulative bytes (0.94%). Before
narrowing the signature search, the gap was 104,317 bytes.

We also ran these three checks in one process at `d6d510b98`. We used all six
orders twice and measured seven batches per check in each round. On the same
500-group message, `verify-tree` took 397.37 (378.88–539.51) µs. Direct
verification took 383.69 (368.77–436.23) µs with key loading and 364.78
(346.14–428.71) µs with a prepared context. The difference between the first
two medians was +13.68 µs (+3.6%). The median of the 12 paired differences
was +3.0%, with a range of −1.0% to +23.7%.

The prepared tree in `verify-tree` is the saml-rs tree. Bergshamra still
reads the XML. The internal profile times `verify_all_document_with_source`
after the provider read and preflight checks. It took 299.09 (286.50–310.85)
µs. Verifying the same provider document repeatedly exercises a different
workload.

Gamlastan 0.12.0 recorded [450 µs](RESULTS.md) and [2,327 allocations /
987,926 bytes / 646,466 peak bytes](MEMORY.md) in the historical run. Its
adapter starts with an encoded response and a prepared verifier, parses typed
data and runs its own profile and cache logic. See the [comparison
limits](README.md#comparison-limits). Only the two saml-rs revisions enter
each speedup calculation.

## Alternatives

We ran six passes over the intermediate builds, reversing the order on each
pass. Each row adds one change to the preceding build. The differences depend
on that order. We measured the final builds in separate paired runs.

| Intermediate build | µs | Calls / bytes / peak |
| --- | ---: | ---: |
| Baseline | 2,242.46 (2,225.30–2,299.01) | 20,074 / 3,182,682 / 880,555 |
| Project replay fields only | 1,860.92 (1,813.92–1,875.07) | 15,317 / 2,804,252 / 880,555 |
| Share the response tree with the session | 1,466.45 (1,450.05–1,507.69) | 10,557 / 2,425,900 / 894,635 |
| Read status and conditions from the tree | 1,246.27 (1,212.15–1,286.80) | 8,939 / 2,348,060 / 894,635 |
| Reuse the provider document | 1,088.48 (1,073.98–1,112.08) | 8,899 / 1,789,340 / 894,635 |
| Check the profile on the same tree | 951.86 (914.66–977.95) | 7,242 / 1,735,500 / 894,635 |
| Borrow compact Base64 input | 907.69 (885.91–915.72) | 7,241 / 1,607,296 / 894,635 |
| Release encoded fields after decoding | 896.15 (891.36–922.23) | 7,241 / 1,607,296 / 766,419 |
| Keep assertion ranges | 861.24 (844.85–869.77) | 7,240 / 1,513,920 / 743,025 |
| Borrow selector names and paths | 854.00 (844.81–860.38) | 7,035 / 1,509,012 / 743,025 |
| Reuse time fields for the same assertion | 851.44 (844.93–889.48) | 6,930 / 1,503,557 / 743,025 |

- Projecting replay fields alone left a separate read for the session.
  Keeping a single qualified tree first raised the peak by 14,080 bytes.
  Releasing the owned POST body after decoding and retaining assertion
  ranges removed that increase.
- In the next build, `bdfb9314f`, the larger tree still raised the peak
  on `logout/post` (49,248 to 50,024 bytes) and `receive/simple-sign`
  (14,413 to 14,645). Releasing the encoded field after decoding
  brought those peaks to 46,432 and 13,974 bytes, respectively.
  Reusing the tree for a signed request covering the whole document
  reduced `receive/post-signed` from 652 to 547 allocations and from
  126,679 to 110,947 cumulative bytes in isolation.
- Searching only for XML signature nodes saved 27 calls and 98,112 bytes
  per 500-group response. In eight pairs the median went from 929.04 to
  909.81 µs. Paired speedups ranged from 0.95× to 1.09×. Rejecting an
  invalid signature rose from 99.78 to 100.36 µs in this comparison. The
  consistent saving was in allocations.
- Constructing the typed session before the cache policy check and
  deferring its errors gave 817.67 µs against 817.55 µs in six paired
  passes. It added 558 allocations and 81,696 bytes on cache refusal.
  Session construction stays after the policy check.
- A speculative Base64 decode with retry took 781.58 µs in a separate
  eight-pass comparison. Checking for possible whitespace first took
  786.93 µs. The retry increased the invalid Base64 case from 0.18 to
  0.22 µs. The receiver checks the length and possible whitespace first.
- Storing namespace names in every document raised the isolated local
  reader's peak from 189,476 to 211,692 bytes. The local reader keeps
  its original representation. The response tree pays that cost once.

## Compatibility checks

A differential driver ran 352 variations of the RSA form. Each variation ran
twice against the same cache, then the driver submitted the original form.
The two builds returned identical results on all 1,056 attempts. The signer
refused one duplicate assertion ID, so the receiver saw that case with an
invalid signature.

For each of eight messages, we found the lowest accepted value of six limits.
We tried one below the threshold, the threshold with the same cache, a
replay, and one above with a fresh cache. All 48 sequences matched. For
example, the 500-group form needed 96,151 decoded bytes, a depth of 7 and 539
elements in both builds.

We compared the identity and order of signature nodes returned by both
lookups on 53 parseable fixtures and 140 generated cases, including namespace
shadowing, aliases and deep nesting. They matched in Uppsala's compact and
mutable representations. The parser rejected two more fixtures with multiple
root elements before either search ran.

## Run conditions

We measured the public flows on `a736db633` and `d6d510b98` on an Apple M5
Pro with 48 GiB of memory. We used macOS 26.7.3 arm64, rustc 1.99.1, the
system allocator and Bergshamra 0.12.3 with RustCrypto. Both public builds
used the locked benchmark workspace defaults, including serde. Private
components used the crate defaults. An exclusive host lock serialized these
runs with other measurements and heavy builds.

A local driver saved the generated pending snapshots and POST fields once and
replayed identical inputs on both revisions. The 500-group XML was 96,151
bytes (SHA-256
`33e05eb420548797cd716862eebaa9af9ee89958dd9f5df5f6d1fac16c9187cd`). The
driver used the fixture credentials, peer setup and fixed clock from [the
login benchmark](benches/sso/login.rs). It checked the session or expected
rejection before timing. Each pass doubled the batch size until a batch took
at least 55 ms in the focused run or 22 ms in the full run. It timed another
11 or seven batches, respectively. We reversed the order on alternate pairs.
Each speedup divides the base median by the new median. We measured heap use
on three separate calls after warmup. The fixed-input driver kept each result
alive until the counter read. The counter records activity on the calling
thread and excludes process RSS. The net bytes with the result live matched
the base across all 36 public cases.

We also alternated the repository's Criterion benchmark over six pairs with
100 ms of warmup, a 500 ms measurement target, 24 samples and 5,000
resamples. With fresh messages per process, `finish/groups-500` took 2,453.07
(2,379.15–3,430.25) µs before and 879.18 (852.30–1,024.17) µs after.

To repeat the public and private benchmarks with newly generated inputs,
follow the [benchmark instructions](README.md). For a focused run from the
repository root, use the same toolchain and settings on both revisions.

```sh
export SAML_BENCH_CORPUS="$(mktemp -d)"
cargo bench --locked --manifest-path benchmarks/Cargo.toml --bench sso -- \
  'finish/groups-500/saml-rs' --noplot --warm-up-time 0.1 \
  --measurement-time 0.5 --sample-size 24 --nresamples 5000
cargo bench --locked --manifest-path benchmarks/Cargo.toml --bench sso \
  --features allocations -- 'finish/groups-500/saml-rs' --test
cargo test --release --locked -p saml-rs --lib tests::benchmarks::components \
  -- --ignored --exact --test-threads=1 --show-output
```

The public benchmark regenerates IDs and signatures each time. The private
components read the XML files in `SAML_BENCH_CORPUS`. Keep a copy of that
directory to compare component builds on identical XML.
