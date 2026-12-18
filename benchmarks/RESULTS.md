# SAML operation timings

Median milliseconds per operation (1,000 ms = 1 second). Parentheses show
the minimum and maximum across runs or batches. Component timings
overlap with complete flows. See [memory per operation](MEMORY.md).

Rows are grouped by the implementations measured. See the
[inputs, environment and coverage limits](README.md#comparison-limits).

## saml-rs revisions

On 2026-12-18 we ran all 111 default operations on `73b6fbe2f` and
`622da310e` on the [same host and toolchain](README.md#recorded-run).
We used the short settings in both runs and filtered Criterion with
`/saml-rs$`. The other libraries retain their 2026-12-17 measurements.

[Revision comparison](#changes-by-operation) separates this change from
all changes since `45f2dbfb`. The 16 aggregate components have no historical
baseline. Generated messages vary between runs. Two short passes can
disagree even on unchanged code. Treat increases as observed slowdowns
until a longer run confirms them.

## Group acceptance

To check the short run, we alternated which binary ran first across six
pairs. Each pass used 100 ms of warmup, a 500 ms target, 24 samples and
1,000 resamples. These medians of pass medians are separate from the
full run below. All times are in milliseconds.

| Operation | Before | After | Change |
| --- | ---: | ---: | ---: |
| `finish/rsa` | 0.167036 | 0.165582 | -0.9% |
| `finish/groups-100` | 0.608668 | 0.579707 | -4.8% |
| `finish/groups-500` | 2.372860 | 2.256439 | -4.9% |

Use the alternating runs to estimate the effect on acceptance. The short
run overstates the speedup, especially for RSA without groups. Five short
medians rose. The largest increase was `keys/cert` at 7.6%. That benchmark
loads a certificate without reading SAML attributes. The other four
increases were below 2%. The tables show every increase with a plus sign.

## saml-rs, Gamlastan, Crewjam, OpenSAML

| Operation | saml-rs | Gamlastan | Crewjam | OpenSAML |
| --- | ---: | ---: | ---: | ---: |
| `binding/base64` | 0.005162 (0.005052–0.005217) | 0.003004 (0.002279–0.003728) | 0.002173 (0.002163–0.002203) | 0.012 (0.012–0.012) |
| `binding/deflate` | 0.009751 (0.009677–0.009819) | 0.009098 (0.008707–0.009489) | 0.148 (0.143–0.151) | 0.007531 (0.007464–0.007598) |
| `binding/inflate` | 0.004416 (0.004390–0.004434) | 0.004259 (0.004129–0.004390) | 0.008967 (0.008613–0.009091) | 0.002202 (0.002201–0.002202) |
| `crypto/sign` | 0.998968 (0.993221–1.006416) | 1.003 (0.978–1.028) | 0.975 (0.687–1.301) | 0.551 (0.551–0.551) |
| `crypto/verify` | 0.047499 (0.047392–0.047710) | 0.029 (0.028–0.029) | 0.041 (0.022–0.046) | 0.022 (0.022–0.022) |
| `keys/cert` | 0.011006 (0.010697–0.013198) | 0.010 (0.010–0.010) | 0.010 (0.004–0.012) | 0.006916 (0.006894–0.006938) |
| `keys/private` | 0.065281 (0.065119–0.065514) | 0.067 (0.066–0.068) | 0.133 (0.113–0.156) | 0.010 (0.010–0.010) |
| `metadata/aggregate-1000` | 2.106351 (2.060819–2.151882) | 0.813 (0.748–0.879) | 5.414 (5.403–5.436) | 3.026 (3.012–3.040) |
| `metadata/idp` | 0.020830 (0.020759–0.020902) | 0.003239 (0.003131–0.003347) | 0.116 (0.115–0.116) | 0.013 (0.013–0.013) |
| `metadata/sp` | 0.014810 (0.014702–0.014918) | 0.002199 (0.002120–0.002278) | 0.081 (0.081–0.082) | 0.010 (0.010–0.010) |
| `parse/groups-100` | 0.091688 (0.090045–0.094142) | 0.024 (0.022–0.027) | 0.214 (0.214–0.214) | 0.155 (0.152–0.158) |
| `parse/groups-500` | 0.382341 (0.378316–0.383576) | 0.100 (0.089–0.112) | 0.874 (0.872–0.884) | 0.773 (0.767–0.779) |
| `parse/rsa` | 0.015623 (0.015231–0.015756) | 0.004386 (0.004252–0.004519) | 0.045 (0.045–0.045) | 0.026 (0.025–0.026) |
| `parse/signatures-1` | 0.013874 (0.013834–0.013984) | 0.004053 (0.004019–0.004087) | 0.042 (0.042–0.042) | 0.024 (0.024–0.024) |
| `parse/signatures-2` | 0.018258 (0.018075–0.018453) | 0.005481 (0.005205–0.005757) | 0.060 (0.060–0.060) | 0.029 (0.029–0.029) |
| `verify/groups-100` | 0.224260 (0.222459–0.228875) | 0.120 (0.108–0.133) | 0.620 (0.609–0.678) | 0.252 (0.252–0.253) |
| `verify/groups-500` | 0.758693 (0.755598–0.761556) | 0.386 (0.353–0.420) | 2.373 (2.371–2.388) | 1.054 (1.014–1.093) |
| `verify/rsa` | 0.085738 (0.085224–0.085900) | 0.051 (0.049–0.054) | 0.158 (0.158–0.158) | 0.058 (0.058–0.058) |
| `verify/signatures-1` | 0.087378 (0.085257–0.092441) | 0.051 (0.050–0.051) | 0.153 (0.152–0.154) | 0.054 (0.054–0.054) |
| `verify/signatures-2` | 0.135099 (0.134744–0.136257) | 0.097 (0.095–0.099) | 0.301 (0.300–0.304) | 0.093 (0.093–0.093) |

## saml-rs, Gamlastan, Crewjam

| Operation | saml-rs | Gamlastan | Crewjam |
| --- | ---: | ---: | ---: |
| `crypto/decrypt` | 1.056139 (1.054962–1.064374) | 1.015 (1.004–1.026) | 1.315 (1.299–1.811) |
| `crypto/encrypt` | 0.079648 (0.079261–0.080026) | 0.065 (0.063–0.067) | 0.079 (0.079–0.101) |
| `finish/encrypted-assertion` | 1.318802 (1.304853–1.332750) | 1.075 (1.057–1.092) | 1.151 (1.150–1.161) |
| `finish/groups-100` | 0.603247 (0.582030–0.624464) | 0.140 (0.125–0.155) | 1.782 (1.780–1.796) |
| `finish/groups-500` | 2.270180 (2.262897–2.277464) | 0.450 (0.407–0.493) | 7.435 (7.402–7.610) |
| `finish/rsa` | 0.165884 (0.164947–0.166821) | 0.055 (0.054–0.056) | 0.381 (0.379–0.393) |
| `finish/two-signatures` | 0.240976 (0.239554–0.242397) | 0.104 (0.102–0.106) | 0.646 (0.642–0.646) |
| `post/signatures-1` | 0.153379 (0.153012–0.153746) | 0.055 (0.054–0.056) | 0.372 (0.369–0.394) |
| `post/signatures-2` | 0.222214 (0.220240–0.224187) | 0.103 (0.101–0.106) | 0.658 (0.648–0.658) |
| `receive/post-signed` | 0.091354 (0.091067–0.091641) | 0.049 (0.048–0.049) | 0.218 (0.215–0.223) |
| `receive/post-unsigned` | 0.010733 (0.010635–0.010831) | 0.001678 (0.001651–0.001705) | 0.022 (0.022–0.022) |
| `receive/redirect-signed` | 0.070308 (0.069430–0.071185) | 0.036 (0.036–0.037) | 0.063 (0.062–0.064) |
| `receive/redirect-unsigned` | 0.015608 (0.015429–0.015787) | 0.006425 (0.006319–0.006532) | 0.030 (0.030–0.030) |
| `redirect/signed` | 1.037481 (1.036275–1.038688) | 1.029 (1.007–1.052) | 0.759 (0.757–0.762) |
| `redirect/unsigned` | 0.016292 (0.016148–0.016435) | 0.009866 (0.009758–0.009974) | 0.140 (0.140–0.140) |
| `reject/base64` | 0.000194 (0.000194–0.000194) | 0.000017 (0.000017–0.000017) | 0.000140 (0.000140–0.000149) |
| `reject/replay` | 0.152615 (0.152227–0.153002) | 0.055 (0.054–0.055) | 0.363 (0.362–0.369) |
| `reject/signature` | 0.107216 (0.105926–0.108506) | 0.051 (0.050–0.053) | 0.230 (0.228–0.232) |
| `request/post-signed` | 1.034654 (1.028746–1.040563) | 1.015 (1.006–1.024) | 0.671 (0.671–0.689) |
| `request/post-unsigned` | 0.002661 (0.002644–0.002677) | 0.000794 (0.000780–0.000809) | 0.002629 (0.002600–0.002728) |

## saml-rs, Gamlastan

| Operation | saml-rs | Gamlastan |
| --- | ---: | ---: |
| `attribute-query/build` | 0.004909 (0.004800–0.005018) | 0.001007 (0.000955–0.001058) |
| `attribute-query/finish` | 0.016556 (0.016160–0.016951) | 0.003907 (0.003515–0.004299) |
| `cache/duplicate-10000` | 0.000100 (0.000098–0.000102) | 0.000037 (0.000035–0.000038) |
| `cache/insert-pair` | 0.000208 (0.000204–0.000213) | 0.000128 (0.000114–0.000142) |
| `finish/ecdsa-p256` | 0.215695 (0.214333–0.217057) | 0.122 (0.118–0.125) |
| `issue/ecdsa-p256` | 0.218623 (0.216706–0.220540) | 0.068 (0.067–0.069) |
| `issue/encrypted-assertion` | 1.150868 (1.145296–1.156440) | 1.138 (1.063–1.213) |
| `issue/groups-100` | 1.264347 (1.250356–1.278339) | 1.286 (1.160–1.413) |
| `issue/groups-500` | 2.083230 (2.044001–2.122459) | 1.921 (1.737–2.104) |
| `issue/rsa` | 1.061774 (1.051651–1.071896) | 1.055 (1.050–1.060) |
| `issue/two-signatures` | 2.138401 (2.128748–2.148053) | 2.078 (2.047–2.109) |
| `login/encrypted-assertion` | 2.513595 (2.482183–2.545007) | 2.192 (2.143–2.241) |
| `login/rsa` | 1.274963 (1.263397–1.286529) | 1.132 (1.119–1.144) |
| `login/signed-request` | 2.346132 (2.324984–2.367280) | 2.189 (2.179–2.199) |
| `login/two-signatures` | 2.438006 (2.418257–2.457755) | 2.237 (2.158–2.317) |
| `logout/post` | 2.307543 (2.284743–2.330344) | 2.128 (2.106–2.150) |
| `logout/redirect` | 2.243909 (2.239979–2.247840) | 2.088 (2.059–2.116) |
| `metadata/lookup-1000` | 0.004826 (0.004732–0.004920) | 0.002791 (0.002485–0.003098) |
| `metadata/verify` | 0.102527 (0.099432–0.105623) | 0.052 (0.051–0.052) |
| `post/resolve-idp` | 0.170106 (0.165844–0.174367) | 0.060 (0.059–0.061) |

## saml-rs

| Operation | saml-rs |
| --- | ---: |
| `artifact/roundtrip` | 1.410800 (1.402036–1.419563) |
| `cache/expire-10000` | 0.462238 (0.453341–0.471134) |
| `discovery/request` | 0.000164 (0.000163–0.000166) |
| `discovery/response` | 0.000066 (0.000065–0.000067) |
| `finish/encrypted-attributes` | 3.527207 (3.491849–3.562565) |
| `finish/encrypted-name-id` | 1.385597 (1.370382–1.400812) |
| `finish/simple-sign` | 0.123129 (0.122560–0.123697) |
| `issue/encrypted-attributes` | 1.255338 (1.244392–1.266283) |
| `issue/encrypted-name-id` | 1.151684 (1.150685–1.152683) |
| `issue/simple-sign` | 1.016260 (1.004602–1.027919) |
| `metadata/build-idp` | 0.218186 (0.214196–0.222177) |
| `metadata/cached-mdq` | 0.000002 (0.000002–0.000002) |
| `metadata/sign` | 1.251555 (1.224873–1.278237) |
| `name-id-management/redirect-roundtrip` | 2.230318 (2.229304–2.231332) |
| `pending/load` | 0.000386 (0.000380–0.000392) |
| `pending/save` | 0.000268 (0.000267–0.000268) |
| `post/render-html` | 0.007325 (0.007210–0.007440) |
| `receive/simple-sign` | 0.063975 (0.063503–0.064447) |
| `request/simple-sign` | 1.013375 (1.005387–1.021363) |
| `xml/extract` | 0.026113 (0.025833–0.026374) |
| `xml/extract-groups-100` | 0.178219 (0.177751–0.180184) |
| `xml/extract-groups-500` | 0.767711 (0.766014–0.774365) |
| `xml/extract-rsa` | 0.028472 (0.027356–0.029040) |
| `xml/fields` | 0.001305 (0.001280–0.001318) |
| `xml/fields-groups-100` | 0.001284 (0.001280–0.001290) |
| `xml/fields-groups-500` | 0.001266 (0.001250–0.001281) |
| `xml/fields-rsa` | 0.001333 (0.001309–0.001343) |
| `xml/profile` | 0.007157 (0.007114–0.007212) |
| `xml/profile-groups-100` | 0.033348 (0.033168–0.033624) |
| `xml/profile-groups-500` | 0.133892 (0.132928–0.135652) |
| `xml/profile-rsa` | 0.007851 (0.007751–0.008019) |
| `xml/status` | 0.003838 (0.003800–0.003871) |
| `xml/status-groups-100` | 0.024809 (0.024598–0.024955) |
| `xml/status-groups-500` | 0.105361 (0.104721–0.105664) |
| `xml/status-rsa` | 0.004224 (0.004191–0.004243) |
| `aggregate/minimal-1000/flat/import` | 2.070633 (2.068349–2.088704) |
| `aggregate/minimal-1000/flat/index` | 0.064188 (0.063974–0.069381) |
| `aggregate/minimal-1000/flat/lookup` | 0.004709 (0.004695–0.004731) |
| `aggregate/minimal-1000/flat/parse` | 2.044337 (1.986509–2.154378) |
| `aggregate/minimal-1000/nested/import` | 2.081302 (2.073669–2.092299) |
| `aggregate/minimal-1000/nested/index` | 0.078911 (0.078684–0.079212) |
| `aggregate/minimal-1000/nested/lookup` | 0.004847 (0.004827–0.004861) |
| `aggregate/minimal-1000/nested/parse` | 2.006400 (1.992016–2.029143) |
| `aggregate/signed-400/flat/import` | 4.100990 (4.084247–4.144016) |
| `aggregate/signed-400/flat/index` | 0.021962 (0.021844–0.022065) |
| `aggregate/signed-400/flat/lookup` | 0.006221 (0.006181–0.006240) |
| `aggregate/signed-400/flat/parse` | 1.442108 (1.436752–1.576135) |
| `aggregate/signed-400/nested/import` | 4.346482 (4.293904–4.413198) |
| `aggregate/signed-400/nested/index` | 0.028384 (0.028207–0.028894) |
| `aggregate/signed-400/nested/lookup` | 0.006564 (0.006460–0.006684) |
| `aggregate/signed-400/nested/parse` | 1.504777 (1.480651–1.560006) |

## Changes by operation

The first change compares the new result with `73b6fbe2f`. The cumulative
change compares it with the published `45f2dbfb` result. Negative means
less. A missing or zero denominator gives `n/a`.
Historical medians are rounded, especially for submicrosecond operations.
Percentages use the available precision before display rounding.

| Operation | Historical | Before | After | This change | Cumulative |
| --- | ---: | ---: | ---: | ---: | ---: |
| `aggregate/minimal-1000/flat/import` | n/a | 2.178112 | 2.070633 | -4.9% | n/a |
| `aggregate/minimal-1000/flat/index` | n/a | 0.065114 | 0.064188 | -1.4% | n/a |
| `aggregate/minimal-1000/flat/lookup` | n/a | 0.004993 | 0.004709 | -5.7% | n/a |
| `aggregate/minimal-1000/flat/parse` | n/a | 2.097035 | 2.044337 | -2.5% | n/a |
| `aggregate/minimal-1000/nested/import` | n/a | 2.229051 | 2.081302 | -6.6% | n/a |
| `aggregate/minimal-1000/nested/index` | n/a | 0.078999 | 0.078911 | -0.1% | n/a |
| `aggregate/minimal-1000/nested/lookup` | n/a | 0.005082 | 0.004847 | -4.6% | n/a |
| `aggregate/minimal-1000/nested/parse` | n/a | 2.094432 | 2.006400 | -4.2% | n/a |
| `aggregate/signed-400/flat/import` | n/a | 4.332932 | 4.100990 | -5.4% | n/a |
| `aggregate/signed-400/flat/index` | n/a | 0.022112 | 0.021962 | -0.7% | n/a |
| `aggregate/signed-400/flat/lookup` | n/a | 0.006445 | 0.006221 | -3.5% | n/a |
| `aggregate/signed-400/flat/parse` | n/a | 1.507881 | 1.442108 | -4.4% | n/a |
| `aggregate/signed-400/nested/import` | n/a | 4.434175 | 4.346482 | -2.0% | n/a |
| `aggregate/signed-400/nested/index` | n/a | 0.028060 | 0.028384 | +1.2% | n/a |
| `aggregate/signed-400/nested/lookup` | n/a | 0.006641 | 0.006564 | -1.2% | n/a |
| `aggregate/signed-400/nested/parse` | n/a | 1.503510 | 1.504777 | +0.1% | n/a |
| `artifact/roundtrip` | 1.832 | 2.128706 | 1.410800 | -33.7% | -23.0% |
| `attribute-query/build` | 0.005598 | 0.005788 | 0.004909 | -15.2% | -12.3% |
| `attribute-query/finish` | 0.019 | 0.020827 | 0.016556 | -20.5% | -12.9% |
| `binding/base64` | 0.005122 | 0.005155 | 0.005162 | +0.1% | +0.8% |
| `binding/deflate` | 0.009533 | 0.009753 | 0.009751 | >-0.1% | +2.3% |
| `binding/inflate` | 0.004450 | 0.004444 | 0.004416 | -0.6% | -0.8% |
| `cache/duplicate-10000` | 0.000108 | 0.000123 | 0.000100 | -18.9% | -7.6% |
| `cache/expire-10000` | 0.502 | 0.678851 | 0.462238 | -31.9% | -7.9% |
| `cache/insert-pair` | 0.000231 | 0.000255 | 0.000208 | -18.4% | -9.9% |
| `crypto/decrypt` | 1.125 | 1.067568 | 1.056139 | -1.1% | -6.1% |
| `crypto/encrypt` | 0.087 | 0.081120 | 0.079648 | -1.8% | -8.5% |
| `crypto/sign` | 1.013 | 1.007730 | 0.998968 | -0.9% | -1.4% |
| `crypto/verify` | 0.048 | 0.047740 | 0.047499 | -0.5% | -1.0% |
| `discovery/request` | 0.000168 | 0.000190 | 0.000164 | -13.3% | -2.2% |
| `discovery/response` | 0.000070 | 0.000074 | 0.000066 | -11.2% | -6.1% |
| `finish/ecdsa-p256` | 0.299 | 0.253805 | 0.215695 | -15.0% | -27.9% |
| `finish/encrypted-assertion` | 1.537 | 1.581721 | 1.318802 | -16.6% | -14.2% |
| `finish/encrypted-attributes` | 3.766 | 4.108887 | 3.527207 | -14.2% | -6.3% |
| `finish/encrypted-name-id` | 1.592 | 1.637422 | 1.385597 | -15.4% | -13.0% |
| `finish/groups-100` | 1.255 | 0.714590 | 0.603247 | -15.6% | -51.9% |
| `finish/groups-500` | 5.225 | 2.709343 | 2.270180 | -16.2% | -56.6% |
| `finish/rsa` | 0.262 | 0.206265 | 0.165884 | -19.6% | -36.7% |
| `finish/simple-sign` | 0.213 | 0.155860 | 0.123129 | -21.0% | -42.2% |
| `finish/two-signatures` | 0.358 | 0.292706 | 0.240976 | -17.7% | -32.7% |
| `issue/ecdsa-p256` | 0.232 | 0.240518 | 0.218623 | -9.1% | -5.8% |
| `issue/encrypted-assertion` | 1.320 | 1.320634 | 1.150868 | -12.9% | -12.8% |
| `issue/encrypted-attributes` | 1.496 | 1.575503 | 1.255338 | -20.3% | -16.1% |
| `issue/encrypted-name-id` | 1.330 | 1.487316 | 1.151684 | -22.6% | -13.4% |
| `issue/groups-100` | 1.692 | 1.588926 | 1.264347 | -20.4% | -25.3% |
| `issue/groups-500` | 2.918 | 2.480462 | 2.083230 | -16.0% | -28.6% |
| `issue/rsa` | 1.424 | 1.330133 | 1.061774 | -20.2% | -25.4% |
| `issue/simple-sign` | 1.258 | 1.278284 | 1.016260 | -20.5% | -19.2% |
| `issue/two-signatures` | 2.358 | 2.507989 | 2.138401 | -14.7% | -9.3% |
| `keys/cert` | 0.010 | 0.010229 | 0.011006 | +7.6% | +10.1% |
| `keys/private` | 0.065 | 0.066781 | 0.065281 | -2.2% | +0.4% |
| `login/encrypted-assertion` | 2.916 | 3.078510 | 2.513595 | -18.4% | -13.8% |
| `login/rsa` | 1.608 | 1.695957 | 1.274963 | -24.8% | -20.7% |
| `login/signed-request` | 2.826 | 2.792813 | 2.346132 | -16.0% | -17.0% |
| `login/two-signatures` | 2.704 | 2.891551 | 2.438006 | -15.7% | -9.8% |
| `logout/post` | 2.688 | 2.932166 | 2.307543 | -21.3% | -14.2% |
| `logout/redirect` | 2.567 | 2.733250 | 2.243909 | -17.9% | -12.6% |
| `metadata/aggregate-1000` | 2.435 | 2.713021 | 2.106351 | -22.4% | -13.5% |
| `metadata/build-idp` | 0.243 | 0.245310 | 0.218186 | -11.1% | -10.2% |
| `metadata/cached-mdq` | 0.000002 | 0.000002 | 0.000002 | -20.4% | -3.0% |
| `metadata/idp` | 0.021 | 0.025050 | 0.020830 | -16.8% | -0.8% |
| `metadata/lookup-1000` | 0.005459 | 0.005950 | 0.004826 | -18.9% | -11.6% |
| `metadata/sign` | 1.427 | 1.775180 | 1.251555 | -29.5% | -12.3% |
| `metadata/sp` | 0.014 | 0.017775 | 0.014810 | -16.7% | +5.8% |
| `metadata/verify` | 0.113 | 0.137140 | 0.102527 | -25.2% | -9.3% |
| `name-id-management/redirect-roundtrip` | 2.854 | 3.272806 | 2.230318 | -31.9% | -21.9% |
| `parse/groups-100` | 0.123 | 0.099001 | 0.091688 | -7.4% | -25.5% |
| `parse/groups-500` | 0.538 | 0.424506 | 0.382341 | -9.9% | -28.9% |
| `parse/rsa` | 0.020 | 0.016395 | 0.015623 | -4.7% | -21.9% |
| `parse/signatures-1` | 0.015 | 0.014299 | 0.013874 | -3.0% | -7.5% |
| `parse/signatures-2` | 0.020 | 0.019204 | 0.018258 | -4.9% | -8.7% |
| `pending/load` | 0.000379 | 0.000431 | 0.000386 | -10.4% | +1.9% |
| `pending/save` | 0.000265 | 0.000300 | 0.000268 | -10.8% | +1.0% |
| `post/render-html` | 0.007758 | 0.008096 | 0.007325 | -9.5% | -5.6% |
| `post/resolve-idp` | 0.238 | 0.233994 | 0.170106 | -27.3% | -28.5% |
| `post/signatures-1` | 0.277 | 0.184557 | 0.153379 | -16.9% | -44.6% |
| `post/signatures-2` | 0.319 | 0.276487 | 0.222214 | -19.6% | -30.3% |
| `receive/post-signed` | 0.096 | 0.111699 | 0.091354 | -18.2% | -4.8% |
| `receive/post-unsigned` | 0.013 | 0.012517 | 0.010733 | -14.3% | -17.4% |
| `receive/redirect-signed` | 0.070 | 0.084056 | 0.070308 | -16.4% | +0.4% |
| `receive/redirect-unsigned` | 0.018 | 0.019752 | 0.015608 | -21.0% | -13.3% |
| `receive/simple-sign` | 0.065 | 0.071133 | 0.063975 | -10.1% | -1.6% |
| `redirect/signed` | 1.218 | 1.354338 | 1.037481 | -23.4% | -14.8% |
| `redirect/unsigned` | 0.016 | 0.018407 | 0.016292 | -11.5% | +1.8% |
| `reject/base64` | 0.000195 | 0.000227 | 0.000194 | -14.5% | -0.5% |
| `reject/replay` | 0.224 | 0.199967 | 0.152615 | -23.7% | -31.9% |
| `reject/signature` | 0.123 | 0.134979 | 0.107216 | -20.6% | -12.8% |
| `request/post-signed` | 1.208 | 1.320602 | 1.034654 | -21.7% | -14.3% |
| `request/post-unsigned` | 0.002595 | 0.003333 | 0.002661 | -20.2% | +2.5% |
| `request/simple-sign` | 1.190 | 1.190898 | 1.013375 | -14.9% | -14.8% |
| `verify/groups-100` | 0.295 | 0.235001 | 0.224260 | -4.6% | -24.0% |
| `verify/groups-500` | 1.015 | 0.815128 | 0.758693 | -6.9% | -25.3% |
| `verify/rsa` | 0.109 | 0.102702 | 0.085738 | -16.5% | -21.3% |
| `verify/signatures-1` | 0.086 | 0.088446 | 0.087378 | -1.2% | +1.6% |
| `verify/signatures-2` | 0.171 | 0.140435 | 0.135099 | -3.8% | -21.0% |
| `xml/extract` | 0.029 | 0.027792 | 0.026113 | -6.0% | -10.0% |
| `xml/extract-groups-100` | 0.254 | 0.196951 | 0.178219 | -9.5% | -29.8% |
| `xml/extract-groups-500` | 0.876 | 0.858361 | 0.767711 | -10.6% | -12.4% |
| `xml/extract-rsa` | 0.037 | 0.029596 | 0.028472 | -3.8% | -23.0% |
| `xml/fields` | 0.001705 | 0.001381 | 0.001305 | -5.5% | -23.5% |
| `xml/fields-groups-100` | 0.004609 | 0.001311 | 0.001284 | -2.0% | -72.1% |
| `xml/fields-groups-500` | 0.011 | 0.001308 | 0.001266 | -3.2% | -88.5% |
| `xml/fields-rsa` | 0.002122 | 0.001309 | 0.001333 | +1.8% | -37.2% |
| `xml/profile` | 0.007072 | 0.007599 | 0.007157 | -5.8% | +1.2% |
| `xml/profile-groups-100` | 0.039 | 0.033542 | 0.033348 | -0.6% | -14.5% |
| `xml/profile-groups-500` | 0.137 | 0.134223 | 0.133892 | -0.2% | -2.3% |
| `xml/profile-rsa` | 0.009195 | 0.008046 | 0.007851 | -2.4% | -14.6% |
| `xml/status` | 0.003839 | 0.004084 | 0.003838 | -6.0% | >-0.1% |
| `xml/status-groups-100` | 0.029 | 0.025081 | 0.024809 | -1.1% | -14.5% |
| `xml/status-groups-500` | 0.108 | 0.108443 | 0.105361 | -2.8% | -2.4% |
| `xml/status-rsa` | 0.005044 | 0.004334 | 0.004224 | -2.5% | -16.2% |
