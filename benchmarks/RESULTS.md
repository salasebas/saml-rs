# SAML operation timings

Median milliseconds per operation (1,000 ms = 1 second). Parentheses show
the minimum and maximum across runs or batches. A dash means no
comparable measurement. Components overlap with complete flows.

See the [inputs, environment and comparison limits](README.md).

## Local exchanges

| Operation | saml-rs | Gamlastan | Crewjam | OpenSAML |
| --- | ---: | ---: | ---: | ---: |
| `artifact/roundtrip` | 1.701 (1.617–1.784) | — | — | — |
| `login/encrypted-assertion` | 2.924 (2.862–2.986) | — | — | — |
| `login/rsa` | 1.524 (1.513–1.534) | — | — | — |
| `login/signed-request` | 2.745 (2.739–2.751) | — | — | — |
| `login/two-signatures` | 2.699 (2.679–2.718) | — | — | — |
| `logout/post` | 2.631 (2.622–2.641) | — | — | — |
| `logout/redirect` | 2.529 (2.518–2.539) | — | — | — |
| `name-id-management/redirect-roundtrip` | 2.547 (2.509–2.584) | — | — | — |

## Requests and responses

| Operation | saml-rs | Gamlastan | Crewjam | OpenSAML |
| --- | ---: | ---: | ---: | ---: |
| `finish/ecdsa-p256` | 0.286 (0.286–0.287) | — | — | — |
| `finish/encrypted-assertion` | 1.518 (1.509–1.527) | — | 1.199 (1.193–1.205) | — |
| `finish/encrypted-attributes` | 3.703 (3.668–3.739) | — | — | — |
| `finish/encrypted-name-id` | 1.577 (1.562–1.591) | — | — | — |
| `finish/groups-100` | 1.142 (1.141–1.143) | 0.126 (0.125–0.127) | 1.800 (1.758–1.820) | — |
| `finish/groups-500` | 4.678 (4.677–4.680) | 0.411 (0.410–0.413) | 7.392 (7.381–7.435) | — |
| `finish/rsa` | 0.246 (0.242–0.250) | 0.054 (0.054–0.055) | 0.368 (0.368–0.369) | — |
| `finish/simple-sign` | 0.193 (0.192–0.194) | — | — | — |
| `finish/two-signatures` | 0.342 (0.341–0.342) | 0.103 (0.102–0.103) | 0.633 (0.632–0.638) | — |
| `issue/ecdsa-p256` | 0.222 (0.222–0.222) | — | — | — |
| `issue/encrypted-assertion` | 1.307 (1.303–1.311) | — | — | — |
| `issue/encrypted-attributes` | 1.438 (1.430–1.445) | — | — | — |
| `issue/encrypted-name-id` | 1.350 (1.308–1.391) | — | — | — |
| `issue/groups-100` | 1.533 (1.526–1.540) | 1.169 (1.161–1.178) | — | — |
| `issue/groups-500` | 2.678 (2.676–2.681) | 1.726 (1.722–1.730) | — | — |
| `issue/rsa` | 1.238 (1.223–1.252) | 1.025 (1.019–1.030) | — | — |
| `issue/simple-sign` | 1.245 (1.232–1.258) | — | — | — |
| `issue/two-signatures` | 2.295 (2.292–2.299) | 2.057 (2.057–2.057) | — | — |
| `post/render-html` | 0.007036 (0.006884–0.007188) | — | — | — |
| `post/resolve-idp` | 0.236 (0.236–0.236) | — | — | — |
| `post/signatures-1` | 0.221 (0.220–0.222) | 0.053 (0.053–0.053) | 0.352 (0.347–0.355) | — |
| `post/signatures-2` | 0.315 (0.314–0.316) | 0.101 (0.101–0.102) | 0.602 (0.602–0.646) | — |
| `receive/post-signed` | 0.096 (0.096–0.097) | — | — | — |
| `receive/post-unsigned` | 0.014 (0.014–0.014) | — | — | — |
| `receive/redirect-signed` | 0.070 (0.070–0.070) | — | — | — |
| `receive/redirect-unsigned` | 0.018 (0.018–0.018) | — | — | — |
| `receive/simple-sign` | 0.065 (0.065–0.065) | — | — | — |
| `redirect/signed` | 1.194 (1.183–1.205) | 1.003 (0.998–1.007) | 0.733 (0.730–0.736) | — |
| `redirect/unsigned` | 0.016 (0.015–0.016) | 0.009159 (0.009157–0.009160) | 0.102 (0.102–0.103) | — |
| `reject/base64` | 0.000193 (0.000189–0.000196) | — | — | — |
| `reject/replay` | 0.221 (0.220–0.222) | — | — | — |
| `reject/signature` | 0.118 (0.118–0.119) | — | — | — |
| `request/post-signed` | 1.199 (1.199–1.200) | — | — | — |
| `request/post-unsigned` | 0.002588 (0.002563–0.002612) | — | — | — |
| `request/simple-sign` | 1.167 (1.161–1.173) | — | — | — |

## Metadata, storage and other protocols

| Operation | saml-rs | Gamlastan | Crewjam | OpenSAML |
| --- | ---: | ---: | ---: | ---: |
| `attribute-query/build` | 0.004866 (0.004837–0.004894) | — | — | — |
| `attribute-query/finish` | 0.016 (0.016–0.017) | — | — | — |
| `cache/duplicate-10000` | 0.000109 (0.000106–0.000112) | — | — | — |
| `cache/expire-10000` | 0.439 (0.438–0.440) | — | — | — |
| `cache/insert-pair` | 0.000205 (0.000201–0.000208) | — | — | — |
| `discovery/request` | 0.000158 (0.000155–0.000161) | — | — | — |
| `discovery/response` | 0.000061 (0.000061–0.000062) | — | — | — |
| `metadata/aggregate-1000` | 2.110 (2.091–2.128) | 0.692 (0.689–0.694) | — | — |
| `metadata/build-idp` | 0.209 (0.209–0.210) | — | — | — |
| `metadata/cached-mdq` | 0.000003 (0.000002–0.000003) | — | — | — |
| `metadata/idp` | 0.020 (0.020–0.021) | 0.003113 (0.003072–0.003153) | 0.095 (0.095–0.096) | 0.013 (0.013–0.013) |
| `metadata/lookup-1000` | 0.004863 (0.004829–0.004896) | — | — | — |
| `metadata/sign` | 1.232 (1.213–1.250) | — | — | — |
| `metadata/sp` | 0.014 (0.014–0.014) | 0.002106 (0.002088–0.002124) | 0.065 (0.065–0.066) | 0.009985 (0.009909–0.010060) |
| `metadata/verify` | 0.099 (0.099–0.100) | — | — | — |
| `pending/load` | 0.000375 (0.000372–0.000378) | — | — | — |
| `pending/save` | 0.000269 (0.000265–0.000273) | — | — | — |

## Individual components

| Operation | saml-rs | Gamlastan | Crewjam | OpenSAML |
| --- | ---: | ---: | ---: | ---: |
| `binding/base64` | 0.004490 (0.004479–0.004574) | 0.002764 (0.002337–0.003192) | — | — |
| `binding/deflate` | 0.009159 (0.009111–0.009176) | 0.008727 (0.008624–0.008830) | — | — |
| `binding/inflate` | 0.004218 (0.004203–0.004270) | 0.004147 (0.004128–0.004166) | — | — |
| `crypto/decrypt` | 1.048 (1.044–1.050) | — | — | — |
| `crypto/encrypt` | 0.079 (0.079–0.080) | — | — | — |
| `crypto/sign` | 0.988 (0.987–0.989) | 0.993 (0.982–1.003) | — | — |
| `crypto/verify` | 0.047 (0.047–0.049) | 0.029 (0.029–0.029) | — | — |
| `keys/cert` | 0.009978 (0.009946–0.010001) | 0.009901 (0.009740–0.010062) | — | — |
| `keys/private` | 0.065 (0.065–0.070) | 0.064 (0.063–0.065) | — | — |
| `parse/signatures-1` | 0.015 (0.014–0.015) | 0.003983 (0.003983–0.003983) | 0.041 (0.041–0.041) | 0.024 (0.023–0.024) |
| `parse/signatures-2` | 0.019 (0.019–0.019) | 0.005346 (0.005213–0.005480) | 0.058 (0.058–0.058) | 0.028 (0.028–0.029) |
| `verify/signatures-1` | 0.084 (0.084–0.085) | 0.050 (0.049–0.050) | — | 0.053 (0.053–0.053) |
| `verify/signatures-2` | 0.134 (0.133–0.138) | 0.097 (0.096–0.097) | — | 0.091 (0.091–0.091) |
| `xml/extract` | 0.027 (0.026–0.027) | — | — | — |
| `xml/fields` | 0.001736 (0.001729–0.001877) | — | — | — |
| `xml/profile` | 0.007142 (0.007109–0.007175) | — | — | — |
| `xml/status` | 0.003836 (0.003832–0.003863) | — | — | — |
