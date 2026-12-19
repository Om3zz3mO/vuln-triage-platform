# Audit sampling simulation

Dismissed CVEs at the 5% review budget on the test set: 60,413, of which 138 are KEV positives (0.23%). Strata are shares of the dismissed items by score, nearest the cutoff first. Each row is 4000 simulated audits drawn without replacement from the real labels. The interval is an approximate stratified normal interval and is unreliable at small counts, which the coverage column shows.

## Where the misses are

| stratum | share of dismissed | CVEs | positives | miss rate % | share of all misses % |
|---|---|---|---|---|---|
| 1 (nearest cutoff) | 0.0300 | 1812.0000 | 27.0000 | 1.4901 | 19.5652 |
| 2 | 0.0700 | 4229.0000 | 45.0000 | 1.0641 | 32.6087 |
| 3 | 0.2000 | 12083.0000 | 47.0000 | 0.3890 | 34.0580 |
| 4 (lowest scores) | 0.7000 | 42289.0000 | 19.0000 | 0.0449 | 13.7681 |

## Simulated audits

| scheme | audits | mean estimate % | true % | spread (SD) % | relative spread | audits finding 0 misses | interval covers truth | median interval width % |
|---|---|---|---|---|---|---|---|---|
| proportional (= random) | 200.0000 | 0.2287 | 0.2284 | 0.3368 | 1.4743 | 0.6290 | 1.0000 | 1.3219 |
| proportional (= random) | 400.0000 | 0.2257 | 0.2284 | 0.2360 | 1.0332 | 0.4025 | 1.0000 | 1.0680 |
| proportional (= random) | 800.0000 | 0.2262 | 0.2284 | 0.1688 | 0.7388 | 0.1605 | 0.9995 | 0.7233 |
| equal | 200.0000 | 0.2342 | 0.2284 | 0.3047 | 1.3337 | 0.2147 | 1.0000 | 2.1550 |
| equal | 400.0000 | 0.2275 | 0.2284 | 0.2087 | 0.9135 | 0.0420 | 1.0000 | 1.1943 |
| equal | 800.0000 | 0.2246 | 0.2284 | 0.1425 | 0.6239 | 0.0020 | 1.0000 | 0.7332 |
| near-cutoff heavy | 200.0000 | 0.2241 | 0.2284 | 0.3927 | 1.7190 | 0.1258 | 1.0000 | 4.8499 |
| near-cutoff heavy | 400.0000 | 0.2203 | 0.2284 | 0.2624 | 1.1487 | 0.0112 | 1.0000 | 2.5616 |
| near-cutoff heavy | 800.0000 | 0.2354 | 0.2284 | 0.2067 | 0.9048 | 0.0003 | 1.0000 | 1.4201 |
