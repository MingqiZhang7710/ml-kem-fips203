# Fuzzing campaign 20261212-1230 - finished

- start: 2026-12-12T12:30:10+08:00
- hours: 24
- parallel jobs: 15
- seconds per harness: 86400
- harnesses: decaps_512 decaps_768 decaps_1024 ek_512 ek_768 ek_1024 dk_512 dk_768 dk_1024 roundtrip_512 roundtrip_768 roundtrip_1024 diff_512 diff_768 diff_1024
- cpu: AMD Ryzen 7 8845H w/ Radeon 780M Graphics (16 threads)
- clang: Ubuntu clang version 14.0.0-1ubuntu1.1
- sanitizers: address, undefined
- end: 2026-12-13T12:30:16+08:00
- wall clock: 24h 0m
- cpu-hours (harness-seconds / 3600): 360
- updated: 2026-12-13T12:30:16+08:00

| Harness | Status | Executions | Exec/s | Corpus | Crashes |
|---|---|---:|---:|---:|---:|
| decaps_512 | done | 18310384 | 211 | 1 | 0 |
| decaps_768 | done | 12566989 | 145 | 1 | 0 |
| decaps_1024 | done | 8141052 | 94 | 1 | 0 |
| ek_512 | done | 58105034 | 672 | 118 | 0 |
| ek_768 | done | 35956057 | 416 | 109 | 0 |
| ek_1024 | done | 27637156 | 319 | 85 | 0 |
| dk_512 | done | 23761058 | 275 | 82 | 0 |
| dk_768 | done | 15693269 | 181 | 112 | 0 |
| dk_1024 | done | 8967382 | 103 | 109 | 0 |
| roundtrip_512 | done | 5720937 | 66 | 83 | 0 |
| roundtrip_768 | done | 3593715 | 41 | 105 | 0 |
| roundtrip_1024 | done | 2350125 | 27 | 58 | 0 |
| diff_512 | done | 15940040 | 184 | 159 | 0 |
| diff_768 | done | 10920531 | 126 | 153 | 0 |
| diff_1024 | done | 7664184 | 88 | 203 | 0 |

Total executions: 255327913

Crash inputs (if any) are in crashes/. Reproduce one with:
`/home/zmq/mlkem-fuzz/build/fuzz_<harness> crashes/<file>`
