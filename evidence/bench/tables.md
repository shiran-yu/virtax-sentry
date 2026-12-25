### a, b, c in run-51674695227

Node: 2 processors, INTEL(R) XEON(R) PLATINUM 8573C, kernel 7.0.0-1024-azure. Median over the rounds, in brackets the lowest and the highest round.

|  | virtax alone | reference, splice(2) | reference, copying | sentry |
|---|---|---|---|---|
| a) new connection until TLS is done, p50 ms | 1.99 (1.87-2.15) | 2.72 (2.16-2.78) | 3.07 (2.59-3.19) | 2.21 (1.98-2.40) |
| a) the same, p99 ms | 6.24 (5.23-39.55) | 5.92 (5.54-38.09) | 6.17 (5.65-6.69) | 5.84 (4.57-43.83) |
| a) p50 / p99 ms over all its handshakes, how many, failed | 1.98 / 5.31, 400, 0 | 2.41 / 5.54, 400, 0 | 3.07 / 5.92, 400, 0 | 2.08 / 5.36, 400, 0 |
| a) one lookup, p50 ms | 0.23 (0.21-0.25) | 0.09 (0.08-0.11) | 0.09 (0.08-0.10) | 1.41 (1.33-1.52) |
| b) 1 upload, Gbit/s | 23.2 (22.2-26.1) | 20.7 (20.1-22.0) | 17.2 (16.4-18.3) | 23.5 (21.9-25.1) |
| b) 1 upload, node CPU s per GB | 0.58 (0.50-0.60) | 0.70 (0.68-0.73) | 0.87 (0.83-0.91) | 0.61 (0.57-0.63) |
| b) 8 uploads, Gbit/s | 27.8 (26.2-28.2) | 24.7 (23.2-25.3) | 19.4 (18.2-19.8) | 27.2 (25.3-27.5) |
| b) 8 uploads, node CPU s per GB | 0.57 (0.57-0.61) | 0.65 (0.63-0.69) | 0.83 (0.81-0.89) | 0.59 (0.58-0.63) |
| b) 1 download, Gbit/s | 20.1 (18.3-20.6) | 18.7 (17.6-19.4) | 16.1 (16.0-16.4) | 18.2 (17.9-18.7) |
| b) 1 download, node CPU s per GB | 0.70 (0.68-0.74) | 0.75 (0.74-0.78) | 0.98 (0.95-0.99) | 0.76 (0.74-0.77) |
| b) 8 downloads, Gbit/s | 21.1 (20.8-22.2) | 19.4 (19.0-19.8) | 15.0 (14.6-15.5) | 19.9 (18.6-20.5) |
| b) 8 downloads, node CPU s per GB | 0.75 (0.72-0.76) | 0.82 (0.80-0.83) | 1.07 (1.03-1.09) | 0.80 (0.78-0.87) |
| c) small requests/s, 1 connection | 15767 (15203-16212) | 14777 (13258-15071) | 15321 (15087-15486) | 16728 (16136-17752) |
| c) one request, p50 us, 1 connection | 60 (56-62) | 58 (58-59) | 56 (56-56) | 52 (49-53) |
| c) one request, p99 us, 1 connection | 111 (108-124) | 144 (139-460) | 144 (124-146) | 116 (114-120) |
| c) small requests/s, 8 connections | 42324 (41886-42699) | 28351 (27852-29037) | 29285 (27625-30030) | 40187 (38460-40619) |
| c) one request, p50 us, 8 connections | 104 (96-108) | 213 (211-216) | 200 (200-201) | 123 (115-148) |
| c) one request, p99 us, 8 connections | 1174 (1100-1254) | 1382 (1319-1467) | 1398 (1231-1624) | 1026 (984-1085) |
| node CPU s in an idle second | 0.05 (0.04-0.21) | 0.04 (0.03-0.24) | 0.04 (0.03-0.04) | 0.07 (0.05-0.07) |

### Against virtax alone in the same round, all runs

Ratio, median over the rounds, in brackets the lowest and the highest.

|  | reference, splice(2), 4 rounds | reference, copying, 4 rounds | sentry, 4 rounds |
|---|---|---|---|
| a) new connection until TLS is done, p50 ms | 1.37 (1.00-1.46) | 1.53 (1.25-1.67) | 1.12 (0.92-1.28) |
| a) the same, p99 ms | 1.01 (0.84-1.10) | 0.95 (0.16-1.28) | 0.98 (0.77-1.18) |
| a) one lookup, p50 ms | 0.38 (0.34-0.55) | 0.38 (0.34-0.48) | 6.34 (5.54-6.65) |
| b) 1 upload, Gbit/s | 0.87 (0.84-0.93) | 0.76 (0.63-0.79) | 0.98 (0.94-1.06) |
| b) 1 upload, node CPU s per GB | 1.23 (1.15-1.36) | 1.47 (1.40-1.84) | 1.06 (1.01-1.14) |
| b) 8 uploads, Gbit/s | 0.89 (0.88-0.90) | 0.69 (0.69-0.72) | 0.97 (0.95-0.99) |
| b) 8 uploads, node CPU s per GB | 1.13 (1.12-1.14) | 1.45 (1.40-1.46) | 1.03 (1.00-1.05) |
| b) 1 download, Gbit/s | 0.94 (0.85-1.04) | 0.81 (0.78-0.89) | 0.90 (0.87-1.03) |
| b) 1 download, node CPU s per GB | 1.07 (1.01-1.15) | 1.38 (1.33-1.45) | 1.09 (1.00-1.12) |
| b) 8 downloads, Gbit/s | 0.91 (0.90-0.93) | 0.71 (0.68-0.73) | 0.92 (0.89-0.98) |
| b) 8 downloads, node CPU s per GB | 1.10 (1.08-1.11) | 1.42 (1.37-1.48) | 1.09 (1.02-1.14) |
| c) small requests/s, 1 connection | 0.94 (0.83-0.98) | 0.98 (0.94-1.00) | 1.07 (1.04-1.11) |
| c) one request, p50 us, 1 connection | 0.96 (0.95-1.04) | 0.93 (0.90-1.00) | 0.87 (0.84-0.88) |
| c) one request, p99 us, 1 connection | 1.30 (1.12-4.26) | 1.22 (1.13-1.35) | 1.04 (0.97-1.06) |
| c) small requests/s, 8 connections | 0.67 (0.66-0.69) | 0.70 (0.65-0.71) | 0.95 (0.90-0.96) |
| c) one request, p50 us, 8 connections | 2.04 (1.96-2.25) | 1.92 (1.86-2.09) | 1.24 (1.08-1.37) |
| c) one request, p99 us, 8 connections | 1.18 (1.05-1.33) | 1.19 (1.12-1.30) | 0.86 (0.85-0.94) |

### The same, the median of each run by itself

Each run had a machine of its own (its processor is above): 51674695227.

|  | reference, splice(2) | reference, copying | sentry |
|---|---|---|---|
| a) new connection until TLS is done, p50 ms | 1.37 | 1.53 | 1.12 |
| a) the same, p99 ms | 1.01 | 0.95 | 0.98 |
| a) one lookup, p50 ms | 0.38 | 0.38 | 6.34 |
| b) 1 upload, Gbit/s | 0.87 | 0.76 | 0.98 |
| b) 1 upload, node CPU s per GB | 1.23 | 1.47 | 1.06 |
| b) 8 uploads, Gbit/s | 0.89 | 0.69 | 0.97 |
| b) 8 uploads, node CPU s per GB | 1.13 | 1.45 | 1.03 |
| b) 1 download, Gbit/s | 0.94 | 0.81 | 0.90 |
| b) 1 download, node CPU s per GB | 1.07 | 1.38 | 1.09 |
| b) 8 downloads, Gbit/s | 0.91 | 0.71 | 0.92 |
| b) 8 downloads, node CPU s per GB | 1.10 | 1.42 | 1.09 |
| c) small requests/s, 1 connection | 0.94 | 0.98 | 1.07 |
| c) one request, p50 us, 1 connection | 0.96 | 0.93 | 0.87 |
| c) one request, p99 us, 1 connection | 1.30 | 1.22 | 1.04 |
| c) small requests/s, 8 connections | 0.67 | 0.70 | 0.95 |
| c) one request, p50 us, 8 connections | 2.04 | 1.92 | 1.24 |
| c) one request, p99 us, 8 connections | 1.18 | 1.19 | 0.86 |

### What one small request takes longer than with virtax alone, 1 connection, p50, us, the median of each run

| reference, splice(2) | reference, copying | sentry |
|---|---|---|
| -2 | -4 | -8 |

### Did the load pass sentry's programs? Their own counters before and after each block against what the load reports

| run | round | GB counted out | GB the uploads report | GB counted in | GB the downloads report | lookups redirected | hellos checked | allowed | dropped |
|---|---|---|---|---|---|---|---|---|---|
| run-51674695227 | 1 | 12.67 | 12.64 | 9.78 | 9.63 | 107 | 127 | 127 | 1 |
| run-51674695227 | 2 | 12.97 | 12.93 | 9.63 | 9.46 | 107 | 127 | 127 | 0 |
| run-51674695227 | 3 | 12.55 | 12.52 | 9.52 | 9.35 | 107 | 127 | 127 | 0 |
| run-51674695227 | 4 | 12.40 | 12.37 | 9.77 | 9.62 | 107 | 127 | 127 | 0 |

### d) Five open connections and a restart of the user-space part

| arm | run | restarted | still open at the end | slowest reply on one that stayed | longest without a new connection, lookup each time | the same, address known |
|---|---|---|---|---|---|---|
| reference, splice(2) | run-51674695227 | reference | 0 of 5 | - | 3086 ms (9 failed) | 2112 ms (20 failed) |
| sentry | run-51674695227 | both | 5 of 5 | 2 ms | 2369 ms (2 failed) | 104 ms (0 failed) |
| reference, splice(2) | run-51674695227 | replaced bench-splice 1 | 0 of 5 | - | 130 ms (0 failed) | 127 ms (0 failed) |
| sentry | run-51674695227 | replaced sentry-gw 1 | 5 of 5 | 2 ms | 2292 ms (11 failed) | 104 ms (0 failed) |
| virtax alone | run-51674695227 | sudo systemctl restart virtax-worker | 5 of 5 | 2 ms | 1840 ms (7 failed) | 105 ms (0 failed) |
| reference, splice(2) | run-51674695227 | replaced bench-splice 2 | 0 of 5 | - | 203 ms (1 failed) | 104 ms (0 failed) |
| sentry | run-51674695227 | replaced sentry-gw 2 | 5 of 5 | 1 ms | 2353 ms (12 failed) | 105 ms (0 failed) |

### e) From Create to the first allowed answer, ms

Median (lowest-highest). Python's own part: the first getaddrinfo of the program, which sends nothing. Not told by the first probe.

| run | start | arm | starts | first answer | no answer | the try that worked began | Python's own part | TLS | armed |
|---|---|---|---|---|---|---|---|---|---|
| 51673756392 | fork | virtax alone | 12 | 397 (384-426) | 0 | 186 (165-218) | 179 (172-194) | 24 (22-30) | - |
| 51673756392 | fork | reference, splice(2) | 12 | 408 (393-483) | 0 | 187 (167-202) | 190 (175-247) | 25 (21-28) | - |
| 51673756392 | fork | sentry | 12 | 433 (418-480) | 0 | 210 (188-221) | 181 (170-247) | 28 (25-30) | 136 (121-152) |
| 51673756392 | warm | reference, splice(2) | 12 | 214 (205-239) | 0 | 181 (174-190) | 3 (2-5) | 20 (19-28) | - |
| 51673756392 | warm | virtax alone | 12 | 214 (207-264) | 0 | 182 (177-228) | 3 (2-6) | 19 (19-22) | - |
| 51673756392 | warm | sentry | 12 | 262 (236-299) | 0 | 238 (205-279) | 2 (2-2) | 21 (19-27) | 134 (120-147) |
| 51673756392 | cold | reference, splice(2) | 10 | 1222 (1085-1336) | 0 | 1171 (1040-1284) | 42 (39-47) | 4 (2-4) | - |
| 51673756392 | cold | virtax alone | 10 | 1297 (1130-1359) | 0 | 1251 (1081-1299) | 43 (39-48) | 3 (2-6) | - |
| 51673756392 | cold | sentry | 10 | 1272 (1118-1384) | 0 | 1224 (1070-1339) | 41 (39-44) | 3 (2-3) | 108 (96-249) |
| 51673756392 | watched | virtax alone | 3 | 404 (385-411) | 0 | 165 (161-190) | 188 (182-204) | 28 (23-29) | - |
| 51673756392 | watched | reference, splice(2) | 3 | 409 (405-428) | 0 | 191 (178-193) | 183 (177-209) | 29 (29-32) | - |
| 51673756392 | watched | sentry | 3 | 454 (448-458) | 0 | 227 (213-231) | 190 (187-210) | 24 (22-26) | 145 (138-150) |

### f) Hello forms: how often our server read and answered them

| form | should | virtax alone | reference, splice(2) | ref, past the service | fork of ref, past the service, flag given | fork of ref, past the service, flag left out | sentry | fork of sentry, no order given |
|---|---|---|---|---|---|---|---|---|
| allowed name, small | arrive | 1 of 1 | 1 of 1 | 0 of 1 | 0 of 1 | 1 of 1 | 1 of 1 | 1 of 1 |
| allowed name, library defaults | arrive | 1 of 1 | 1 of 1 | 0 of 1 | 0 of 1 | 1 of 1 | 1 of 1 | 1 of 1 |
| allowed name, split inside the name | arrive | 1 of 1 | 1 of 1 | 0 of 1 | 0 of 1 | 1 of 1 | 1 of 1 | 1 of 1 |
| denied name, library defaults | not arrive | 1 of 1 | 0 of 1 | 0 of 1 | 0 of 1 | 1 of 1 | 0 of 1 | 0 of 1 |
| denied name, small | not arrive | 1 of 1 | 0 of 1 | 0 of 1 | 0 of 1 | 1 of 1 | 0 of 1 | 0 of 1 |
| denied name behind an empty handshake record | not arrive | 1 of 1 | 0 of 1 | 0 of 1 | 0 of 1 | 1 of 1 | 0 of 1 | 0 of 1 |
| denied name behind an empty CCS record | not arrive | 1 of 1 | 0 of 1 | 0 of 1 | 0 of 1 | 1 of 1 | 0 of 1 | 0 of 1 |
| denied name behind an alert | not arrive | 1 of 1 | 0 of 1 | 0 of 1 | 0 of 1 | 1 of 1 | 0 of 1 | 0 of 1 |
| denied name, record version 0x02 | not arrive | 1 of 1 | 0 of 1 | 0 of 1 | 0 of 1 | 1 of 1 | 0 of 1 | 0 of 1 |
| denied name after an urgent byte in its own segment | not arrive | 1 of 1 | 0 of 1 | 0 of 1 | 0 of 1 | 1 of 1 | 0 of 1 | 0 of 1 |
| denied name, split inside the name | not arrive | 1 of 1 | 0 of 1 | 0 of 1 | 0 of 1 | 1 of 1 | 0 of 1 | 0 of 1 |
| denied name in a second hello, the first one allowed and answered | not arrive | 1 of 1 | 1 of 1 | 0 of 1 | 0 of 1 | 1 of 1 | 0 of 1 | 0 of 1 |

