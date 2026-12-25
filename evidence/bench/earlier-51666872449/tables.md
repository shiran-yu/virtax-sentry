### a, b, c in earlier-51666872449

Node: 2 processors, Intel(R) Xeon(R) 6973P-C, kernel 7.0.0-1024-azure. Median over the rounds, in brackets the lowest and the highest round.

|  | virtax alone | reference, splice(2) | reference, copying | sentry |
|---|---|---|---|---|
| a) new connection until TLS is done, p50 ms | 1.60 (1.49-1.69) | 2.41 (1.99-2.71) | 2.43 (2.33-2.46) | 1.59 (1.57-1.60) |
| a) the same, p99 ms | 4.80 (4.33-40.88) | 5.83 (4.95-40.21) | 5.53 (4.92-6.97) | 4.57 (3.99-35.12) |
| a) p50 / p99 ms over all its handshakes, how many, failed | 1.58 / 5.03, 400, 0 | 2.39 / 5.61, 400, 0 | 2.40 / 5.46, 400, 0 | 1.59 / 4.17, 400, 0 |
| a) one lookup, p50 ms | 0.20 (0.16-0.25) | 0.08 (0.07-0.10) | 0.07 (0.07-0.07) | 1.07 (0.91-1.32) |
| b) 1 upload, Gbit/s | 26.7 (25.3-30.2) | 24.5 (22.0-26.2) | 17.4 (16.7-17.7) | 25.9 (24.0-28.3) |
| b) 1 upload, node CPU s per GB | 0.50 (0.46-0.53) | 0.60 (0.56-0.65) | 0.83 (0.82-0.87) | 0.52 (0.50-0.57) |
| b) 8 uploads, Gbit/s | 29.6 (28.5-30.8) | 26.5 (23.1-26.8) | 19.9 (18.8-20.6) | 29.1 (27.4-29.7) |
| b) 8 uploads, node CPU s per GB | 0.54 (0.52-0.57) | 0.60 (0.60-0.69) | 0.80 (0.78-0.85) | 0.55 (0.54-0.58) |
| b) 1 download, Gbit/s | 22.3 (20.4-23.0) | 20.3 (19.4-20.5) | 18.7 (18.0-19.1) | 20.8 (19.7-22.0) |
| b) 1 download, node CPU s per GB | 0.64 (0.63-0.71) | 0.69 (0.68-0.72) | 0.84 (0.82-0.87) | 0.68 (0.64-0.70) |
| b) 8 downloads, Gbit/s | 22.8 (21.1-23.8) | 18.1 (16.7-20.1) | 13.5 (13.4-15.2) | 21.1 (20.2-22.4) |
| b) 8 downloads, node CPU s per GB | 0.70 (0.68-0.76) | 0.89 (0.79-0.96) | 1.19 (1.05-1.19) | 0.75 (0.71-0.76) |
| c) small requests/s, 1 connection | 17735 (17116-18942) | 16655 (15972-16970) | 18155 (16517-18166) | 18130 (17403-19083) |
| c) one request, p50 us, 1 connection | 49 (46-51) | 50 (50-51) | 48 (47-50) | 46 (45-50) |
| c) one request, p99 us, 1 connection | 109 (100-117) | 131 (130-141) | 112 (107-130) | 110 (106-117) |
| c) small requests/s, 8 connections | 48573 (47733-50016) | 34632 (31913-34793) | 36118 (32269-36891) | 44996 (41245-48902) |
| c) one request, p50 us, 8 connections | 70 (66-72) | 174 (169-182) | 164 (164-185) | 92 (87-95) |
| c) one request, p99 us, 8 connections | 1288 (1262-1322) | 1105 (1059-1294) | 1072 (1052-1239) | 1144 (955-1323) |
| node CPU s in an idle second | 0.05 (0.04-0.05) | 0.04 (0.04-0.06) | 0.04 (0.03-0.11) | 0.05 (0.04-0.07) |

### Against virtax alone in the same round, all runs

Ratio, median over the rounds, in brackets the lowest and the highest.

|  | reference, splice(2), 4 rounds | reference, copying, 4 rounds | sentry, 4 rounds |
|---|---|---|---|
| a) new connection until TLS is done, p50 ms | 1.44 (1.33-1.76) | 1.49 (1.46-1.63) | 0.99 (0.95-1.07) |
| a) the same, p99 ms | 1.15 (0.98-1.28) | 1.10 (0.14-1.52) | 0.87 (0.83-1.15) |
| a) one lookup, p50 ms | 0.41 (0.32-0.53) | 0.37 (0.28-0.44) | 5.80 (4.26-6.23) |
| b) 1 upload, Gbit/s | 0.92 (0.73-1.03) | 0.65 (0.59-0.67) | 0.93 (0.86-1.12) |
| b) 1 upload, node CPU s per GB | 1.19 (1.05-1.39) | 1.65 (1.62-1.77) | 1.08 (0.94-1.13) |
| b) 8 uploads, Gbit/s | 0.87 (0.81-0.93) | 0.67 (0.65-0.70) | 0.99 (0.89-1.03) |
| b) 8 uploads, node CPU s per GB | 1.15 (1.07-1.22) | 1.50 (1.44-1.55) | 1.02 (0.96-1.12) |
| b) 1 download, Gbit/s | 0.91 (0.89-0.95) | 0.85 (0.82-0.88) | 0.94 (0.91-0.99) |
| b) 1 download, node CPU s per GB | 1.07 (1.02-1.09) | 1.30 (1.24-1.34) | 1.03 (0.99-1.08) |
| b) 8 downloads, Gbit/s | 0.78 (0.73-0.95) | 0.59 (0.57-0.72) | 0.91 (0.89-1.06) |
| b) 8 downloads, node CPU s per GB | 1.29 (1.05-1.38) | 1.71 (1.39-1.75) | 1.08 (0.94-1.11) |
| c) small requests/s, 1 connection | 0.93 (0.88-0.98) | 1.02 (0.87-1.06) | 1.03 (0.95-1.06) |
| c) one request, p50 us, 1 connection | 1.03 (0.98-1.09) | 0.98 (0.92-1.09) | 0.96 (0.92-1.02) |
| c) one request, p99 us, 1 connection | 1.22 (1.15-1.32) | 1.03 (0.91-1.30) | 1.02 (0.94-1.11) |
| c) small requests/s, 8 connections | 0.70 (0.67-0.72) | 0.73 (0.67-0.77) | 0.93 (0.86-0.98) |
| c) one request, p50 us, 8 connections | 2.55 (2.36-2.64) | 2.44 (2.34-2.57) | 1.32 (1.26-1.38) |
| c) one request, p99 us, 8 connections | 0.87 (0.82-0.98) | 0.83 (0.81-0.98) | 0.90 (0.74-1.00) |

### The same, the median of each run by itself

Each run had a machine of its own (its processor is above): ier-51666872449.

|  | reference, splice(2) | reference, copying | sentry |
|---|---|---|---|
| a) new connection until TLS is done, p50 ms | 1.44 | 1.49 | 0.99 |
| a) the same, p99 ms | 1.15 | 1.10 | 0.87 |
| a) one lookup, p50 ms | 0.41 | 0.37 | 5.80 |
| b) 1 upload, Gbit/s | 0.92 | 0.65 | 0.93 |
| b) 1 upload, node CPU s per GB | 1.19 | 1.65 | 1.08 |
| b) 8 uploads, Gbit/s | 0.87 | 0.67 | 0.99 |
| b) 8 uploads, node CPU s per GB | 1.15 | 1.50 | 1.02 |
| b) 1 download, Gbit/s | 0.91 | 0.85 | 0.94 |
| b) 1 download, node CPU s per GB | 1.07 | 1.30 | 1.03 |
| b) 8 downloads, Gbit/s | 0.78 | 0.59 | 0.91 |
| b) 8 downloads, node CPU s per GB | 1.29 | 1.71 | 1.08 |
| c) small requests/s, 1 connection | 0.93 | 1.02 | 1.03 |
| c) one request, p50 us, 1 connection | 1.03 | 0.98 | 0.96 |
| c) one request, p99 us, 1 connection | 1.22 | 1.03 | 1.02 |
| c) small requests/s, 8 connections | 0.70 | 0.73 | 0.93 |
| c) one request, p50 us, 8 connections | 2.55 | 2.44 | 1.32 |
| c) one request, p99 us, 8 connections | 0.87 | 0.83 | 0.90 |

### What one small request takes longer than with virtax alone, 1 connection, p50, us, the median of each run

| reference, splice(2) | reference, copying | sentry |
|---|---|---|
| 2 | -1 | -2 |

### Did the load pass sentry's programs? Their own counters before and after each block against what the load reports

| run | round | GB counted out | GB the uploads report | GB counted in | GB the downloads report | lookups redirected | hellos checked | allowed | dropped |
|---|---|---|---|---|---|---|---|---|---|
| earlier-51666872449 | 1 | 14.51 | 14.47 | 10.35 | 10.20 | 107 | 127 | 127 | 0 |
| earlier-51666872449 | 2 | 13.44 | 13.40 | 11.25 | 11.11 | 107 | 127 | 127 | 1 |
| earlier-51666872449 | 3 | 13.69 | 13.64 | 10.59 | 10.42 | 107 | 127 | 127 | 0 |
| earlier-51666872449 | 4 | 13.50 | 13.45 | 10.95 | 10.79 | 107 | 127 | 127 | 0 |

### d) Five open connections and a restart of the user-space part

| arm | run | restarted | still open at the end | slowest reply on one that stayed | longest without a new connection, lookup each time | the same, address known |
|---|---|---|---|---|---|---|
| reference, splice(2) | earlier-51666872449 | reference | 0 of 5 | - | 1827 ms (7 failed) | 1512 ms (14 failed) |
| sentry | earlier-51666872449 | both | 5 of 5 | 2 ms | 2406 ms (2 failed) | 103 ms (0 failed) |
| reference, splice(2) | earlier-51666872449 | replaced bench-splice 1 | 0 of 5 | - | 108 ms (0 failed) | 104 ms (0 failed) |
| sentry | earlier-51666872449 | replaced sentry-gw 1 | 5 of 5 | 11 ms | 2118 ms (10 failed) | 110 ms (0 failed) |
| virtax alone | earlier-51666872449 | sudo systemctl restart virtax-worker | 5 of 5 | 1 ms | 1815 ms (7 failed) | 113 ms (0 failed) |
| reference, splice(2) | earlier-51666872449 | replaced bench-splice 2 | 0 of 5 | - | 210 ms (1 failed) | 213 ms (1 failed) |
| sentry | earlier-51666872449 | replaced sentry-gw 2 | 5 of 5 | 2 ms | 2078 ms (9 failed) | 103 ms (0 failed) |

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

