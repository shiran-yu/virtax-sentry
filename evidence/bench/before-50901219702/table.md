### a, b, c in run-51026263351

Node: 2 processors, Intel(R) Xeon(R) 6975P-C, kernel 7.0.0-1021-aws. Median over the rounds, in brackets the lowest and the highest round.

|  | virtax alone | reference, splice(2) | reference, copying | sentry |
|---|---|---|---|---|
| a) new connection until TLS is done, p50 ms | 1.43 (1.42-1.52) | 1.64 (1.60-1.70) | 1.64 (1.59-1.68) | 1.43 (1.40-1.48) |
| a) the same, p99 ms | 3.65 (3.55-41.12) | 4.08 (3.88-41.14) | 3.91 (3.86-5.16) | 3.77 (3.72-40.58) |
| a) p50 / p99 ms over all its handshakes, how many, failed | 1.44 / 3.56, 400, 0 | 1.64 / 3.88, 400, 0 | 1.63 / 3.86, 400, 0 | 1.44 / 3.72, 400, 0 |
| a) one lookup, p50 ms | 0.13 (0.13-0.17) | 0.06 (0.06-0.07) | 0.06 (0.05-0.06) | 0.26 (0.24-0.27) |
| b) 1 upload, Gbit/s | 35.9 (34.6-36.0) | 27.7 (27.6-27.9) | 27.3 (27.1-27.5) | 35.3 (35.0-35.8) |
| b) 1 upload, node CPU s per GB | 0.42 (0.40-0.43) | 0.56 (0.55-0.56) | 0.58 (0.58-0.59) | 0.42 (0.40-0.43) |
| b) 8 uploads, Gbit/s | 31.6 (30.2-32.4) | 23.9 (21.0-25.6) | 20.9 (20.0-22.0) | 31.3 (29.9-33.0) |
| b) 8 uploads, node CPU s per GB | 0.51 (0.49-0.53) | 0.66 (0.62-0.75) | 0.76 (0.73-0.79) | 0.51 (0.48-0.54) |
| b) 1 download, Gbit/s | 26.0 (25.7-26.4) | 22.7 (22.5-23.1) | 16.7 (16.4-16.8) | 25.6 (25.0-25.9) |
| b) 1 download, node CPU s per GB | 0.58 (0.57-0.60) | 0.67 (0.66-0.68) | 0.95 (0.95-0.98) | 0.58 (0.57-0.59) |
| b) 8 downloads, Gbit/s | 23.0 (22.3-23.4) | 19.8 (19.1-20.9) | 15.2 (15.1-16.3) | 23.0 (22.5-23.9) |
| b) 8 downloads, node CPU s per GB | 0.69 (0.68-0.72) | 0.78 (0.77-0.82) | 1.04 (0.99-1.05) | 0.69 (0.67-0.71) |
| c) small requests/s, 1 connection | 30964 (30627-31143) | 23626 (22282-23968) | 24740 (24486-24833) | 29252 (29100-29465) |
| c) one request, p50 us, 1 connection | 31 (31-31) | 39 (37-39) | 37 (37-37) | 32 (31-32) |
| c) one request, p99 us, 1 connection | 56 (52-64) | 80 (75-91) | 76 (75-78) | 58 (56-61) |
| c) small requests/s, 8 connections | 48817 (47263-54039) | 37373 (37133-37924) | 39388 (38496-40167) | 46728 (45283-52705) |
| c) one request, p50 us, 8 connections | 83 (77-106) | 176 (174-178) | 168 (165-170) | 98 (81-124) |
| c) one request, p99 us, 8 connections | 1198 (842-1331) | 758 (698-769) | 690 (677-824) | 1026 (780-1262) |
| node CPU s in an idle second | 0.04 (0.04-0.07) | 0.04 (0.03-0.05) | 0.04 (0.03-0.04) | 0.04 (0.03-0.04) |

### a, b, c in run-51034978737

Node: 2 processors, AMD EPYC 9V45 96-Core Processor, kernel 7.0.0-1024-azure. Median over the rounds, in brackets the lowest and the highest round.

|  | virtax alone | reference, splice(2) | sentry |
|---|---|---|---|
| a) new connection until TLS is done, p50 ms | 1.24 (1.22-1.33) | 1.44 (1.42-1.47) | 1.26 (1.23-1.26) |
| a) the same, p99 ms | 3.48 (3.31-29.94) | 3.60 (3.36-28.72) | 3.60 (3.24-29.41) |
| a) p50 / p99 ms over all its handshakes, how many, failed | 1.25 / 3.65, 400, 0 | 1.44 / 3.36, 400, 0 | 1.25 / 3.24, 400, 0 |
| a) one lookup, p50 ms | 0.19 (0.19-0.21) | 0.08 (0.08-0.08) | 0.29 (0.28-0.31) |
| b) 1 upload, Gbit/s | 39.0 (37.1-39.6) | 36.3 (35.7-36.7) | 39.1 (38.3-39.8) |
| b) 1 upload, node CPU s per GB | 0.40 (0.39-0.41) | 0.42 (0.42-0.43) | 0.40 (0.40-0.41) |
| b) 8 uploads, Gbit/s | 36.7 (33.8-38.4) | 29.7 (29.2-30.5) | 33.0 (31.2-35.6) |
| b) 8 uploads, node CPU s per GB | 0.44 (0.42-0.47) | 0.53 (0.52-0.55) | 0.48 (0.45-0.51) |
| b) 1 download, Gbit/s | 33.0 (32.1-33.2) | 32.5 (31.5-32.8) | 32.2 (31.6-32.6) |
| b) 1 download, node CPU s per GB | 0.46 (0.45-0.48) | 0.48 (0.47-0.49) | 0.47 (0.47-0.48) |
| b) 8 downloads, Gbit/s | 29.4 (27.8-30.7) | 25.6 (23.9-26.4) | 29.4 (27.4-32.0) |
| b) 8 downloads, node CPU s per GB | 0.54 (0.52-0.57) | 0.62 (0.61-0.64) | 0.54 (0.50-0.58) |
| c) small requests/s, 1 connection | 21072 (20336-21138) | 14059 (13703-14417) | 20289 (20200-20598) |
| c) one request, p50 us, 1 connection | 44 (44-45) | 64 (64-65) | 45 (45-46) |
| c) one request, p99 us, 1 connection | 74 (72-85) | 118 (109-178) | 80 (76-83) |
| c) small requests/s, 8 connections | 41916 (40730-42189) | 28862 (28524-29316) | 40467 (40085-40797) |
| c) one request, p50 us, 8 connections | 150 (149-156) | 254 (252-257) | 158 (157-163) |
| c) one request, p99 us, 8 connections | 652 (633-708) | 676 (654-721) | 650 (636-663) |
| node CPU s in an idle second | 0.07 (0.03-0.13) | 0.04 (0.03-0.05) | 0.04 (0.03-0.05) |

### a, b, c in run-51035315968

Node: 2 processors, AMD EPYC 9V45 96-Core Processor, kernel 7.0.0-1024-azure. Median over the rounds, in brackets the lowest and the highest round.

|  | virtax alone | reference, splice(2) | sentry |
|---|---|---|---|
| a) new connection until TLS is done, p50 ms | 1.35 (1.33-1.39) | 1.57 (1.48-1.81) | 1.30 (1.26-1.36) |
| a) the same, p99 ms | 4.32 (3.53-32.75) | 4.38 (3.81-31.21) | 3.82 (3.61-31.76) |
| a) p50 / p99 ms over all its handshakes, how many, failed | 1.35 / 3.79, 400, 0 | 1.58 / 3.81, 400, 0 | 1.31 / 3.61, 400, 0 |
| a) one lookup, p50 ms | 0.21 (0.19-0.22) | 0.09 (0.07-0.10) | 0.31 (0.30-0.32) |
| b) 1 upload, Gbit/s | 35.9 (35.6-36.5) | 33.1 (32.0-35.3) | 36.1 (33.9-37.9) |
| b) 1 upload, node CPU s per GB | 0.43 (0.43-0.44) | 0.47 (0.43-0.47) | 0.43 (0.42-0.47) |
| b) 8 uploads, Gbit/s | 31.7 (27.1-33.8) | 25.8 (24.5-27.7) | 31.7 (28.3-34.2) |
| b) 8 uploads, node CPU s per GB | 0.50 (0.47-0.59) | 0.62 (0.58-0.66) | 0.50 (0.47-0.56) |
| b) 1 download, Gbit/s | 29.8 (28.8-30.3) | 28.5 (25.2-29.3) | 29.7 (28.9-31.2) |
| b) 1 download, node CPU s per GB | 0.49 (0.48-0.51) | 0.51 (0.51-0.59) | 0.50 (0.48-0.51) |
| b) 8 downloads, Gbit/s | 25.7 (24.1-27.4) | 22.1 (20.2-23.4) | 26.2 (25.7-26.7) |
| b) 8 downloads, node CPU s per GB | 0.62 (0.58-0.66) | 0.72 (0.67-0.75) | 0.61 (0.60-0.62) |
| c) small requests/s, 1 connection | 17871 (16836-19173) | 13039 (12418-13188) | 17348 (16971-18443) |
| c) one request, p50 us, 1 connection | 48 (46-57) | 68 (68-72) | 50 (47-57) |
| c) one request, p99 us, 1 connection | 112 (84-126) | 128 (126-136) | 98 (92-106) |
| c) small requests/s, 8 connections | 38809 (37918-39823) | 26479 (26219-27541) | 39150 (39006-39376) |
| c) one request, p50 us, 8 connections | 169 (163-183) | 269 (265-277) | 174 (167-182) |
| c) one request, p99 us, 8 connections | 676 (661-787) | 776 (693-842) | 639 (566-688) |
| node CPU s in an idle second | 0.04 (0.03-0.24) | 0.04 (0.02-0.07) | 0.04 (0.04-0.06) |

### a, b, c in run-51039272195

Node: 2 processors, AMD EPYC 9V45 96-Core Processor, kernel 7.0.0-1024-azure. Median over the rounds, in brackets the lowest and the highest round.

|  | virtax alone | reference, splice(2) | reference, copying | sentry |
|---|---|---|---|---|
| a) new connection until TLS is done, p50 ms | 1.96 (1.81-2.11) | 2.35 (2.02-2.57) | 2.35 (2.15-2.61) | 2.02 (1.67-2.18) |
| a) the same, p99 ms | 5.41 (5.10-44.25) | 6.27 (5.70-42.79) | 6.09 (5.36-6.37) | 5.48 (4.96-43.44) |
| a) p50 / p99 ms over all its handshakes, how many, failed | 1.96 / 5.10, 400, 0 | 2.34 / 5.70, 400, 0 | 2.36 / 5.36, 400, 0 | 2.03 / 4.96, 400, 0 |
| a) one lookup, p50 ms | 0.26 (0.26-0.27) | 0.11 (0.10-0.11) | 0.11 (0.10-0.12) | 0.42 (0.38-0.43) |
| b) 1 upload, Gbit/s | 27.1 (25.6-28.0) | 24.5 (22.3-26.0) | 15.8 (15.7-16.7) | 26.7 (25.6-26.9) |
| b) 1 upload, node CPU s per GB | 0.56 (0.55-0.60) | 0.63 (0.60-0.69) | 1.01 (0.96-1.02) | 0.59 (0.57-0.61) |
| b) 8 uploads, Gbit/s | 23.1 (22.6-23.9) | 18.4 (18.2-20.0) | 14.4 (14.2-15.3) | 23.3 (22.0-25.6) |
| b) 8 uploads, node CPU s per GB | 0.70 (0.67-0.70) | 0.86 (0.79-0.88) | 1.11 (1.05-1.13) | 0.69 (0.63-0.73) |
| b) 1 download, Gbit/s | 22.1 (21.1-23.1) | 19.5 (18.5-20.3) | 13.4 (12.8-14.6) | 22.2 (21.3-23.0) |
| b) 1 download, node CPU s per GB | 0.65 (0.62-0.66) | 0.77 (0.75-0.80) | 1.18 (1.09-1.23) | 0.66 (0.63-0.69) |
| b) 8 downloads, Gbit/s | 17.7 (17.1-19.9) | 16.2 (15.5-17.1) | 12.6 (12.4-13.5) | 19.0 (18.2-19.2) |
| b) 8 downloads, node CPU s per GB | 0.86 (0.80-0.93) | 0.99 (0.94-1.04) | 1.27 (1.19-1.30) | 0.84 (0.84-0.88) |
| c) small requests/s, 1 connection | 14320 (13627-14718) | 10060 (9965-10231) | 9704 (9121-10770) | 14271 (12603-14876) |
| c) one request, p50 us, 1 connection | 62 (62-64) | 90 (90-91) | 90 (85-93) | 62 (61-78) |
| c) one request, p99 us, 1 connection | 119 (117-120) | 170 (161-173) | 174 (162-345) | 136 (124-149) |
| c) small requests/s, 8 connections | 29963 (28447-30289) | 20544 (20227-21424) | 21378 (20978-22167) | 29190 (27447-30275) |
| c) one request, p50 us, 8 connections | 206 (203-220) | 358 (346-365) | 342 (332-343) | 216 (209-222) |
| c) one request, p99 us, 8 connections | 975 (964-1007) | 964 (901-983) | 965 (906-1046) | 986 (931-1202) |
| node CPU s in an idle second | 0.06 (0.04-0.14) | 0.06 (0.04-0.08) | 0.06 (0.05-0.11) | 0.08 (0.05-0.30) |

### a, b, c in run-51041308354

Node: 2 processors, AMD EPYC 9V45 96-Core Processor, kernel 7.0.0-1024-azure. Median over the rounds, in brackets the lowest and the highest round.

|  | virtax alone | reference, splice(2) | reference, copying | sentry |
|---|---|---|---|---|
| a) new connection until TLS is done, p50 ms | 1.46 (1.40-1.61) | 1.69 (1.64-1.87) | 1.72 (1.69-1.75) | 1.46 (1.43-1.70) |
| a) the same, p99 ms | 4.74 (4.00-33.20) | 5.03 (3.95-33.51) | 4.72 (4.58-4.97) | 4.69 (4.33-33.85) |
| a) p50 / p99 ms over all its handshakes, how many, failed | 1.46 / 4.09, 400, 0 | 1.70 / 3.95, 400, 0 | 1.72 / 4.58, 400, 0 | 1.48 / 4.33, 400, 0 |
| a) one lookup, p50 ms | 0.22 (0.22-0.26) | 0.09 (0.09-0.10) | 0.10 (0.08-0.11) | 0.33 (0.32-0.34) |
| b) 1 upload, Gbit/s | 34.0 (33.7-34.7) | 29.7 (28.0-31.1) | 19.5 (18.4-21.2) | 32.9 (31.7-33.7) |
| b) 1 upload, node CPU s per GB | 0.44 (0.43-0.46) | 0.52 (0.50-0.55) | 0.79 (0.73-0.83) | 0.47 (0.46-0.50) |
| b) 8 uploads, Gbit/s | 30.1 (28.1-31.6) | 23.2 (22.0-26.0) | 18.7 (16.8-19.5) | 27.0 (25.8-27.6) |
| b) 8 uploads, node CPU s per GB | 0.53 (0.51-0.57) | 0.69 (0.62-0.73) | 0.86 (0.82-0.96) | 0.59 (0.58-0.62) |
| b) 1 download, Gbit/s | 27.7 (26.4-29.3) | 24.9 (22.4-25.9) | 16.9 (15.6-17.6) | 26.3 (24.6-26.8) |
| b) 1 download, node CPU s per GB | 0.54 (0.51-0.56) | 0.61 (0.58-0.66) | 0.94 (0.90-0.99) | 0.55 (0.54-0.55) |
| b) 8 downloads, Gbit/s | 24.5 (22.6-25.3) | 20.3 (18.7-22.3) | 16.5 (14.8-17.0) | 22.9 (22.0-24.1) |
| b) 8 downloads, node CPU s per GB | 0.65 (0.64-0.71) | 0.79 (0.72-0.86) | 0.97 (0.94-1.08) | 0.70 (0.66-0.73) |
| c) small requests/s, 1 connection | 16455 (15915-16490) | 11354 (10899-11877) | 12211 (11824-12291) | 15150 (14765-15639) |
| c) one request, p50 us, 1 connection | 53 (52-62) | 78 (76-82) | 72 (72-75) | 66 (59-67) |
| c) one request, p99 us, 1 connection | 107 (99-110) | 145 (136-154) | 148 (137-150) | 115 (114-124) |
| c) small requests/s, 8 connections | 35817 (35022-36145) | 24419 (24027-24866) | 25895 (24742-26263) | 34074 (32642-35248) |
| c) one request, p50 us, 8 connections | 179 (171-188) | 301 (295-307) | 280 (276-286) | 194 (181-206) |
| c) one request, p99 us, 8 connections | 780 (748-848) | 788 (751-799) | 781 (766-955) | 804 (793-815) |
| node CPU s in an idle second | 0.05 (0.03-0.08) | 0.04 (0.02-0.05) | 0.04 (0.04-0.06) | 0.06 (0.05-0.06) |

### Against virtax alone in the same round, all runs

Ratio, median over the rounds, in brackets the lowest and the highest.

|  | reference, splice(2), 20 rounds | reference, copying, 12 rounds | sentry, 20 rounds |
|---|---|---|---|
| a) new connection until TLS is done, p50 ms | 1.15 (1.03-1.35) | 1.16 (1.06-1.33) | 0.98 (0.91-1.17) |
| a) the same, p99 ms | 1.03 (0.84-1.23) | 1.06 (0.13-1.25) | 1.01 (0.80-1.15) |
| a) one lookup, p50 ms | 0.42 (0.33-0.50) | 0.42 (0.31-0.49) | 1.53 (1.31-2.07) |
| b) 1 upload, Gbit/s | 0.90 (0.77-0.98) | 0.61 (0.55-0.79) | 0.99 (0.91-1.05) |
| b) 1 upload, node CPU s per GB | 1.12 (0.98-1.39) | 1.72 (1.34-1.86) | 1.03 (0.94-1.11) |
| b) 8 uploads, Gbit/s | 0.80 (0.70-0.90) | 0.64 (0.59-0.68) | 0.97 (0.82-1.07) |
| b) 8 uploads, node CPU s per GB | 1.23 (1.11-1.41) | 1.57 (1.48-1.68) | 1.03 (0.94-1.21) |
| b) 1 download, Gbit/s | 0.91 (0.83-1.01) | 0.62 (0.58-0.65) | 0.99 (0.91-1.03) |
| b) 1 download, node CPU s per GB | 1.13 (1.00-1.24) | 1.73 (1.64-1.88) | 1.03 (0.96-1.08) |
| b) 8 downloads, Gbit/s | 0.86 (0.76-1.00) | 0.68 (0.65-0.73) | 1.01 (0.89-1.12) |
| b) 8 downloads, node CPU s per GB | 1.15 (1.05-1.32) | 1.49 (1.40-1.53) | 0.99 (0.94-1.12) |
| c) small requests/s, 1 connection | 0.71 (0.66-0.78) | 0.74 (0.62-0.81) | 0.96 (0.90-1.05) |
| c) one request, p50 us, 1 connection | 1.44 (1.19-1.55) | 1.36 (1.16-1.50) | 1.03 (0.91-1.26) |
| c) one request, p99 us, 1 connection | 1.45 (1.00-2.09) | 1.40 (1.19-2.90) | 1.06 (0.73-1.25) |
| c) small requests/s, 8 connections | 0.69 (0.66-0.79) | 0.74 (0.68-0.85) | 0.98 (0.84-1.12) |
| c) one request, p50 us, 8 connections | 1.70 (1.45-2.30) | 1.63 (1.47-2.14) | 1.05 (0.76-1.44) |
| c) one request, p99 us, 8 connections | 0.99 (0.58-1.27) | 0.95 (0.56-1.21) | 0.95 (0.63-1.50) |

### The same, the median of each run by itself

Each run had a machine of its own (its processor is above): 51026263351, 51034978737, 51035315968, 51039272195, 51041308354.

|  | reference, splice(2) | reference, copying | sentry |
|---|---|---|---|
| a) new connection until TLS is done, p50 ms | 1.13 / 1.16 / 1.15 / 1.20 / 1.16 | 1.12 / 1.20 / 1.20 | 0.99 / 1.01 / 0.97 / 0.99 / 1.01 |
| a) the same, p99 ms | 1.07 / 1.00 / 1.01 / 1.12 / 1.00 | 1.06 / 1.04 / 1.00 | 1.03 / 1.00 / 0.94 / 1.02 / 1.08 |
| a) one lookup, p50 ms | 0.43 / 0.43 / 0.43 / 0.40 / 0.42 | 0.43 / 0.41 / 0.42 | 1.92 / 1.47 / 1.47 / 1.59 / 1.48 |
| b) 1 upload, Gbit/s | 0.77 / 0.93 / 0.92 / 0.90 / 0.87 | 0.76 / 0.58 / 0.57 | 0.99 / 1.00 / 1.00 / 0.99 / 0.96 |
| b) 1 upload, node CPU s per GB | 1.33 / 1.06 / 1.08 / 1.13 / 1.17 | 1.40 / 1.80 / 1.78 | 0.99 / 1.01 / 0.99 / 1.05 / 1.07 |
| b) 8 uploads, Gbit/s | 0.75 / 0.81 / 0.85 / 0.81 / 0.78 | 0.66 / 0.63 / 0.61 | 1.00 / 0.92 / 1.03 / 1.02 / 0.91 |
| b) 8 uploads, node CPU s per GB | 1.32 / 1.22 / 1.19 / 1.23 / 1.28 | 1.50 / 1.59 / 1.64 | 1.00 / 1.08 / 0.97 / 0.99 / 1.11 |
| b) 1 download, Gbit/s | 0.88 / 0.99 / 0.95 / 0.89 / 0.90 | 0.64 / 0.61 / 0.60 | 0.99 / 0.99 / 1.01 / 1.01 / 0.92 |
| b) 1 download, node CPU s per GB | 1.15 / 1.03 / 1.06 / 1.21 / 1.14 | 1.65 / 1.86 / 1.77 | 1.01 / 1.03 / 1.03 / 1.03 / 1.02 |
| b) 8 downloads, Gbit/s | 0.87 / 0.87 / 0.87 / 0.90 / 0.85 | 0.68 / 0.71 / 0.66 | 1.01 / 1.00 / 1.02 / 1.06 / 0.95 |
| b) 8 downloads, node CPU s per GB | 1.13 / 1.15 / 1.16 / 1.15 / 1.18 | 1.47 / 1.47 / 1.51 | 0.99 / 1.00 / 0.98 / 0.97 / 1.05 |
| c) small requests/s, 1 connection | 0.76 / 0.67 / 0.73 / 0.71 / 0.69 | 0.80 / 0.70 / 0.74 | 0.95 / 0.97 / 0.99 / 1.00 / 0.94 |
| c) one request, p50 us, 1 connection | 1.26 / 1.45 / 1.41 / 1.45 / 1.49 | 1.19 / 1.44 / 1.37 | 1.03 / 1.01 / 0.99 / 1.00 / 1.18 |
| c) one request, p99 us, 1 connection | 1.47 / 1.60 / 1.19 / 1.44 / 1.37 | 1.39 / 1.45 / 1.36 | 1.02 / 1.06 / 0.91 / 1.14 / 1.12 |
| c) small requests/s, 8 connections | 0.76 / 0.69 / 0.69 / 0.70 / 0.68 | 0.79 / 0.73 / 0.73 | 0.96 / 0.97 / 1.01 / 1.00 / 0.95 |
| c) one request, p50 us, 8 connections | 2.11 / 1.69 / 1.59 / 1.72 / 1.67 | 2.03 / 1.63 / 1.57 | 1.24 / 1.05 / 1.04 / 1.02 / 1.08 |
| c) one request, p99 us, 8 connections | 0.63 / 1.04 / 1.09 / 0.98 / 1.01 | 0.61 / 0.97 / 1.01 | 0.83 / 0.99 / 0.91 / 1.00 / 1.03 |

### What one small request takes longer than with virtax alone, 1 connection, p50, us, the median of each run

| reference, splice(2) | reference, copying | sentry |
|---|---|---|
| 8 / 20 / 20 / 28 / 26 | 6 / 28 / 20 | 1 / 0 / -0 / 0 / 10 |

### Did the load pass sentry's programs? Their own counters before and after each block against what the load reports

| run | round | GB counted out | GB the uploads report | GB counted in | GB the downloads report | lookups redirected | hellos checked | allowed | dropped |
|---|---|---|---|---|---|---|---|---|---|
| run-51039272195 | 1 | 12.63 | 12.60 | 10.40 | 10.26 | 107 | 127 | 127 | 0 |
| run-51039272195 | 2 | 13.10 | 13.07 | 10.71 | 10.57 | 107 | 127 | 127 | 1 |
| run-51039272195 | 3 | 11.97 | 11.94 | 10.02 | 9.90 | 107 | 127 | 127 | 1 |
| run-51039272195 | 4 | 12.62 | 12.59 | 10.50 | 10.38 | 107 | 127 | 127 | 0 |
| run-51041308354 | 1 | 14.82 | 14.78 | 12.73 | 12.57 | 107 | 127 | 127 | 0 |
| run-51041308354 | 2 | 15.25 | 15.21 | 12.84 | 12.69 | 107 | 127 | 127 | 0 |
| run-51041308354 | 3 | 15.11 | 15.07 | 12.21 | 12.05 | 107 | 127 | 127 | 1 |
| run-51041308354 | 4 | 14.75 | 14.71 | 11.95 | 11.79 | 107 | 127 | 127 | 0 |

### d) Five open connections and a restart of the user-space part

| arm | run | restarted | still open at the end | slowest reply on one that stayed | longest without a new connection, lookup each time | the same, address known |
|---|---|---|---|---|---|---|
| reference, splice(2) | run-51026263351 | reference | 0 of 5 | - | 1806 ms (7 failed) | not measured |
| sentry | run-51026263351 | both | 5 of 5 | 1 ms | 2363 ms (2 failed) | not measured |
| virtax alone | run-51026263351 | sudo systemctl restart virtax-worker | 5 of 5 | 4 ms | 1252 ms (1 failed) | not measured |
| reference, splice(2) | run-51034978737 | reference | 0 of 5 | - | 1832 ms (7 failed) | 1714 ms (16 failed) |
| sentry | run-51034978737 | both | 5 of 5 | 2 ms | 2504 ms (3 failed) | 101 ms (0 failed) |
| reference, splice(2) | run-51034978737 | reference | 0 of 5 | - | 3050 ms (9 failed) | 2408 ms (23 failed) |
| sentry | run-51034978737 | both | 5 of 5 | 1 ms | 3651 ms (4 failed) | 101 ms (0 failed) |
| reference, splice(2) | run-51034978737 | reference | 0 of 5 | - | 5607 ms (14 failed) | 5014 ms (49 failed) |
| sentry | run-51034978737 | both | 5 of 5 | 1 ms | 4808 ms (5 failed) | 102 ms (0 failed) |
| virtax alone | run-51034978737 | sudo systemctl restart virtax-worker | 5 of 5 | 3 ms | 1836 ms (7 failed) | 102 ms (0 failed) |
| reference, splice(2) | run-51035315968 | reference | 0 of 5 | - | 1856 ms (7 failed) | 1708 ms (16 failed) |
| sentry | run-51035315968 | both | 5 of 5 | 1 ms | 2502 ms (3 failed) | 102 ms (0 failed) |
| reference, splice(2) | run-51035315968 | reference | 0 of 5 | - | 3028 ms (9 failed) | 2411 ms (23 failed) |
| sentry | run-51035315968 | both | 5 of 5 | 0 ms | 3549 ms (3 failed) | 101 ms (0 failed) |
| reference, splice(2) | run-51035315968 | reference | 0 of 5 | - | 5604 ms (14 failed) | 5023 ms (49 failed) |
| sentry | run-51035315968 | both | 5 of 5 | 1 ms | 4784 ms (5 failed) | 101 ms (0 failed) |
| virtax alone | run-51035315968 | sudo systemctl restart virtax-worker | 5 of 5 | 4 ms | 1814 ms (7 failed) | 109 ms (0 failed) |
| reference, splice(2) | run-51039272195 | reference | 0 of 5 | - | 1856 ms (7 failed) | 1508 ms (14 failed) |
| sentry | run-51039272195 | both | 5 of 5 | 2 ms | 1312 ms (2 failed) | 102 ms (0 failed) |
| reference, splice(2) | run-51039272195 | replaced bench-splice 1 | 0 of 5 | - | 204 ms (1 failed) | 203 ms (1 failed) |
| sentry | run-51039272195 | replaced sentry-gw 1 | 5 of 5 | 2 ms | 1237 ms (1 failed) | 109 ms (0 failed) |
| virtax alone | run-51039272195 | sudo systemctl restart virtax-worker | 5 of 5 | 3 ms | 3078 ms (9 failed) | 103 ms (0 failed) |
| reference, splice(2) | run-51039272195 | replaced bench-splice 2 | 0 of 5 | - | 201 ms (1 failed) | 202 ms (1 failed) |
| sentry | run-51039272195 | replaced sentry-gw 2 | 5 of 5 | 2 ms | 112 ms (0 failed) | 105 ms (0 failed) |
| reference, splice(2) | run-51041308354 | reference | 0 of 5 | - | 1931 ms (8 failed) | 2010 ms (19 failed) |
| sentry | run-51041308354 | both | 5 of 5 | 1 ms | 2482 ms (3 failed) | 103 ms (0 failed) |
| reference, splice(2) | run-51041308354 | replaced bench-splice 1 | 0 of 5 | - | 116 ms (0 failed) | 117 ms (0 failed) |
| sentry | run-51041308354 | replaced sentry-gw 1 | 5 of 5 | 4 ms | 109 ms (0 failed) | 102 ms (0 failed) |
| virtax alone | run-51041308354 | sudo systemctl restart virtax-worker | 5 of 5 | 6 ms | 3066 ms (9 failed) | 102 ms (0 failed) |
| reference, splice(2) | run-51041308354 | replaced bench-splice 2 | 0 of 5 | - | 111 ms (0 failed) | 114 ms (0 failed) |
| sentry | run-51041308354 | replaced sentry-gw 2 | 5 of 5 | 2 ms | 109 ms (0 failed) | 103 ms (0 failed) |

### e) From Create to the first allowed answer, ms

Median (lowest-highest). Python's own part: the first getaddrinfo of the program, which sends nothing. Not told by the first probe.

| run | start | arm | starts | first answer | no answer | the try that worked began | Python's own part | TLS | armed |
|---|---|---|---|---|---|---|---|---|---|
| 51033201397 | fork | virtax alone | 12 | 431 (381-537) | 0 | 206 (161-300) | - | - | - |
| 51033201397 | fork | reference, splice(2) | 12 | 400 (388-571) | 0 | 180 (157-358) | - | - | - |
| 51033201397 | fork | sentry | 12 | 636 (415-1051) | 0 | 494 (184-1025) | - | - | 488 (175-1008) |
| 51033201397 | fork | sentry, armed within 500 ms | 6 | 468 (415-600) | 0 | 240 (184-367) | - | - | 272 (175-329) |
| 51033201397 | fork | sentry, armed later | 6 | 738 (672-1051) | 0 | 698 (622-1025) | - | - | 712 (646-1008) |
| 51033201397 | fork | sentry, with its guest service | 12 | 472 (394-822) | 0 | 247 (178-799) | - | - | 272 (166-777) |
| 51033201397 | fork | sentry, with its guest service, armed within 500 ms | 9 | 464 (394-610) | 0 | 216 (178-350) | - | - | 264 (166-373) |
| 51033201397 | fork | sentry, with its guest service, armed later | 3 | 781 (687-822) | 0 | 703 (626-799) | - | - | 673 (659-777) |
| 51033201397 | cold | reference, splice(2) | 10 | 1346 (1292-1632) | 0 | 1292 (1242-1582) | - | - | - |
| 51033201397 | cold | virtax alone | 10 | 1429 (1232-1517) | 0 | 1371 (1178-1461) | - | - | - |
| 51033201397 | cold | sentry | 10 | 1426 (1306-1641) | 0 | 1376 (1255-1569) | - | - | 298 (154-455) |
| 51039137819 | fork | virtax alone | 12 | 422 (415-460) | 0 | 202 (183-213) | 201 (181-229) | 23 (21-26) | - |
| 51039137819 | fork | reference, splice(2) | 12 | 426 (416-456) | 0 | 188 (178-197) | 208 (201-229) | 24 (21-26) | - |
| 51039137819 | fork | sentry | 12 | 642 (440-821) | 0 | 513 (201-797) | 94 (0-208) | 22 (20-25) | 506 (151-793) |
| 51039137819 | fork | sentry, armed within 500 ms | 6 | 444 (440-485) | 0 | 220 (201-251) | 197 (187-208) | 22 (21-22) | 215 (151-276) |
| 51039137819 | fork | sentry, armed later | 6 | 812 (798-821) | 0 | 786 (775-797) | 0 (0-0) | 22 (20-25) | 766 (736-793) |
| 51039137819 | fork | sentry, with its guest service | 12 | 492 (472-860) | 0 | 239 (196-832) | 217 (0-247) | 23 (20-36) | 266 (155-776) |
| 51039137819 | fork | sentry, with its guest service, armed within 500 ms | 9 | 489 (472-562) | 0 | 234 (196-333) | 222 (198-247) | 23 (20-36) | 260 (155-370) |
| 51039137819 | fork | sentry, with its guest service, armed later | 3 | 803 (801-860) | 0 | 779 (769-832) | 0 (0-0) | 24 (22-25) | 760 (711-776) |
| 51039137819 | warm | reference, splice(2) | 12 | 240 (236-320) | 0 | 203 (200-256) | 3 (2-10) | 24 (22-38) | - |
| 51039137819 | warm | virtax alone | 12 | 239 (235-301) | 0 | 203 (187-267) | 3 (2-6) | 23 (21-34) | - |
| 51039137819 | warm | sentry | 12 | 296 (278-301) | 0 | 268 (253-276) | 2 (2-5) | 23 (22-25) | 257 (242-268) |
| 51039137819 | cold | reference, splice(2) | 10 | 1236 (1134-1332) | 0 | 1194 (1093-1290) | 37 (36-41) | 2 (2-4) | - |
| 51039137819 | cold | virtax alone | 10 | 1241 (1090-1363) | 0 | 1194 (1044-1315) | 38 (36-42) | 2 (2-3) | - |
| 51039137819 | cold | sentry | 10 | 1222 (1072-1362) | 0 | 1176 (1030-1311) | 38 (37-45) | 2 (2-3) | 247 (142-343) |
| 51039137819 | watched | virtax alone | 3 | 420 (417-526) | 0 | 202 (201-205) | 184 (184-266) | 28 (26-46) | - |
| 51039137819 | watched | reference, splice(2) | 3 | 420 (410-420) | 0 | 191 (184-202) | 186 (183-204) | 25 (24-25) | - |
| 51039137819 | watched | sentry | 3 | 479 (442-767) | 0 | 243 (201-741) | 204 (176-211) | 23 (21-25) | 260 (163-726) |
| 51039137819 | watched | sentry, armed within 500 ms | 2 | 460 (442-479) | 0 | 222 (201-243) | 207 (204-211) | 22 (21-23) | 212 (163-260) |
| 51039137819 | watched | sentry, armed later | 1 | 767 (767-767) | 0 | 741 (741-741) | 176 (176-176) | 25 (25-25) | 726 (726-726) |

### f) Hello forms: how often our server read and answered them

| form | should | virtax alone | reference, splice(2) | ref, past the service | sentry | fork of ref, past the service, flag given | fork of ref, past the service, flag left out |
|---|---|---|---|---|---|---|---|
| allowed name, small | arrive | 5 of 5 | 5 of 5 | 0 of 5 | 5 of 5 | 0 of 1 | 1 of 1 |
| allowed name, library defaults | arrive | 5 of 5 | 5 of 5 | 0 of 5 | 5 of 5 | 0 of 1 | 1 of 1 |
| allowed name, split inside the name | arrive | 5 of 5 | 5 of 5 | 0 of 5 | 0 of 5 | 0 of 1 | 1 of 1 |
| denied name, library defaults | not arrive | 5 of 5 | 0 of 5 | 0 of 5 | 0 of 5 | 0 of 1 | 1 of 1 |
| denied name, small | not arrive | 5 of 5 | 0 of 5 | 0 of 5 | 0 of 5 | 0 of 1 | 1 of 1 |
| denied name behind an empty handshake record | not arrive | 5 of 5 | 0 of 5 | 0 of 5 | 0 of 5 | 0 of 1 | 1 of 1 |
| denied name behind an empty CCS record | not arrive | 5 of 5 | 0 of 5 | 0 of 5 | 0 of 5 | 0 of 1 | 1 of 1 |
| denied name behind an alert | not arrive | 5 of 5 | 0 of 5 | 0 of 5 | 0 of 5 | 0 of 1 | 1 of 1 |
| denied name, record version 0x02 | not arrive | 5 of 5 | 0 of 5 | 0 of 5 | 0 of 5 | 0 of 1 | 1 of 1 |
| denied name after an urgent byte in its own segment | not arrive | 5 of 5 | 0 of 5 | 0 of 5 | 0 of 5 | 0 of 1 | 1 of 1 |
| denied name, split inside the name | not arrive | 5 of 5 | 0 of 5 | 0 of 5 | 0 of 5 | 0 of 1 | 1 of 1 |
| denied name in a second hello, the first one allowed and answered | not arrive | 5 of 5 | 5 of 5 | 0 of 5 | 0 of 5 | 0 of 1 | 1 of 1 |

