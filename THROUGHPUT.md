# Roughtime response throughput

With a single worker, batching 256 requests increased RFC v1 signing throughput by **4.2×** over single requests on Apple M5 and **4.1×** on AWS Graviton2.
Experimental P-384 benefited far more from batching, reaching **22.0×** and **16.2×** its single-request rates on the two machines.

The [throughput benchmark](bench/load_test/sweep.clj) measures signed replies per second from [`server/batch-respond`](src/roughtime_protocol/server.clj) in memory using prebuilt batches of requests.
It isolates protocol parsing, Merkle tree construction, signing, and reply encoding from UDP socket I/O and batch collection delays.

## One worker

![One-worker throughput by batch size on Apple M5 and AWS Graviton2](plots/response-1w.png)

Each point shows the median of eight trials (note the different vertical scales on the two panels).

| Protocol | M5, batch 1 | M5, batch 256 | Graviton2, batch 1 | Graviton2, batch 256 |
| --- | ---: | ---: | ---: | ---: |
| Google | 52,437 | 320,708 | 9,553 | 56,288 |
| Typed IETF | 45,737 | 191,779 | 8,139 | 34,219 |
| RFC v1 | 45,860 | 194,351 | 8,285 | 34,298 |
| P-384 | 8,188 | 180,272 | 2,018 | 32,751 |

Batching amortizes a single signature across the Merkle root of the entire batch, leaving only request parsing, Merkle proof generation, and reply encoding as per-request work.
Because ECDSA P-384 signing is much more expensive than Ed25519, amortizing the signature closes most of the gap: from batch 1 to batch 256, P-384 throughput climbs from 18% to 93% of RFC v1 on M5, and from 24% to 95% on Graviton2.

Typed IETF and RFC v1 nearly overlap because they share almost all of their [wire format and processing](src/roughtime_protocol/compat.clj).
Google's original format runs faster primarily because each Merkle leaf hashes only the 64-byte nonce, whereas the three newer formats hash the full 1,036-byte request packet.

## Two workers

![Two-worker throughput by batch size on Apple M5 and AWS Graviton2](plots/response-2w.png)

Splitting the fixed request workload evenly across two workers nearly doubles throughput at the UDP server's default batch limit of **256**:

| Protocol | M5 replies/s | M5 speedup | Graviton2 replies/s | Graviton2 speedup |
| --- | ---: | ---: | ---: | ---: |
| Google | 604,045 | 1.88× | 104,537 | 1.86× |
| Typed IETF | 362,314 | 1.89× | 63,951 | 1.87× |
| RFC v1 | 367,688 | 1.89× | 63,967 | 1.87× |
| P-384 | 342,114 | 1.90× | 59,892 | 1.83× |

### Scaling to two workers

![Two-worker speedup over one worker across batch sizes](plots/response-speedup.png)

Across all 32 protocol and batch-size combinations, the median speedup from a second worker was **1.91× on M5** and **1.85× on Graviton2**, tapering off mainly at batch size 4,096.

### Choosing a batch limit

At batch size 256, every protocol already reaches at least 97.7% of its peak observed throughput on M5 and 94.4% on Graviton2 across both worker counts.
P-384 peaks at 1,024 requests per batch (gaining at most 5.9% over batch 256 on two-worker Graviton2), whereas RFC v1 dips slightly over the same interval.

The UDP server caps batches at 1,024 requests; batch size 4,096 is included only to exercise the protocol library.
Because larger batches require longer Merkle proofs, a 1,024-byte Google request produces a 1,000-byte reply at batch 1,024, versus a 1,128-byte reply at batch 4,096 that would exceed the UDP amplification rule.

## Clojure and Go on Apple M5

With one worker on Apple M5, [Tanner Ryan’s Go implementation](https://github.com/tannerryan/roughtime/tree/v1.28.5) produced 1.64× as many RFC v1 replies per second as Clojure for single requests and 3.32× as many for batches of 256:

| Protocol | Requests per batch | Clojure replies/s | Go replies/s | Go / Clojure |
| --- | ---: | ---: | ---: | ---: |
| Google | 1 | 52,437 | 81,789 | 1.56× |
| Typed IETF | 1 | 45,737 | 75,392 | 1.65× |
| RFC v1 | 1 | 45,860 | 75,268 | 1.64× |
| Google | 256 | 320,708 | 1,366,806 | 4.26× |
| Typed IETF | 256 | 191,779 | 644,472 | 3.36× |
| RFC v1 | 256 | 194,351 | 644,447 | 3.32× |

Across both worker counts and batch sizes from 4 through 256, the Go-to-Clojure ratio ranged from 1.96× to 4.26×.
With two workers at batch 256, RFC v1 reached 367,688 replies/s in Clojure and 1,154,420 in Go (3.14×).

Both benchmarks started from prebuilt packets, timed parsing, version selection, Merkle tree construction, signing, and reply encoding, and verified sampled replies after timing.
The Go harness (`v1.28.5` on Go 1.27.5 with `GOMAXPROCS=2` and `GOMEMLIMIT=512MiB`) passed single-version batches to `CreateRepliesWithOptions`, while Clojure called `server/batch-respond`, which also supports mixed-version batches.
Full data across all eight batch sizes and both worker counts are available in the Go raw trials ([run 1](plots/data/response/m5-go-1.csv), [run 2](plots/data/response/m5-go-2.csv)), the [Go summary](plots/data/response/m5-go-summary.csv), and the [Clojure summary](plots/data/response/m5-summary.csv).

## EC2 network budget

On an EC2 `t4g.small` instance, network bandwidth becomes the bottleneck well before signing throughput.
At the [AWS baseline of 128 Mbit/s](https://docs.aws.amazon.com/ec2/latest/instancetypes/gp.html), inbound traffic alone saturates the budget at roughly **15,000 RFC v1 requests per second**, whereas a single Graviton2 worker already signs 18,980 replies/s at batch size 4 and 34,298 at batch size 256.

Batching shares a signature across requests, but every client still sends a padded request and receives an individual reply.
The table below shows the sustained bandwidth needed to match the Graviton2 in-memory medians at batch 256, including 20 bytes for [IPv4](https://www.rfc-editor.org/rfc/rfc791.html#section-3.1) and 8 bytes for [UDP](https://www.rfc-editor.org/rfc/rfc768.html) per datagram:

| Protocol | UDP payload bytes, request / reply | 1 worker, Mbit/s in / out | 2 workers, Mbit/s in / out |
| --- | ---: | ---: | ---: |
| Google | 1,024 / 872 | 474 / 405 | 880 / 753 |
| Typed IETF | 1,036 / 716 | 291 / 204 | 544 / 381 |
| RFC v1 | 1,036 / 712 | 292 / 203 | 544 / 379 |
| P-384 | 1,036 / 756 | 279 / 205 | 510 / 376 |

AWS tracks [inbound and outbound network credits separately](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-instance-network-bandwidth.html): for RFC v1, the 128 Mbit/s baseline fits `128,000,000 / (8 × (1,036 + 28)) ≈ 15,038` incoming requests/s versus about 21,622 outgoing replies/s, so inbound requests exhaust the allowance first.
A `t4g.small` can burst up to 5 Gbit/s while network credits last, though link-layer overhead, UDP packet-rate limits, and the instance's [20%-per-vCPU CPU credit baseline](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/burstable-credits-baseline-concepts.html) impose separate ceilings under sustained load.

## Measurements and data

Both machines ran the same Clojure benchmark JAR (built from `e344d55` with v0.5.0 protocol sources, Clojure 1.12.0, and Bouncy Castle 1.83) using G1GC, a fixed 512 MiB heap, and `-XX:ActiveProcessorCount=2`.
Across all 64 matched cases, the median M5-to-Graviton2 throughput ratio was 5.59×.

| System | Runtime | Raw trials | Summary |
| --- | --- | --- | --- |
| Apple M5 MacBook Air | macOS arm64, Homebrew OpenJDK 26.0.1 | [Run 1](plots/data/response/m5-1.csv) · [Run 2](plots/data/response/m5-2.csv) | [M5 summary](plots/data/response/m5-summary.csv) |
| AWS Graviton2 (`t4g.small`) | Linux aarch64, Corretto 25.0.5.1+2 | [Run 1](plots/data/response/graviton2-1.csv) · [Run 2](plots/data/response/graviton2-2.csv) | [Graviton2 summary](plots/data/response/graviton2-summary.csv) |

Each Clojure benchmark run follows four steps:

1. Generate disposable keys and delegation certificates, then warm up each protocol (Google, typed IETF `0x8000000c`, RFC v1, and experimental P-384) at batch sizes 1 and 256 using 1,024-byte request messages (1,036-byte framed packets for the three versioned formats).
2. For each of four trials per JVM, prebuild 65,536 fresh requests per protocol and batch size so one-worker and two-worker runs process identical packets in alternating order.
3. Time worker dispatch through reply completion—covering parsing, Merkle proof construction, signing, encoding, and reply-count checks—then verify each worker's final reply against its request and pinned key outside the timer.
4. Pool the four trials from each of the two JVM invocations (eight trials total per case) and report the median `replies_per_second` and the ratio of two-worker to one-worker medians.

## Reproducing the Clojure results

Build the standalone benchmark JAR once from this repository and copy it to any target machine with Java installed:

```sh
clojure -T:build benchmark
cd target
```

Set `machine` to a label such as `m5` or `graviton2`, optionally run a quick `--smoke` check, and record two full JVM runs (256 data rows each):

```sh
machine=m5
java -Xms512m -Xmx512m -XX:+UseG1GC -XX:ActiveProcessorCount=2 \
  -jar roughtime-benchmark.jar "$machine" --smoke > "$machine-smoke.csv"

for run in 1 2
do
  java -Xms512m -Xmx512m -XX:+UseG1GC -XX:ActiveProcessorCount=2 \
    -jar roughtime-benchmark.jar "$machine" \
    > "$machine-$run.csv" 2> "$machine-$run.log" || break
done
```

### Rebuilding the figures

To recompute the summary CSVs from the raw trials in [`plots/data/response/`](plots/data/response/) and rebuild the 300 dpi PNG and PDF figures (via pdfLaTeX, PGFPlots, and Ghostscript), run:

```sh
clojure -M:benchmark plots/summarize.clj
make -C plots response
```

Vector PDFs are also checked in for [one worker](plots/response-1w.pdf), [two workers](plots/response-2w.pdf), and [two-worker speedup](plots/response-speedup.pdf).
