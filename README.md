# roughtime-protocol

`roughtime-protocol` implements Roughtime packet formats and signature
checks in Clojure. It supports the following wire formats over UDP.

- the [original Google specification](https://roughtime.googlesource.com/roughtime/+/HEAD/PROTOCOL.md)
- selected IETF drafts through [draft 19](https://www.ietf.org/archive/id/draft-ietf-ntp-roughtime-19.html)
- [RFC 10049](https://www.rfc-editor.org/rfc/rfc10049.html) version 1 (Ed25519)
- [experimental P-384](#experimental-p-384-client) for explicit requests and a [separate server identity](#experimental-p-384-server)

The library supports UDP only. A timeout never triggers a TCP connection.

## Getting started

Version 0.4.0 added RFC v1 and [exponential backoff](#udp-retries).
Version 0.4.1 added ten [UDP presets](#preset-key-sources) and retired the
[Cloudflare draft preset](#cloudflare-preset). Version 0.4.2 added RFC v1
presets for `roughtime.se`, `teax` and `Inutile-US`. Version 0.5.0 adds
[experimental P-384](#experimental-p-384-client) for clients and servers.
Ed25519 remains the default.

Add the published library to `deps.edn` for either signing algorithm.

[![Clojars Project](https://img.shields.io/clojars/v/com.sturdystats/roughtime-protocol.svg)](https://clojars.org/com.sturdystats/roughtime-protocol)

```clojure
{:deps {com.sturdystats/roughtime-protocol {:mvn/version "0.5.0"}}}
```

Run `clojure -X:test` here for the offline protocol suite. The companion
[CLI client](https://github.com/Sturdy-Statistics/roughtime-client#rfc-v1-and-typed-drafts)
shows how to check the selected version. With the
[UDP server](https://github.com/Sturdy-Statistics/roughtime-server) alongside
the client, run `clojure -X:test:loopback` from the client checkout for
signed IPv4 and IPv6 exchanges.

## Protocol support

| Protocol | Server support |
| --- | --- |
| Google (`0x00`) | Single requests and batches |
| IETF drafts 01 and 02 | **Partial — single requests only** |
| IETF drafts 03, 04, 06 and 08–11 | Single requests and batches |
| Untyped drafts 12–13 | **Unsupported** |
| Typed drafts 14–19 (`0x8000000c`) | Single requests and batches |
| RFC 10049 v1 (`0x00000001`) | Single requests and batches |
| Experimental P-384 (`0x80000384`) | Single requests and batches with a P-384 identity |

Drafts 12–19 all use the same wire ID, `0x8000000c`. [Draft 13](https://www.ietf.org/archive/id/draft-ietf-ntp-roughtime-13.html#section-5.1)
omits `TYPE`. [Draft 14](https://www.ietf.org/archive/id/draft-ietf-ntp-roughtime-14.html#section-5.1)
made it mandatory. A request without `TYPE` could come from an older client
or be a malformed request from a newer one. The ID alone cannot distinguish
the two. For this ID the server requires `TYPE=0` in requests and the client
requires `TYPE=1` in replies. Neither accepts the untyped form.

[Draft 01](https://datatracker.ietf.org/doc/html/draft-ietf-ntp-roughtime-01#section-6.2)
and [draft 02](https://datatracker.ietf.org/doc/html/draft-ietf-ntp-roughtime-02#section-6.2)
put each client's nonce (`NONC`) inside the signed response (`SREP`).
Different nonces therefore require separate signatures.
[Draft 03](https://datatracker.ietf.org/doc/html/draft-ietf-ntp-roughtime-03#section-6.2)
moved the nonce outside `SREP`, allowing a group of requests to share a signature.

Use `server/respond` for a single request. `server/batch-respond` always skips
requests negotiated as draft 01 or 02, even if a version has only one request
in the batch. Every request keeps its original position in `:replies`.

IETF draft 00 is unversioned and has no separate implementation.
Drafts 05 and 07 are disabled.

### Experimental P-384 client

The UDP client can query servers implementing
[Roughenough's P-384 experiment](https://github.com/int08h/roughenough/blob/aa28f53a3ce0df7f975a1d612d991ea480a35abd/doc/P384-SPEC-DELTA.md).
The `SturdyStatistics-p384` preset pins the dedicated server at
`roughtime384.sturdystatistics.com:5319`. Select it explicitly to try P-384.

```clojure
(require '[roughtime-protocol.client :as client]
         '[roughtime-protocol.config :as config])

(client/process-time (client/make-request (config/ecosystem "SturdyStatistics-p384")))
```

For another server, supply its trusted Base64 public key in `P384_KEY`.
Its wire encoding is a 49-byte compressed point followed by three zero bytes.
All 52 bytes contribute to the server selector (`SRV`).

```clojure
(client/process-time
 (client/make-request
  {:addresses [{:protocol "udp" :address "127.0.0.1:5319"}]
   :version-no 0x80000384
   :public-key-type "ecdsa-p384"
   :public-key (System/getenv "P384_KEY")}))
```

This client offers only `0x80000384` for P-384. A successful result reports
`:response-version 2147484548`. The client rejects mismatched key types
before transmission and rejects fallback between signing schemes.

Pass the original request and response packets to `client/response->exchange`,
then call `client/validate-response` before using `client/process-time`.
Run the [offline tests](test/roughtime_protocol/p384_test.clj) with
`clojure -M:test -n roughtime-protocol.p384-test`.

### Experimental P-384 server

Use a separate identity for P-384. The following in-memory example
generates disposable keys, builds a request and verifies the signed reply.

```clojure
(require '[roughtime-protocol.client :as client]
         '[roughtime-protocol.p384 :as p384]
         '[roughtime-protocol.server :as server]
         '[roughtime-protocol.util :as u])

(let [lt (p384/gen-key-pair)
      certs (server/mint-p384-certificate-map lt {:expires-in-seconds 3600})
      peer {:version-no 0x80000384
            :public-key-type "ecdsa-p384"
            :public-key (u/bytes->b64 (p384/encode-public-key (.getPublic lt)))}
      packet (client/build-request-packet peer nil)
      result (server/respond {:cert-map certs :request-bytes packet})]
  (client/validate-response
   (client/response->exchange {:server-map peer :request-bytes packet
                               :response-bytes {:bytes (first (:replies result))}})))
;; => :ok
```

`mint-p384-certificate-map` takes a Bouncy Castle P-384 key pair and
verifies the delegation against its public key. Reuse the long-term key
pair when renewing the online key. Each delegation has a whole-second
signing window. Keep the certificate map private because it contains
the online signing key.

The P-384 server accepts an otherwise valid offer that includes
`0x80000384`, even when a peer also offers other versions. It never falls
back to another version. Its signed `VERS` contains only `0x80000384`.
Both signatures use [RFC 6979](https://www.rfc-editor.org/rfc/rfc6979.html) ECDSA with
SHA-384 and the [proposal's low-S encoding](https://github.com/int08h/roughenough/blob/aa28f53a3ce0df7f975a1d612d991ea480a35abd/doc/P384-SPEC-DELTA.md#53-low-s-rule).
One signature covers the batch. Framed replies are 500 bytes for a
singleton and 756 bytes for a batch of 256.

Run `clojure -M:test -n roughtime-protocol.p384-server-test` for the
offline signing, certificate and batch checks. The companion server's
optional Roughenough test uses this API with disposable keys on loopback.

### Negotiation and signatures

The low-level request builder defaults to the typed draft. To request RFC v1
alone, pass `:ver [1]`. To offer both typed Ed25519 formats, pass
`:ver [1 0x8000000c]`. For P-384, pass `:ver [0x80000384]` alone.

Both request builders check the offer before encoding it. Use `:ver [0]`
alone for Google. IETF offers must contain positive 32-bit unsigned integers
and include at least one enabled version. Unknown IDs are preserved.
Drafts 01–04 require a 64-byte nonce, so offer them separately from versions
that require 32 bytes.

The typed drafts, [RFC v1](https://www.rfc-editor.org/rfc/rfc10049.html#section-5.1.1)
and P-384 require 1–32 distinct IDs in increasing numeric order. Drafts
10 and 11 require unique IDs in any order. The Ed25519 server prefers v1,
then the latest enabled draft in the offer. With no shared version it falls
back to the typed draft.

The typed Ed25519 formats sign the selected `VER` and the sorted list of supported
versions, `VERS`. RFC replies omit the reserved value zero. Draft replies
retain the internal Google ID for compatibility. Draft 01 is `0x80000001`.

Both formats use the same Ed25519 keys and Unix-second timestamps.
Their delegation (`DELE`) and response (`SREP`) signatures use different
case-sensitive contexts. [Draft 19](https://www.ietf.org/archive/id/draft-ietf-ntp-roughtime-19.html#section-5.2)
uses `RoughTime` and [RFC v1](https://www.rfc-editor.org/rfc/rfc10049.html#section-5.2)
uses `Roughtime`. Each context ends in a NUL byte. The server issues separate
certificates and signs each version's batch separately. Verification uses
only the selected context.

For either signing scheme, a key of the wrong type raises `ExceptionInfo`
when signing or issuing a certificate. With a mismatched verification key,
`sig/verify-dele?` and `sig/verify-srep?` return `false`, and
`cert/verify-cert?` returns `nil`.

### Server identity

Both `server/mint-new-certificate-map` and `server/mint-p384-certificate-map`
cache the long-term public key's 32-byte `SRV` value under `:srv`. Renewing
the online key keeps that identity.
For [draft 10](https://datatracker.ietf.org/doc/html/draft-ietf-ntp-roughtime-10#section-6.2)
and later supported formats, this single-identity server accepts requests
that omit `SRV` or match that value. A malformed or unmatched `SRV` counts
as a rejection and leaves a `nil` reply slot. This includes a supplied
`SRV` when a manually assembled certificate map lacks `:srv`.
Earlier versions ignore the tag. Batch replies retain their input positions,
and only accepted requests contribute to the tree.

### UDP destinations

[RFC 10049 assigns UDP port 5319](https://www.rfc-editor.org/rfc/rfc10049.html#section-12.1).
Existing draft deployments commonly use UDP 2002. Supply the port in the
endpoint address. The wire version comes from the packet.

The client uses the first `:addresses` entry with `:protocol "udp"`.
Use a DNS name or IPv4 address followed by a port, such as
`time.example:2002` or `127.0.0.1:2002`. Enclose IPv6 literals in brackets,
as in `[::1]:2002`. Ports range from 1 to 65535.

`roughtime-protocol.client-udp/parse-address` checks the syntax without
resolving the name and returns a map such as `{:host "::1" :port 2002}`.
An invalid address or a server without a UDP entry raises `ExceptionInfo`
before a lookup or send.

`client/make-request` enables `:verify-src?` in `client-udp/send-udp`.
The reply must come from the resolved IP address. The source port may
differ because some servers reply from another UDP port.

### UDP retries

`client/make-request` sends the same packet and nonce up to three times.
It verifies each candidate reply before returning the exchange. Timeouts,
socket errors, a wrong source IP, malformed replies and failed verification
all count as failures. On exhaustion it throws the final error.

Following [RFC 10049 §5](https://www.rfc-editor.org/rfc/rfc10049.html#section-5),
the minimum time between sends starts at one second, grows by a factor of
1.5 per failure and stops growing at 24 hours. Time spent receiving and
checking a reply counts toward the wait. With two one-second timeouts,
the earliest sends are at 0, 1 and 2.5 seconds.

The client remembers failures by long-term public key within the current
process, across queries, ports and versions. Queries to the same key run
in sequence. Only a verified exchange clears its history. Low-level
`client-udp/send-udp` calls without `:verify-response` return raw packets
and cannot clear prior failures.

Use `:retries` for the number of additional attempts (default 2) and
`:timeout-ms` for each receive timeout (default 1000). The optional
`:max-elapsed-ns` limits waits and retries for the whole query. The client
checks the budget again after socket setup, just before sending. A skipped
retry preserves the prior error and backoff. After sending, the client
caps the receive timeout at the remaining time, rounded up to whole
milliseconds. If no time remains, it skips the receive.
A receive already in progress can still yield a
verified late reply for chain diagnostics. The returned
`:elapsed-ns` measures from request construction through final decoding,
including DNS, previous attempts and waits. It excludes the final signature
and proof checks.

### Client decoding

`client/response->exchange` checks the request framing and decodes its `VER`
as a vector, even for a single offer. Google requests omit it. In a response,
`VER` is a single number and `VERS` is the server's list. When decoding
messages directly, use `(tlv/decode-rt-message-recursive message :request)`
for requests. The one-argument form decodes responses.

For exchanges assembled with `client/response->exchange`, call
`client/validate-response` before using `client/process-time`.
`client/make-request` already performs this validation. The client
checks the framing and required fields for the response version before
verifying the signatures and Merkle proof. Unknown extensions remain available as bytes.
Verification uses the original request and signed bytes, including extensions.

Typed replies carry the selected version in `SREP.VER` and the server's
supported versions in `SREP.VERS`. The signed list must include the selected
version. Earlier response formats have no signed list to compare.

- **Ed25519** (`1` and `0x8000000c`). If the request's `VER` and the server's
  `SREP.VERS` overlap, the server must select a shared version. If the lists
  are disjoint, the client accepts a [fallback](https://datatracker.ietf.org/doc/html/draft-ietf-ntp-roughtime-15#section-5.1.1)
  only when it supports the returned version and all other checks pass.
- **P-384** (`0x80000384`). The configured version, the single version in
  the request and the signed reply version must all match. The client
  requires an explicit P-384 key type and rejects fallback in either direction.

`client/process-time` returns the selected wire number as `:response-version`
(`0` for Google). This reflects the reply even if the server used a fallback.

### External test vectors

- **Version 0 (Google)** — Cloudflare test vectors
- **Version 8** — Cloudflare test vectors
- **Version 11** — Cloudflare test vectors
- **Draft 14** — int08h test vectors
- **RFC v1** — [reported erratum 9238](test-resources/rfc10049/erratum-9238.edn).
  The [offline tests](test/roughtime_protocol/rfc10049_test.clj) also verify
  that the published Appendix B examples fail under the RFC contexts.
- **Experimental P-384** — [Roughenough revision 1 vectors](test-resources/p384/vectors.edn).
  The [offline tests](test/roughtime_protocol/p384_test.clj) verify a singleton
  and the reply at index 2 in a batch of 64. They also check public key
  encodings, selectors, signatures and malformed inputs.

The Google, draft 08 and draft 11 vectors also include batched replies.

### Preset key sources

[`config/ecosystem`](src/roughtime_protocol/config.clj) maps each preset name
to a UDP endpoint, a wire version, a key type and a pinned public key. For example,
`(config/ecosystem "TimeNL")` selects RFC v1 on UDP 5319. Use `:version-no`
for the wire version. Each preset requests a 1,024-byte message before framing.

Presets ending in `-v1` select RFC v1 on UDP 5319. The matching unsuffixed
presets use the same host and public key for the typed draft on UDP 2002.

| Preset names | Public key source |
| --- | --- |
| `TimeNL` | [SIDN Labs](https://nts.time.nl/) |
| `Alastyr` | [Alastyr](https://ntp.alastyr.com/roughtime.html) publishes separate keys for the two ports. Use the RFC v1 key for 5319. |
| `GNPK` | [GNPK](https://gnpk.zip/ntp#roughtime) |
| `teax`, `teax-v1` | [time.teax.dev](https://time.teax.dev/) |
| `Inutile-FR` | [TXT for fr.ntp.inutile.pro](https://dns.google/resolve?name=fr.ntp.inutile.pro&type=TXT) |
| `Inutile-ES` | [TXT for es.ntp.inutile.pro](https://dns.google/resolve?name=es.ntp.inutile.pro&type=TXT) |
| `Inutile-UK` | [TXT for uk.ntp.inutile.pro](https://dns.google/resolve?name=uk.ntp.inutile.pro&type=TXT) |
| `Inutile-US`, `Inutile-US-v1` | [TXT for us.ntp.inutile.pro](https://dns.google/resolve?name=us.ntp.inutile.pro&type=TXT) |
| `SturdyStatistics`, `SturdyStatistics-goog`, `SturdyStatistics-v1` | [Sturdy Statistics](https://roughtime.sturdystatistics.com/) publishes the key used on both 2002 and 5319. |
| `SturdyStatistics-p384` | Sturdy Statistics supplied a separate [experimental P-384](#experimental-p-384-client) key at provisioning. Both the Clojure and Roughenough clients verified it on `roughtime384.sturdystatistics.com:5319`. |
| `TXRyan`, `TXRyan-goog`, `TXRyan-v1` | [Tanner Ryan](https://time.txryan.com/) |
| `Cloudflare-goog` | [Cloudflare](https://developers.cloudflare.com/time-services/roughtime/usage/) |
| `int08h`, `int08h-goog` | [int08h](https://www.int08h.com/post/public-roughtime-server/) |
| `roughtime.se`, `roughtime.se-v1` | [roughtime.se](https://roughtime.se/) |

On 2026-12-28 we compared the eight new keys and two reused keys in
[Tanner Ryan's directory](https://github.com/tannerryan/roughtime/blob/a4f1de06713632630a9353a5c5712f618bdfa455/ecosystem.json)
with the operator publications. For Inutile, each region has its own
DNSSEC-validated TXT record. We verified the Sturdy Statistics key on
UDP 5319 directly, since the directory lists only port 2002 for that server.

Pin updates are manual. Before changing a pin, compare the complete key
(32 bytes for Ed25519, 52 for P-384) with the operator's publication and
verify a signed reply on the intended port with the requested version.
The client fetches no pins at runtime.

### Cloudflare preset

Replace the retired `"Cloudflare"` draft preset with `"Cloudflare-goog"` in
lookups of [`config/ecosystem`](src/roughtime_protocol/config.clj). It uses
Google version 0 with the same public key and UDP endpoint.

The draft 08 and 11 test vectors above include the request nonce and a
five-second radius. The live replies we observed on 2026-12-28 omitted
the required [nonce echo](https://datatracker.ietf.org/doc/html/draft-ietf-ntp-roughtime-08#section-6.2.3).
Draft 11 replies also reported a one-second radius, below the
[three-second minimum](https://datatracker.ietf.org/doc/html/draft-ietf-ntp-roughtime-11#section-6.2.5).
The library still supports both drafts and applies the same checks to all servers.

## Why?

Roughtime’s security model depends on **diversity**.
The “lie-detecting” nature of the protocol requires:

- multiple independent servers
- multiple independent implementations
- the ability to chain responses across versions and operators

From the protocol document:

> To carry out a Roughtime measurement, a client SHOULD be equipped with a list of servers, a minimum of three of which are operational and not run by the same parties.

Today, the ecosystem is still quite small: there are only a handful of public servers.
Moreover, because different servers implement different protocol versions, chaining more than two requests is difficult in practice.
This weakens the protocol’s ability to demonstrate server misbehavior.

When the ecosystem is this small, **even one additional implementation materially improves robustness**.

The library supports chaining requests across Google and IETF versions.
We also hope to make it easy for anyone interested to deploy a server.

## Example Usage

The following example demonstrates a full end-to-end exchange:

- minting a delegation certificate (done by server)
- constructing a request (done by client)
- generating a response (done by server)
- parsing and validating the response (done by client)

The example iterates across all supported Ed25519 versions.

```clj
(ns example
  (:require
   [roughtime-protocol.config :as config]
   [roughtime-protocol.sign :as sign]
   [roughtime-protocol.util :as u]
   [roughtime-protocol.request :as rq]
   [roughtime-protocol.server :as server]
   [roughtime-protocol.client :as client]))

;;; demo script
(let [ ;; make a long-term keypair (done once, before initial server deploy)
      lt!!     (sign/gen-ed25519-kp)
      lt-pub   (.getPublic lt!!)
      lt-prv!! (.getPrivate lt!!)

      ;; raw bytes for the public key
      public-key (sign/public-key->raw-pub32 lt-pub)

      ;; mint a new certificate (done by server on some cadence)
      ;; Includes the signing key, server ID, signing window and CERT bytes per version
      cert-map   (server/mint-new-certificate-map lt-prv!!)]

  ;; loop over all versions
  (doseq [ver config/supported-versions]

    (let [;; build a request (done by client)
          req-bytes (rq/make-request
                     {:ver [ver]
                      :msg-size 1024
                      :public-key public-key})

          ;; respond to request (serial; done by server)
          result    (server/respond {:request-bytes req-bytes
                                     :cert-map cert-map})
          rsp-bytes (first (:replies result))

          ;; wrap request/response in an exchange (done by client)
          exchange  (client/response->exchange
                     {:request-bytes   req-bytes
                      :response-bytes  {:bytes rsp-bytes}
                      :server-map      {:public-key (u/bytes->b64 public-key)}})]

      ;; validate the exchange and extract time (done by client)
      ;; NB: validate-response throws on failure
      (try
        (when (client/validate-response exchange)
          (client/process-time exchange))
        (catch Throwable _
          (println (format "Failed for version 0x%08x" ver)))))))
```

## Performance

### Throughput

#### Response throughput with prebuilt requests

The [standalone benchmark](bench/load_test/sweep.clj) uses the public
`server/batch-respond` API. It runs offline with disposable keys.

On an Apple M5, batches of 256 achieved at least 97.7% of the best
observed rate for each protocol and worker count. Two workers delivered
**1.91×** the throughput of one at the median across all 32 protocol and
batch-size combinations.

| Protocol | Batch of 1, one worker | Batch of 256, one worker | Batch of 256, two workers |
| --- | ---: | ---: | ---: |
| Google | 52,437 | 320,708 | 604,045 |
| Typed IETF | 45,737 | 191,779 | 362,314 |
| RFC v1 | 45,860 | 194,351 | 367,688 |
| P-384 | 8,188 | 180,272 | 342,114 |

Values are median signed replies per second, rounded to whole replies.
The [full results](plots/data/response/m5-summary.csv) include both worker
counts and the observed minimum and maximum. [Run 1](plots/data/response/m5-1.csv)
and [run 2](plots/data/response/m5-2.csv) used the same JAR from `e344d55`,
macOS arm64, OpenJDK 26.0.1, Clojure 1.12.0 and Bouncy Castle 1.83.
The second run was 3.5% slower at the median across cases. Treat smaller
differences cautiously.

Build once in the protocol checkout and copy the same JAR to each machine.
Only Java is required to run it.

```sh
clojure -T:build benchmark
java -Xms512m -Xmx512m -XX:+UseG1GC -XX:ActiveProcessorCount=2 \
  -jar target/roughtime-benchmark.jar m5 --smoke > smoke.csv
```

For measurements, run twice on an idle machine. In the directory containing
the JAR, set `machine` to a short label such as `m5` or `graviton2`.

```sh
machine=m5
for run in 1 2
do
  java -Xms512m -Xmx512m -XX:+UseG1GC -XX:ActiveProcessorCount=2 \
    -jar roughtime-benchmark.jar "$machine" \
    > "$machine-$run.csv" 2> "$machine-$run.log" || break
done
```

Each full run produces 256 CSV rows plus a header. Check for `Completed`
in each log, which also records the build revision and runtime. The short
`--smoke` run checks all 64 cases without warmup. Exclude it from results.

* **Protocols.** Google, typed IETF drafts 14–19 (`0x8000000c`), RFC v1
  and experimental P-384. Request messages are 1,024 bytes. All except
  Google add a 12-byte header.
* **Batch sizes.** 1, 4, 16, 64, 128, 256, 1,024 and 4,096. The UDP server
  caps batches at 1,024. The 4,096 case exercises the protocol library only.
  Google replies at that size exceed the request length.
* **Trials.** After warmup, each of four trials prebuilds 65,536 requests
  with fresh nonces per protocol and size. One and two workers process the
  same packets in alternating order. Each worker signs whole batches.
  The worker count excludes JVM threads and does not pin CPU cores.
* **Timing.** `elapsed_ns` covers worker dispatch through completion,
  including parsing, Merkle proofs, signing, encoding and reply counting.
  `build_ns` records packet generation once per pair and appears on both
  rows. Each worker's last reply is verified against its request and
  expected version after timing. Missing replies, errors and failed
  verification stop the run. UDP transport is outside this benchmark.
* **Comparison.** Take the median of the eight `replies_per_second`
  observations per machine, protocol, size and worker count. Divide the
  two-worker median by the one-worker median to measure parallel speedup.

#### Historical throughput including request generation

On an Apple M5 with four workers, the protocol handled **334,659 signed
replies per second** in batches of 256, the UDP server's default batch limit.
Throughput rose from 89,446 replies per second at batch size 1 to a peak of
336,805 at 128. Batches of 64 and 256 both came within 1% of that peak.

![Signed replies per second by batch size on Apple M5, Apple M2 and AWS Graviton2](plots/throughput.png)

The [M5 measurements](plots/data/m5-4core.txt) use commit `3537c6b` and
OpenJDK 26.0.1. Each M5 point is the harmonic mean of two runs with the
same request count. The runs varied most at batch size 1,024, with 272,341
and 316,480 replies per second.

The 2023 M2 MacBook Air and EC2 `t4g` Graviton2 curves retain the
[original measurements](plots/data/). That benchmark used a single-version
helper and kept all replies in memory. The M5 runs used the public
`server/batch-respond` function and counted completed replies.

The [throughput benchmark](bench/load_test/throughput.clj) generates 131,072
requests per pass using the typed IETF format (`0x8000000c`) and 1,024-byte
messages. It measures request generation, parsing, Merkle proofs and Ed25519
signing in memory. It excludes UDP transport and client verification.
To try a different worker count, change `parallelism` in the benchmark.

```sh
clojure -X:throughput
```

Separate [Google protocol measurements](plots/google-data.txt) are also available.

### Benchmarks (Per-Request Latency)

These earlier measurements compare per-request latency across implementations,
protocol versions and batch sizes for a workload of 5,000 requests.

| Codebase   | Batch Size | Version       | Signature | Per Request (μs) |
|------------|-----------:|---------------|-----------|-----------------:|
| Google C++ |          1 | Google        | tweetnacl |              675 |
| Google C++ |          1 | Google        | stubbed   |              1.8 |
| Clojure    |          1 | Google        | native    |             26.6 |
| Clojure    |          1 | Google        | stubbed   |              4.3 |
| Clojure    |          1 | IETF Draft 15 | native    |             31.7 |
| Clojure    |          1 | IETF Draft 15 | stubbed   |              9.2 |
| Clojure    |        128 | IETF Draft 15 | native    |              4.4 |
| Clojure    |        128 | IETF Draft 15 | stubbed   |              4.2 |
| Clojure    |       1024 | random, mixed | native    |              7.7 |
| Clojure    |       1024 | random, mixed | stubbed   |              7.6 |

Run the [Clojure latency benchmarks](bench/load_test/core.clj) with `clojure -X:load-test`.

```
Running with BouncyCastle ED25519 signatures

Evaluation count : 22686 in 6 samples of 3781 calls.
             Execution time mean : 26.613360 µs
    Execution time std-deviation : 76.163262 ns
   Execution time lower quantile : 26.530910 µs ( 2.5%)
   Execution time upper quantile : 26.689283 µs (97.5%)
                   Overhead used : 1.268150 ns


Running with ED25519 signatures stubbed to no-op

Evaluation count : 143532 in 6 samples of 23922 calls.
             Execution time mean : 4.298360 µs
    Execution time std-deviation : 141.983103 ns
   Execution time lower quantile : 4.176511 µs ( 2.5%)
   Execution time upper quantile : 4.455419 µs (97.5%)
                   Overhead used : 1.268150 ns

…
```

## API

### Make a request

`client/make-request` sends a UDP request using a server map with
`:addresses`, `:version-no` and a Base64-encoded `:public-key`. When supplied,
`:public-key-type` must be a string.

| Signing scheme | `:public-key-type` | Key bytes before Base64 encoding |
| --- | --- | --- |
| Ed25519 | `"ed25519"` (default when omitted) | 32 |
| [P-384](#experimental-p-384-client) | `"ecdsa-p384"` (required with `:version-no 0x80000384`) | 52, including three zero padding bytes |

To build a packet locally with a fresh nonce, call
`(client/build-request-packet server nil)`. Both entry points use
`(client/parse-request-key server)` to check the version and key. You can
also call this helper directly offline. It throws `ExceptionInfo` on the
first failed check. Inspect `:field` in `ex-data` to identify the problem.

1. `:version-no` for a missing, unknown or disabled version.
2. `:public-key-type` for a key type that does not match the version.
3. `:public-key` for a missing or invalid Base64 key or wire encoding.

The optional `:msg-size` in the server map sets the padded message length.
Omitting it gives a 1,024-byte message. Google sends those 1,024 bytes
directly. IETF adds a 12-byte header for a 1,036-byte packet. Set
`:msg-size 1012` for a 1,024-byte IETF packet.

The lower-level `request/make-request` returns packet bytes and uses the
same size default. Its `:ver` option takes a sequence of wire versions and
defaults to `config/default-request-versions` (`[0x8000000c]`). Both
`request/make-request` and `request/make-request-msg` take an optional
`:public-key` as a raw byte array. For versions that support `SRV`, they
check the width in the table above and hash the full array, including
any padding. Omit the key to send an unaddressed request. Earlier
versions ignore this option.

```clj
(require '[roughtime-protocol.request :as request])

(request/make-request {:ver [0]})                          ; Google, 1024 bytes
(request/make-request {:ver [1]})                          ; RFC v1, 1036 bytes
(request/make-request {:ver [1 0x8000000c]})               ; both typed Ed25519 formats
(request/make-request {:ver [0x80000384]})                 ; experimental P-384, 1036 bytes
(request/make-request {:ver [0x8000000c]})                 ; 1036 bytes
(request/make-request {:ver [0x8000000c] :msg-size 1012})  ; 1024 bytes
```

Both APIs generate a nonce when you omit `:nonce`. If you supply one,
use 64 bytes for Google and IETF drafts 01–04, and 32 bytes for later
drafts, RFC v1 and experimental P-384.

### Respond to requests

Both entry points return the same result map. Pass the full request
bytes and the map from `server/mint-new-certificate-map` for Ed25519 or
`server/mint-p384-certificate-map` for P-384. The certificate map selects
the server identity. When parsing a request directly, `request/parse-request`
defaults to Ed25519. Use `(request/parse-request packet {:algorithm :ecdsa-p384})`
to parse it as a P-384 server.

```clj
;; A single request, including drafts 01 and 02
(server/respond {:request-bytes packet :cert-map cert-map})

;; A batch of drafts [01 08 02 08]
(server/batch-respond packets cert-map)
;; => {:replies [nil reply-1 nil reply-2] :rejected 2 :response-failed 0}
```

- `:replies` holds one slot per input, in order. Each slot contains the
  bytes to send or `nil`. For a single request, use `(first (:replies result))`.
- `:rejected` counts invalid requests, unmatched selectors and requests for
  drafts 01 and 02 in batch mode. This policy also applies to a batch of one.
- `:response-failed` counts eligible requests for which the delegation
  was missing or the signed midpoint was outside the signing window.

Each accepted version group shares one signature. A failure in one group
leaves other groups intact. Both functions accept the size limits below
and an optional `:on-error` function called with the version and exception
once per failed group. Supply options in the request map for `respond` or
in a third argument map for `batch-respond`. Unexpected exceptions propagate.

When upgrading, read the result map in place of raw bytes or a bare vector.
Use `batch-respond` for all batches, including those with one version.
The per-version helper is now private and `:on-error` replaces `:on-batch-error`.

## Compatibility Notes

### Message and packet sizes

A **message** contains the Roughtime fields. A **packet** is the complete
UDP payload. Google requests and replies must be bare messages. Every
supported IETF version requires a 12-byte header on both requests and replies
(`ROUGHTIM` followed by the little-endian message length).

Use `request/make-request` for transmission. `request/make-request-msg`
returns just the TLV message, even for IETF versions.

| Format | Default accepted message bytes | Default accepted packet bytes |
| --- | ---: | ---: |
| Google | 1,024–2,048 | 1,024–2,048 |
| IETF | 1,012–2,048 | 1,024–2,060 |

`request/parse-request`, `server/respond` and `server/batch-respond` accept
inclusive message bounds `:min-size-bytes` and `:max-size-bytes`, defaulting
to 1,012 and 2,048. Every request must also fill at least 1,024 bytes on the
wire. This enforces the [Google minimum](https://roughtime.googlesource.com/roughtime/+/HEAD/PROTOCOL.md)
and accepts IETF clients that include the header in their 1,024-byte target.
[Draft 15 §5.1](https://datatracker.ietf.org/doc/html/draft-ietf-ntp-roughtime-15#section-5.1)
recommends a 1,024-byte message and permits answering shorter ones.
Our request builder defaults to a 1,024-byte message in both formats.

At the lower level, `packet/decode-packet` measures `:min-size-bytes` against
the entire packet. Use `{:min-size-bytes 0}` to decode short replies.
UDP senders must limit each reply to the size of its own request.

### Timestamps and radius

The wire format of `MIDP`, `MINT` and `MAXT` depends on the version.
Google uses Unix microseconds. [IETF drafts 00–07](https://datatracker.ietf.org/doc/html/draft-ietf-ntp-roughtime-07#section-5.1.5)
pack the Modified Julian Date into the upper 24 bits and UTC microseconds
since midnight into the lower 40 bits. [Draft 08](https://datatracker.ietf.org/doc/html/draft-ietf-ntp-roughtime-08#section-5.1.5)
and later use Unix seconds. All three formats are little-endian.

The server adds the certificate lifetime before encoding the timestamps.
`server/mint-new-certificate-map` returns the common signing window as
`:validity-micros`, a pair of Unix microsecond timestamps. Signing can
begin at the exact mint time and stops at the earliest encoded expiration.
Drafts 08 and later round that expiration down to a whole second.

`server/respond` and `server/batch-respond` check the window when sampling
the midpoint. Outside it, each affected request counts as a response
failure and has a `nil` reply slot. If you assemble a certificate map
yourself, include `:validity-micros` to enable this check.

For explicit inputs, `srep/srep-bytes` takes `:midp` in Unix seconds for IETF
and Unix microseconds for Google. Use `:mint-micros` and `:maxt-micros` in
`cert/make-certificate` for Unix microseconds across versions.

The parsed TLV values retain their wire representation. `client/process-time`
reports `:midp` and `:maxt` in whole Unix seconds and preserves the precise
midpoint in `:midp-micros`. `cert/verify-cert?` returns whole Unix seconds.
Pass `{:version v}` to `cert/check-cert-expiration` for the certificate's version.

The default radius is ten seconds. Google and drafts 00–07 encode this as
10,000,000 microseconds in `RADI`. Draft 08 and later encode it as 10 seconds.
An explicit `:radi` in `srep/srep-bytes` is a positive uint32 in the version's
wire units. [Draft 10](https://datatracker.ietf.org/doc/html/draft-ietf-ntp-roughtime-10#section-6.2.5)
and [draft 11](https://datatracker.ietf.org/doc/html/draft-ietf-ntp-roughtime-11#section-6.2.5)
require at least three seconds. The [typed format](https://datatracker.ietf.org/doc/html/draft-ietf-ntp-roughtime-15#section-5.2.5)
requires a nonzero radius. For comparisons, `client/process-time` returns `:radi-micros`
in the same units as `:midp-micros` for every version.

The clock uses 86,400-second days. An explicit leap second in an MJD
timestamp cannot be represented on this time scale and fails decoding.

### Merkle trees

The library uses natural order for all wire versions, as clarified in
[draft 16 §5.4.1](https://datatracker.ietf.org/doc/html/draft-ietf-ntp-roughtime-16#section-5.4.1).
See [the ordering notes](tree-notes.md) for the history of the correction.

Google uses the full SHA-512 digest. [Draft 02](https://datatracker.ietf.org/doc/html/draft-ietf-ntp-roughtime-02#section-6.3)
uses SHA-512/256 for leaves and internal nodes. The other enabled drafts,
RFC v1 and P-384 take the first 32 bytes of SHA-512. The typed formats hash
the complete request packet, including the header. Earlier formats hash
the nonce. Use `compat/merkle-opts` to select the digest, node size and
ordering together.

### Variable Naming Convention

Throughout the codebase, we use `!!` to denote values (or functions returning values) containing secrets.
This convention is a reminder that such values should never be logged, serialized, printed, etc.

## Acknowledgments

1. Thanks to Tanner \([time.txryan.com](https://time.txryan.com)\) for identifying a bug in the response code and suggesting the fix!


## License

Apache License 2.0

Copyright © Sturdy Statistics

<!-- Local Variables: -->
<!-- fill-column: 100000000 -->
<!-- End: -->
