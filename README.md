# roughtime-protocol

`roughtime-protocol` is a Clojure implementation of the **Roughtime protocol core**, supporting:

- the [original Google specification](https://roughtime.googlesource.com/roughtime/+/HEAD/PROTOCOL.md)
- IETF drafts through [draft 19](https://www.ietf.org/archive/id/draft-ietf-ntp-roughtime-19.html)
- [RFC 10049](https://www.rfc-editor.org/rfc/rfc10049.html) version 1 (Ed25519)
- [experimental ECDSA P-384](#experimental-p-384)

This repository is **not** a standalone client or server application.
Instead, it provides the core cryptographic, framing, and UDP request/response logic used by:

- [roughtime-client](https://github.com/Sturdy-Statistics/roughtime-client) — a CLI client for querying and chaining Roughtime servers
- [roughtime-server](https://github.com/Sturdy-Statistics/roughtime-server) — a production UDP Roughtime server

[![Clojars Project](https://img.shields.io/clojars/v/com.sturdystats/roughtime-protocol.svg)](https://clojars.org/com.sturdystats/roughtime-protocol)

```clojure
{:deps {com.sturdystats/roughtime-protocol {:mvn/version "0.5.0"}}}
```

Run the offline test suite with `clojure -X:test`.

## Protocol support

| Protocol | Server support |
| --- | --- |
| Google (`0x00`) | Single requests and batches |
| IETF drafts 01 and 02 | **Partial — single requests only** |
| IETF drafts 03, 04, 06, and 08–11 | Single requests and batches |
| Untyped drafts 12–13 | **Unsupported** |
| Typed drafts 14–19 (`0x8000000c`) | Single requests and batches |
| RFC 10049 v1 (`0x00000001`) | Single requests and batches |
| Experimental P-384 (`0x80000384`) | Single requests and batches with a P-384 identity |

A few version families have notable constraints:

- **Drafts 01 and 02** place the client's nonce (`NONC`) inside the signed response (`SREP`), which prevents sharing one signature across a Merkle batch ([draft 03](https://datatracker.ietf.org/doc/html/draft-ietf-ntp-roughtime-03#section-6.2) moved `NONC` outside `SREP`).
  `server/respond` answers draft 01 and 02 requests individually, while `server/batch-respond` skips them and leaves `nil` in their reply slots.
- **Drafts 12–19** all share wire ID `0x8000000c`, even though [draft 13](https://www.ietf.org/archive/id/draft-ietf-ntp-roughtime-13.html#section-5.1) omitted the `TYPE` tag and [draft 14](https://www.ietf.org/archive/id/draft-ietf-ntp-roughtime-14.html#section-5.1) made it mandatory.
  Because the wire ID cannot distinguish an untyped draft-13 packet from a malformed draft-14+ packet, this library requires `TYPE=0` on requests and `TYPE=1` on replies for `0x8000000c`.
- **Omitted drafts:** IETF draft 00 is unversioned, and expired drafts 05 and 07 are disabled.

The implementation is verified against external test vectors across eras:

- **Version 0 (Google), Draft 08, and Draft 11** — Cloudflare test vectors (including batched Merkle-tree replies)
- **Draft 14** — int08h test vectors
- **RFC 10049 v1** — corrected vectors from [erratum 9238](test-resources/rfc10049/erratum-9238.edn) ([offline tests](test/roughtime_protocol/rfc10049_test.clj) also confirm that the published Appendix B vectors fail under RFC signature contexts)
- **Experimental P-384** — [Roughenough revision 1 vectors](test-resources/p384/vectors.edn) covering singletons and a 64-request batch ([offline tests](test/roughtime_protocol/p384_test.clj))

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

By supporting active versions across both the Google and IETF eras, this library acts as a **compatibility bridge** for cross-version request chaining, while making it straightforward to deploy a server.

## Example Usage

The following in-memory example demonstrates a full end-to-end exchange across all supported Ed25519 versions:

- minting a delegation certificate (server)
- constructing a request (client)
- generating a signed response (server)
- parsing and validating the response (client)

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

  ;; loop over all supported Ed25519 versions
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

In batches of 256 (the UDP server's default batch limit), a single worker produced **194,351 signed RFC v1 replies per second on Apple M5** and **34,298 on AWS Graviton2**, reaching at least 97% of peak single-worker throughput for every protocol on both machines.

![One-worker throughput by batch size on Apple M5 and AWS Graviton2](plots/response-1w.png)

The [throughput benchmark](bench/load_test/sweep.clj) times `server/batch-respond` on prebuilt requests in memory (note the different vertical scales on the two panels).
Adding a second worker yielded a median speedup of **1.91× on M5** and **1.85× on Graviton2** across all 32 protocol and batch-size combinations.

For context, [Tanner Ryan’s Go implementation](https://github.com/tannerryan/roughtime) produced [roughly 2–4× as many signed replies per second](THROUGHPUT.md#clojure-and-go-on-apple-m5) on Apple M5 across batch sizes 4–256, while on EC2 the [128 Mbit/s baseline bandwidth of a `t4g.small`](THROUGHPUT.md#ec2-network-budget) caps sustained inbound traffic at roughly 15,000 RFC v1 requests per second.
See [THROUGHPUT.md](THROUGHPUT.md) for two-worker scaling, P-384 batching behavior, raw CSV data, and reproduction instructions.

### Benchmarks (Per-Request Latency)

These earlier measurements compare per-request latency across implementations, protocol versions, and batch sizes over 5,000 requests:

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

Run the [latency benchmark](bench/load_test/core.clj) locally with `clojure -X:load-test`:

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

### Querying a server over UDP

`client/make-request` sends a UDP request, validates the response signatures and Merkle proof, and returns a verified exchange map for `client/process-time`.
Pass a server map with `:addresses`, `:version-no`, a Base64 `:public-key`, and an optional `:public-key-type` (plus optional `:msg-size`):

| Signing scheme | `:public-key-type` | Raw key bytes (before Base64) |
| --- | --- | ---: |
| Ed25519 | `"ed25519"` (default when omitted) | 32 |
| [P-384](#experimental-p-384) | `"ecdsa-p384"` (required for `0x80000384`) | 52 (49-byte compressed point + 3 zero bytes) |

Before opening a socket, `client/make-request` validates the server map via `client/parse-request-key` (throwing `ExceptionInfo` with `:field` set to `:version-no`, `:public-key-type`, or `:public-key` on invalid input) and selects the first `:addresses` entry with `:protocol "udp"`.
The library uses UDP exclusively ([RFC 10049 assigns port 5319](https://www.rfc-editor.org/rfc/rfc10049.html#section-12.1), while older draft deployments commonly use port 2002); format addresses as `host:port` or `[ipv6]:port`.
Replies must originate from the resolved destination IP address, though the server's source port may differ.

By default, `client/make-request` transmits the same packet and nonce up to three times (`:retries 2`, `:timeout-ms 1000`, with optional `:max-elapsed-ns` to bound the total query budget) and treats timeouts, wrong source IPs, malformed packets, and failed signature checks as retryable failures.
Following [RFC 10049 §5](https://www.rfc-editor.org/rfc/rfc10049.html#section-5), the client tracks failures in-process per long-term public key: the minimum interval between sends starts at 1 second, grows by 1.5× per failure up to 24 hours, and resets only after a verified exchange.

### Building and validating packets offline

For custom transports or tests, `request/make-request` builds a framed request packet as a byte array (use `request/make-request-msg` for the bare TLV message without the 12-byte IETF header, or `(client/build-request-packet server-map nonce)` to build from a server map):

```clj
(require '[roughtime-protocol.request :as request])

(request/make-request {:ver [0]})                          ; Google, 1024 bytes
(request/make-request {:ver [1]})                          ; RFC v1, 1036 bytes
(request/make-request {:ver [1 0x8000000c]})               ; offer both typed Ed25519 formats
(request/make-request {:ver [0x80000384]})                 ; experimental P-384, 1036 bytes
(request/make-request {:ver [0x8000000c]})                 ; typed draft (default), 1036 bytes
(request/make-request {:ver [0x8000000c] :msg-size 1012})  ; 1024-byte IETF packet
```

Key request options:

- `:ver` — vector of offered wire versions (defaults to `[0x8000000c]`).
  Pass `[0]` alone for Google, or 1–32 unique positive uint32 IDs in ascending order for typed drafts, RFC v1, and P-384.
  Because drafts 01–04 use 64-byte nonces, do not mix them in the same offer with 32-byte-nonce versions.
- `:msg-size` — padded TLV message size in bytes (defaults to `1024`, yielding a 1,024-byte Google packet or a 1,036-byte framed IETF packet).
- `:nonce` — generated automatically when omitted (64 bytes for Google and drafts 01–04; 32 bytes for draft 06+, RFC v1, and P-384).
- `:public-key` — raw server public key byte array (32 bytes for Ed25519, 52 bytes for P-384) used to populate the `SRV` selector tag on draft 10 and later.

To verify a reply manually, wrap the raw request and response packets with `client/response->exchange`, call `client/validate-response` (which throws on failure), and pass the exchange to `client/process-time` (which reports the selected wire version in `:response-version`).
For typed Ed25519 replies (`1` and `0x8000000c`), the client checks `SREP.VER` against `SREP.VERS`: if the request offer overlaps `SREP.VERS`, the server must pick a shared version, and if they are disjoint, the client accepts a [version fallback](https://datatracker.ietf.org/doc/html/draft-ietf-ntp-roughtime-15#section-5.1.1) only to an enabled version that passes full cryptographic verification.
When decoding raw TLV bytes directly, call `(tlv/decode-rt-message-recursive msg :request)` for requests and the one-argument form for responses.

### Responding to requests

`server/respond` (for single requests) and `server/batch-respond` (for batches, including mixed Ed25519 versions) take a certificate map from `server/mint-new-certificate-map` (Ed25519) or `server/mint-p384-certificate-map` (P-384) and return the same result map structure:

```clj
;; Single request (including drafts 01 and 02)
(server/respond {:request-bytes packet :cert-map cert-map})

;; Mixed-version batch of drafts [01 08 02 08]
(server/batch-respond packets cert-map)
;; => {:replies [nil reply-1 nil reply-2] :rejected 2 :response-failed 0}
```

- `:replies` — vector with one slot per input packet in original order, containing the encoded reply bytes or `nil`.
- `:rejected` — count of malformed requests, unmatched `SRV` selectors, or non-batchable draft 01/02 requests passed to `batch-respond`.
- `:response-failed` — count of valid requests whose delegation certificate was missing or outside its `:validity-micros` signing window.

Both functions accept `:min-size-bytes`, `:max-size-bytes`, and an optional `:on-error` callback invoked as `(on-error version exception)` once per failed version group (pass options inside the argument map for `respond`, or as a third options map for `batch-respond`).

In a multi-version Ed25519 offer, the server prefers RFC v1 (`1`), then the newest enabled draft, and falls back to the typed draft (`0x8000000c`) when no offered version matches.
Although typed drafts and RFC v1 share Ed25519 keys and Unix-second timestamps, they use distinct case-sensitive signature contexts (`RoughTime\0` in [draft 19](https://www.ietf.org/archive/id/draft-ietf-ntp-roughtime-19.html#section-5.2) versus `Roughtime\0` in [RFC 10049](https://www.rfc-editor.org/rfc/rfc10049.html#section-5.2)), so `mint-new-certificate-map` mints per-version delegations and `batch-respond` signs each version group separately.
Both certificate minters also cache the long-term key's 32-byte `SRV` hash under `:srv` and accept draft 10+ requests that either omit `SRV` or match that identity.

### Experimental P-384

Version `0.5.0` adds opt-in client and server support for [Roughenough's ECDSA P-384 experiment](https://github.com/int08h/roughenough/blob/aa28f53a3ce0df7f975a1d612d991ea480a35abd/doc/P384-SPEC-DELTA.md) (`0x80000384`).
P-384 uses a dedicated server identity: public keys are encoded on the wire as a 49-byte compressed point followed by three zero padding bytes (all 52 bytes feed into `SRV`), signatures use deterministic [RFC 6979](https://www.rfc-editor.org/rfc/rfc6979.html) ECDSA with SHA-384 and [low-S normalization](https://github.com/int08h/roughenough/blob/aa28f53a3ce0df7f975a1d612d991ea480a35abd/doc/P384-SPEC-DELTA.md#53-low-s-rule), and neither client nor server permits fallback between Ed25519 and P-384.

To query the public Sturdy Statistics P-384 endpoint (`roughtime384.sturdystatistics.com:5319`) or a custom P-384 server over UDP:

```clojure
(require '[roughtime-protocol.client :as client]
         '[roughtime-protocol.config :as config])

;; Built-in P-384 preset
(client/process-time (client/make-request (config/ecosystem "SturdyStatistics-p384")))

;; Custom P-384 endpoint
(client/process-time
 (client/make-request
  {:addresses [{:protocol "udp" :address "127.0.0.1:5319"}]
   :version-no 0x80000384
   :public-key-type "ecdsa-p384"
   :public-key (System/getenv "P384_KEY")}))
```

To mint a P-384 delegation certificate (keep the returned map private, as it holds the online signing key) and answer requests on the server side:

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

When parsing raw requests directly without `server/respond`, pass `{:algorithm :ecdsa-p384}` to `request/parse-request`.

## Built-in Server Presets

### Preset key sources

[`config/ecosystem`](src/roughtime_protocol/config.clj) maps known public server names to a UDP address, `:version-no`, `:public-key-type`, and statically pinned `:public-key` (each requesting a 1,024-byte message before framing).
Where an operator runs both typed draft and RFC v1 endpoints, the `-v1` preset targets RFC v1 on UDP 5319 and the unsuffixed preset targets the typed draft on UDP 2002:

| Preset names | Public key source |
| --- | --- |
| `TimeNL` | [SIDN Labs](https://nts.time.nl/) (RFC v1 on UDP 5319) |
| `Alastyr` | [Alastyr](https://ntp.alastyr.com/roughtime.html) (RFC v1 key for UDP 5319) |
| `GNPK` | [GNPK](https://gnpk.zip/ntp#roughtime) |
| `teax`, `teax-v1` | [time.teax.dev](https://time.teax.dev/) |
| `Inutile-FR`, `Inutile-ES`, `Inutile-UK`, `Inutile-US`, `Inutile-US-v1` | DNSSEC-signed TXT records for [`fr`](https://dns.google/resolve?name=fr.ntp.inutile.pro&type=TXT), [`es`](https://dns.google/resolve?name=es.ntp.inutile.pro&type=TXT), [`uk`](https://dns.google/resolve?name=uk.ntp.inutile.pro&type=TXT), and [`us.ntp.inutile.pro`](https://dns.google/resolve?name=us.ntp.inutile.pro&type=TXT) |
| `SturdyStatistics`, `SturdyStatistics-goog`, `SturdyStatistics-v1` | [Sturdy Statistics](https://roughtime.sturdystatistics.com/) (shared Ed25519 key across UDP 2002 and 5319) |
| `SturdyStatistics-p384` | [Sturdy Statistics](#experimental-p-384) dedicated P-384 key for `roughtime384.sturdystatistics.com:5319` |
| `TXRyan`, `TXRyan-goog`, `TXRyan-v1` | [Tanner Ryan](https://time.txryan.com/) |
| `Cloudflare-goog` | [Cloudflare](https://developers.cloudflare.com/time-services/roughtime/usage/) |
| `int08h`, `int08h-goog` | [int08h](https://www.int08h.com/post/public-roughtime-server/) |
| `roughtime.se`, `roughtime.se-v1` | [roughtime.se](https://roughtime.se/) |

Public keys are pinned statically in source and never fetched at runtime.

### Cloudflare preset

Use `"Cloudflare-goog"` (Google version 0) in [`config/ecosystem`](src/roughtime_protocol/config.clj) in place of the retired `"Cloudflare"` draft preset.
Although Cloudflare's offline draft 08 and 11 test vectors pass full validation, live replies observed from Cloudflare's draft endpoint omitted the required [nonce echo](https://datatracker.ietf.org/doc/html/draft-ietf-ntp-roughtime-08#section-6.2.3) and reported a one-second radius on draft 11 (below its [three-second minimum](https://datatracker.ietf.org/doc/html/draft-ietf-ntp-roughtime-11#section-6.2.5)).
The library retains full draft 08 and 11 support and enforces the spec checks uniformly across servers.

## Compatibility Notes

### Message and packet sizes

A Roughtime **message** holds the TLV fields, while a **packet** is the full UDP datagram payload.
Google requests and replies are bare messages; every supported IETF version prepends a 12-byte framing header (`ROUGHTIM` plus the little-endian message length) to both requests and replies.

| Format | Default accepted message bytes | Default accepted packet bytes |
| --- | ---: | ---: |
| Google | 1,024–2,048 | 1,024–2,048 |
| IETF | 1,012–2,048 | 1,024–2,060 |

`request/parse-request`, `server/respond`, and `server/batch-respond` enforce inclusive message bounds `:min-size-bytes` (default `1012`) and `:max-size-bytes` (default `2048`), along with a 1,024-byte minimum wire packet size so both [Google clients](https://roughtime.googlesource.com/roughtime/+/HEAD/PROTOCOL.md) and IETF clients that pad to a 1,024-byte total packet are accepted.
At a lower level, `packet/decode-packet` applies `:min-size-bytes` to the whole packet (pass `{:min-size-bytes 0}` when decoding short replies), and UDP servers must ensure no reply exceeds the length of its request.

### Timestamps and radius

The wire representation of `MIDP`, `MINT`, `MAXT`, and `RADI` varies across protocol eras (all little-endian):

- **Google (`0x00`):** timestamps and `RADI` are Unix microseconds (default 10-second radius = `10,000,000`).
- **IETF drafts 00–07:** timestamps pack the Modified Julian Date into the upper 24 bits and UTC microseconds since midnight into the lower 40 bits (86,400-second days; leap-second encodings fail decoding), and `RADI` is in microseconds.
- **IETF draft 08+, RFC v1, and P-384:** timestamps and `RADI` are whole Unix seconds (default radius = `10`; drafts 10–11 require `RADI >= 3`, and typed formats require `RADI > 0`).

On the client side, `client/process-time` normalizes units across all versions, returning whole Unix seconds in `:midp` and `:maxt` alongside microsecond values in `:midp-micros` and `:radi-micros`.
On the server side, `mint-new-certificate-map` records the common microsecond signing window in `:validity-micros` (rounding draft 08+ expirations down to whole seconds), and `respond` / `batch-respond` fail any request whose sampled midpoint falls outside that window.

### Merkle trees

All wire versions build Merkle trees in natural leaf order, as clarified in [draft 16 §5.4.1](https://datatracker.ietf.org/doc/html/draft-ietf-ntp-roughtime-16#section-5.4.1) (see [tree-notes.md](tree-notes.md) for background).
Google uses full 64-byte SHA-512 nodes, [draft 02](https://datatracker.ietf.org/doc/html/draft-ietf-ntp-roughtime-02#section-6.3) uses SHA-512/256, and all other enabled drafts, RFC v1, and P-384 use the first 32 bytes of SHA-512 (`compat/merkle-opts` selects the digest, width, and ordering for a given version).
Leaf hashes cover the full framed request packet for typed formats (`0x8000000c`, RFC v1, and P-384) and the request nonce for earlier formats.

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
