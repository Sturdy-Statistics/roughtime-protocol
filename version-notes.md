| VER tag    | Revision     | Changelog                                                                                                                                                                                             |
|------------|--------------|-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| 0x00       | google       | Unix microsecond timestamps and microsecond RADI. Full 64-byte SHA-512 Merkle hashes.                                                                                                                 |
| n/a        | 0            | 32-byte Merkle nodes, NONC inside SREP, packed MJD timestamps and microsecond RADI. Unversioned and unsupported by this library.                                                                      |
| 0x80000001 | 1            | request is a packet, not a simple TLV message.  VER required in requests                                                                                                                              |
| 0x80000002 | 2            | Merkle hashes use SHA-512/256.                                                                                                                                                                        |
| 0x80000003 | 3            | NONC moved from SREP to the top level. Merkle hashes return to the first 32 bytes of SHA-512.                                                                                                         |
| 0x80000004 | 4            | MUST NOT respond to messages shorter than 1024 bytes                                                                                                                                                  |
| 0x80000005 | 5            | NONC is 32 bytes                                                                                                                                                                                      |
| 0x80000006 | 6            | no changes                                                                                                                                                                                            |
| 0x80000007 | 7            | Merkle hashes use SHA-512/256. This version is disabled.                                                                                                                                              |
| 0x80000008 | 8            | Padding tag changed to ZZZZ. Merkle hashes return to the first 32 bytes of SHA-512. Timestamps use Unix seconds. RADI uses seconds.                                                                   |
| 0x80000009 | 9            | no changes                                                                                                                                                                                            |
| 0x8000000a | 10           | Request VER entries must be unique, in any order. SRV is optional and must be validated when present.                                                                                                 |
| 0x8000000b | 11           | no changes                                                                                                                                                                                            |
| 0x8000000c | 12 | Untyped, unsupported. Hash the whole request packet. Sign VER and VERS inside SREP. Change the DELE context. Sort request versions and limit PATH to 32 hashes. |
| 0x8000000c | 13 | Untyped, unsupported. Limit VER to 32 entries. |
| 0x8000000c | 14 | Require TYPE=0 in requests and TYPE=1 in responses. See [why the untyped form is unsupported](README.md#protocol-support). |
| 0x8000000c | 15 | Same typed format. |
| 0x8000000c | 16 | Clarify natural Merkle proof ordering, retries and UDP message sizes. |
| 0x8000000c | 17 | Editorial changes. |
| 0x8000000c | 18 | Require exponential backoff, ignore unknown request tags and versions, and limit tree height to fit the UDP reply. |
| 0x8000000c | 19 | Editorial changes. |
| 0x00000001 | [RFC 10049](https://www.rfc-editor.org/rfc/rfc10049.html#section-5) | Keep the typed layout. Use Roughtime in place of RoughTime in both signature contexts. UDP port 5319. |

This library supports UDP only. [Client retries](README.md#udp-retries)
use exponential backoff across all supported wire versions.
