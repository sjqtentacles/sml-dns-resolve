# sml-dns-resolve

[![CI](https://github.com/sjqtentacles/sml-dns-resolve/actions/workflows/ci.yml/badge.svg)](https://github.com/sjqtentacles/sml-dns-resolve/actions/workflows/ci.yml)

A pure DNS stub resolver with a TTL-aware LRU cache for Standard ML, built on
the [`sml-dns`](https://github.com/sjqtentacles/sml-dns) wire codec and the
[`sml-lru`](https://github.com/sjqtentacles/sml-lru) cache.

Part of the `sjqtentacles` monorepo of SML libraries.

## Features

- `DnsQuestion` — convenience builders for A/AAAA/MX/TXT/PTR queries.
- `DnsAnswer` (via `extract`) — typed answer extraction from a decoded DNS
  response, with CNAME chain following up to depth 8. `records` and
  `lookupRecords` give the decoded records of any type, PTR and SOA included;
  `ptrTarget` reads the name in a PTR record.
- `DnsCache` — TTL-aware in-memory cache with LRU eviction. An answer expires
  after its smallest record TTL, or the cache's own `ttl` if that is sooner.
  `lookup` only reads; `fetch` also marks the entry as used. Built on
  `sml-lru`'s logical-clock `makeTtl`/`getAt`/`putAt` primitives.
- `DnsResolver` — pure iterative stub: `resolve : cache -> int -> question ->
  Dns.message -> cache * rr list result`. Propagates NXDOMAIN, SERVFAIL,
  Refused, and Truncated (TC bit) as typed errors, and answers `Err mismatch`
  to a message that is not a response to the question asked.

## Status

Working — cache TTL expiry, LRU eviction, CNAME chains, NXDOMAIN/SERVFAIL, TC
flag, question matching and MX/TXT/PTR extraction are covered by the test suite.

## Portability

Pure Standard ML using only the Basis library (plus the vendored `sml-dns`
and `sml-lru`) — no FFI, no threads, no sockets. Verified on **MLton** and
**Poly/ML**, with identical, deterministic output across both.

## Building and testing

```sh
make test        # build + run the suite under MLton (default)
make test-poly   # run the suite under Poly/ML
make all-tests   # run under both
make clean
```

## Usage

```sml
(* Build a question. *)
val q = DnsResolve.aQuestion "example.com"

(* Create a TTL-aware cache (capacity 1000, ttl at most 300 ticks). *)
val cache = DnsResolve.makeCache { capacity = 1000, ttl = 300 }

(* After sending the query and decoding the response: *)
val (cache', result) = DnsResolve.resolve cache 42 q decodedResponse
val () =
  case result of
      DnsResolve.Ok rrs => (* use typed records *)
        app (fn DnsResolve.ARec { address, ... } =>
                 print ("A: " ^ addrToString address ^ "\n")
               | _ => ()) rrs
    | DnsResolve.Err DnsResolve.NxDomain => print "no such domain\n"
    | DnsResolve.Err DnsResolve.Truncated => print "retry over TCP\n"
    | _ => print "error\n"

(* Later lookup: consult the cache before re-querying. *)
val cached = DnsResolve.lookup cache' 100 ("example.com", DnsResolve.typeA)
```

## Example

`make example` builds and runs [`examples/demo.sml`](examples/demo.sml), which
resolves hand-built `Dns.message` responses through a TTL-aware cache,
following a CNAME chain and hitting NXDOMAIN, all off a logical clock (output
is byte-identical under MLton and Poly/ML):

```
DNS resolve demo
resolve example.com/A at t=0  -> Ok [example.com A 93.184.216.34 (ttl 300)]
cache size after store        = 1
lookup at t=5  (within ttl=10) -> example.com A 93.184.216.34 (ttl 295)
lookup at t=20 (past ttl=10)   -> NONE
resolve www.example.com/A (via CNAME) -> Ok [example.com A 93.184.216.34 (ttl 300)]
resolve nonexistent.example/A          -> Err NxDomain
final cache size                       = 2
```

## Dependencies

- [`sml-dns`](https://github.com/sjqtentacles/sml-dns) — RFC 1035 wire codec
  (`Dns.encode`/`Dns.decode`, typed `rdata`).
- [`sml-lru`](https://github.com/sjqtentacles/sml-lru) — purely functional
  bounded cache with TTL and LRU/LFU eviction.

## Installing with smlpkg

```sh
smlpkg add github.com/sjqtentacles/sml-dns-resolve
smlpkg sync
```

Then reference the library basis from your own `.mlb`:

```
lib/github.com/sjqtentacles/sml-dns-resolve/sml-dns-resolve.mlb
```

## License

MIT. See [LICENSE](LICENSE).
