(* dnsresolve.sig

   A pure DNS stub resolver built on the `sml-dns` wire codec (RFC 1035).

   This library layers three things on top of the raw message codec:

     1. `DnsQuestion` -- convenience builders for A/AAAA/MX/TXT/PTR queries.
     2. `DnsAnswer`   -- typed answer extraction from a decoded response,
        including CNAME chain following so a query for an `A` record that
        returns `A -> CNAME -> CNAME -> A` yields the terminal address.
     3. `DnsCache`    -- a TTL-aware in-memory cache with LRU eviction, built
        on the vendored `sml-lru` `makeTtl`/`putAt`/`getAt` logical-clock
        primitives. Entries expire after their smallest record TTL, or `ttl`
        ticks after their last write if that is sooner; the cache holds at most
        `capacity` entries, evicting least-recently-used.
     4. `DnsResolver` -- a pure iterative stub: `resolve` takes a cache, a
        logical clock value, and a question, and returns the updated cache
        plus a typed answer or an error. It follows CNAME chains up to depth 8
        and propagates NXDOMAIN (rcode 3) and SERVFAIL (rcode 2) as `Err`.

   Everything is pure: `resolve` returns a new cache rather than mutating.
   There is no I/O -- the caller is expected to (a) consult the cache, (b) if
   missing, send the query bytes produced by `Dns.encode` and read back a
   response, (c) decode it with `Dns.decode`, and (d) call `store`/`resolve`
   to update the cache. The `DnsResolver.resolve` here is the pure
   cache+answer step given an already-decoded response. *)

signature DNS_RESOLVE =
sig
  (* ---- Questions ---- *)

  type question = { qname : string, qtype : int, qclass : int }

  (* Standard RR type codes (RFC 1035 + RFC 3596). *)
  val typeA    : int   (* 1  *)
  val typeNS   : int   (* 2  *)
  val typeCNAME: int   (* 5  *)
  val typeMX   : int   (* 15 *)
  val typeTXT  : int   (* 16 *)
  val typeAAAA : int   (* 28 *)
  val typePTR  : int   (* 12 *)

  (* Class IN = 1. *)
  val classIN : int

  (* Convenience builders for class-IN queries. *)
  val aQuestion    : string -> question
  val aaaaQuestion : string -> question
  val mxQuestion   : string -> question
  val txtQuestion  : string -> question
  val ptrQuestion  : string -> question

  (* ---- Typed answers ---- *)

  (* A typed resource record extracted from a decoded DNS response. The
     constructor mirrors the relevant subset of `Dns.rdata`; for a record of any
     other type (PTR, SOA, SRV, ...) use `records` or `lookupRecords`. A `ttl`
     with the top bit set on the wire reads as 0 (RFC 2181 section 8). *)
  datatype rr =
      ARec    of { name : string, ttl : int, address : int * int * int * int }
    | AAAARec of { name : string, ttl : int, address : int list }
    | CnameRec of { name : string, ttl : int, target : string }
    | MXRec   of { name : string, ttl : int, pref : int, exchange : string }
    | TXTRec  of { name : string, ttl : int, text : string list }
    | NSRec   of { name : string, ttl : int, ns : string }

  (* Extract typed records from a decoded response, following CNAME chains. The
     name, type and class wanted are those of the message's own question, which
     this function does not check: use `resolve` for a response from the network.
     A record of a type that `rr` has no constructor for is left out; `records`
     has it. For an A query whose answer section contains CNAMEs pointing to a terminal A, the returned list contains the terminal
     A record(s); intermediate CNAMEs are not included. `maxDepth` caps CNAME
     chain length (8 is the RFC-reasonable bound); deeper chains return the
     records found so far. *)
  val extract : Dns.message -> int -> rr list

  (* The records `extract` finds, of whatever type and as decoded. *)
  val records : Dns.message -> int -> Dns.rr list

  (* The name that a PTR record holds, or NONE for a record of another type or
     one whose RDATA is not exactly one name. *)
  val ptrTarget : Dns.rr -> string option

  (* ---- Result type ---- *)

  datatype resolveError =
      NxDomain        (* rcode 3: name does not exist             *)
    | ServFail        (* rcode 2: server failure                  *)
    | Truncated       (* TC bit set: response truncated, retry TCP*)
    | Refused         (* rcode 5: query refused                   *)
    | Other of int    (* any other non-zero rcode, or `mismatch`   *)

  datatype 'a result = Ok of 'a | Err of resolveError

  (* What `resolve` reports for a message that is not a response to the question
     asked. It is `Other ~1`, which no rcode is. *)
  val mismatch : resolveError

  (* ---- Cache ---- *)

  (* The cache is parameterized by a logical clock. A cache entry stores the
     typed answer for a (name, qtype) pair in class IN and expires after the
     smallest TTL among its records, or `ttl` ticks after its last write if that
     is sooner. `capacity` bounds the number of entries (LRU eviction). Names
     are compared as `Dns.encodeName` encodes them, without regard to case: a trailing dot or
     another way to escape a byte makes no other name. *)
  type cache

  (* Create a fresh TTL-aware LRU cache with the given capacity. `ttl` is in
     logical ticks, the unit record TTLs are taken in too. A capacity below 1
     or a negative `ttl` disables caching: `store` then has no effect. *)
  val makeCache : { capacity : int, ttl : int } -> cache

  (* Look up a (name, qtype) at logical time `now`. Returns NONE if absent or
     expired. Each record's `ttl` is what is left of it at `now`. This does not
     count as a use of the entry for LRU eviction; `fetch` does. *)
  val lookup : cache -> int -> string * int -> rr list option

  (* `lookup`, giving the records as decoded and including those of a type that
     `rr` has no constructor for, such as the answer to `ptrQuestion`. *)
  val lookupRecords : cache -> int -> string * int -> Dns.rr list option

  (* `lookup`, also returning the cache with the entry found marked as the most
     recently used. *)
  val fetch : cache -> int -> string * int -> rr list option * cache

  (* Store a typed answer for (name, qtype) at logical time `now`, returning
     the updated cache. *)
  val store : cache -> int -> string * int -> rr list -> cache

  (* Drop all entries whose TTL has expired at `now`. Returns the updated
     cache and the count of evicted entries. *)
  val expire : cache -> int -> cache * int

  (* Current number of entries (including any that would be expired at the
     last touched time; call `expire` first to purge). *)
  val size : cache -> int

  (* ---- Resolver ---- *)

  (* The maximum CNAME chain depth followed (8). *)
  val maxCnameDepth : int

  (* Pure resolution step: given a cache, the current logical time, a
     question, and the decoded response message for that question, update the
     cache with the answer and return the typed result. A message that is not a
     response (QR clear), or whose question is not the one given, returns
     `Err mismatch`; the message ID is for the caller to check. If the TC
     bit is set, returns `Err Truncated` (caller should retry over TCP). If
     rcode is non-zero, returns the appropriate `Err`. Otherwise extracts the
     typed records (following CNAMEs) and stores them in the cache (class IN
     only) before returning `Ok`. As with `extract`, records that `rr` has no
     constructor for are not in the list returned; get them with `records` or, from
     the cache returned, `lookupRecords`. The TTLs of the CNAMEs followed also limit how
     long the answer is cached. *)
  val resolve : cache -> int -> question -> Dns.message -> cache * rr list result
end
