(* Tests for sml-dns-resolve.

   Covers: question builders, cache TTL expiry, LRU eviction, CNAME chain
   following, NXDOMAIN propagation, iterative resolution fixture, and
   truncation flag detection. DNS message fixtures are built with the vendored
   Dns.encode so the tests are self-contained and deterministic. *)

structure DnsResolveTests =
struct
  open Harness

  (* Build a minimal DNS response message with the given rcode, TC flag, and
     answer RRs. id=1, qr=true, rd=true, ra=true. *)
  fun mkResponse { id, rcode, tc, question, answers } =
    let
      val msg : Dns.message =
        { header =
            { id = id, qr = true, opcode = 0, aa = true, tc = tc,
              rd = true, ra = true, z = 0, rcode = rcode },
          questions = [question],
          answers = answers,
          authority = [],
          additional = [] }
    in
      Dns.encode msg
    end

  fun run () =
    let
      val () = section "question builders"

      val aq = DnsResolve.aQuestion "example.com"
      val () = checkString "aQuestion name" ("example.com", #qname aq)
      val () = checkInt "aQuestion type" (DnsResolve.typeA, #qtype aq)
      val () = checkInt "aQuestion class" (DnsResolve.classIN, #qclass aq)

      val aaaq = DnsResolve.aaaaQuestion "example.com"
      val () = checkInt "aaaaQuestion type" (DnsResolve.typeAAAA, #qtype aaaq)

      val mxq = DnsResolve.mxQuestion "example.com"
      val () = checkInt "mxQuestion type" (DnsResolve.typeMX, #qtype mxq)

      val txtq = DnsResolve.txtQuestion "example.com"
      val () = checkInt "txtQuestion type" (DnsResolve.typeTXT, #qtype txtq)

      val ptrq = DnsResolve.ptrQuestion "1.0.0.10.in-addr.arpa"
      val () = checkInt "ptrQuestion type" (DnsResolve.typePTR, #qtype ptrq)

      val () = section "cache TTL expiry"

      (* Cache with ttl=10, capacity=100. Store at t=0, lookup at t=5 (hit),
         then at t=11 (miss -- expired). *)
      val cache0 = DnsResolve.makeCache { capacity = 100, ttl = 10 }
      val aAnswer = [DnsResolve.ARec
        { name = "example.com", ttl = 30, address = (93, 184, 216, 34) }]
      val cache1 = DnsResolve.store cache0 0
        ("example.com", DnsResolve.typeA) aAnswer
      val hit5 = DnsResolve.lookup cache1 5
        ("example.com", DnsResolve.typeA)
      val () = checkBool "cache hit before TTL" (true, Option.isSome hit5)
      val miss11 = DnsResolve.lookup cache1 11
        ("example.com", DnsResolve.typeA)
      val () = checkBool "cache miss after TTL" (true, not (Option.isSome miss11))

      val () = section "cache LRU eviction"

      (* capacity=2, ttl=1000. Insert three distinct keys; the first should be
         evicted when the third is inserted. *)
      val cache0b = DnsResolve.makeCache { capacity = 2, ttl = 1000 }
      val r1 = [DnsResolve.ARec { name = "a.com", ttl = 100, address = (1,1,1,1) }]
      val r2 = [DnsResolve.ARec { name = "b.com", ttl = 100, address = (2,2,2,2) }]
      val r3 = [DnsResolve.ARec { name = "c.com", ttl = 100, address = (3,3,3,3) }]
      val c1 = DnsResolve.store cache0b 1 ("a.com", DnsResolve.typeA) r1
      val c2 = DnsResolve.store c1 2 ("b.com", DnsResolve.typeA) r2
      (* Re-store a.com at t=3 so b.com becomes LRU. *)
      val c2b = DnsResolve.store c2 3 ("a.com", DnsResolve.typeA) r1
      val c3 = DnsResolve.store c2b 4 ("c.com", DnsResolve.typeA) r3
      val aHit = DnsResolve.lookup c3 5 ("a.com", DnsResolve.typeA)
      val bHit = DnsResolve.lookup c3 5 ("b.com", DnsResolve.typeA)
      val cHit = DnsResolve.lookup c3 5 ("c.com", DnsResolve.typeA)
      val () = checkBool "a.com still present (re-stored)" (true, Option.isSome aHit)
      val () = checkBool "b.com evicted (LRU)" (true, not (Option.isSome bHit))
      val () = checkBool "c.com present" (true, Option.isSome cHit)

      val () = section "CNAME chain following"

      (* Question: A for "www.example.com".
         Answers: www.example.com CNAME alias.example.com,
                  alias.example.com CNAME example.com,
                  example.com A 93.184.216.34.
         extract should follow the chain and return the terminal A record. *)
      val cnameMsg =
        mkResponse
          { id = 1, rcode = 0, tc = false,
            question = { qname = "www.example.com", qtype = 1, qclass = 1 },
            answers =
              [ { name = "www.example.com", class = 1, ttl = 0w300,
                  rdata = Dns.CNAME "alias.example.com" },
                { name = "alias.example.com", class = 1, ttl = 0w300,
                  rdata = Dns.CNAME "example.com" },
                { name = "example.com", class = 1, ttl = 0w300,
                  rdata = Dns.A (93, 184, 216, 34) } ] }
      val cnameDecoded = Dns.decode cnameMsg
      val cnameAnswer = DnsResolve.extract cnameDecoded DnsResolve.maxCnameDepth
      val () = checkInt "CNAME chain yields one A record" (1, List.length cnameAnswer)
      val () =
        case cnameAnswer of
            [DnsResolve.ARec { address, ... }] =>
              checkBool "CNAME chain terminal address"
                (true, address = (93, 184, 216, 34))
          | _ => checkBool "CNAME chain shape" (true, false)

      val () = section "NXDOMAIN propagation"

      val nxMsg =
        mkResponse
          { id = 2, rcode = 3, tc = false,
            question = { qname = "nonexistent.example", qtype = 1, qclass = 1 },
            answers = [] }
      val nxDecoded = Dns.decode nxMsg
      val (nxCache, nxResult) =
        DnsResolve.resolve (DnsResolve.makeCache { capacity = 10, ttl = 100 })
          0 (DnsResolve.aQuestion "nonexistent.example") nxDecoded
      val () =
        case nxResult of
            DnsResolve.Err DnsResolve.NxDomain =>
              checkBool "NXDOMAIN -> Err NxDomain" (true, true)
          | _ => checkBool "NXDOMAIN -> Err NxDomain" (true, false)

      val () = section "SERVFAIL propagation"

      val sfMsg =
        mkResponse
          { id = 3, rcode = 2, tc = false,
            question = { qname = "broken.example", qtype = 1, qclass = 1 },
            answers = [] }
      val sfDecoded = Dns.decode sfMsg
      val (_, sfResult) =
        DnsResolve.resolve (DnsResolve.makeCache { capacity = 10, ttl = 100 })
          0 (DnsResolve.aQuestion "broken.example") sfDecoded
      val () =
        case sfResult of
            DnsResolve.Err DnsResolve.ServFail =>
              checkBool "SERVFAIL -> Err ServFail" (true, true)
          | _ => checkBool "SERVFAIL -> Err ServFail" (true, false)

      val () = section "truncation flag"

      val tcMsg =
        mkResponse
          { id = 4, rcode = 0, tc = true,
            question = { qname = "big.example", qtype = 1, qclass = 1 },
            answers =
              [ { name = "big.example", class = 1, ttl = 0w60,
                  rdata = Dns.A (1, 2, 3, 4) } ] }
      val tcDecoded = Dns.decode tcMsg
      val (_, tcResult) =
        DnsResolve.resolve (DnsResolve.makeCache { capacity = 10, ttl = 100 })
          0 (DnsResolve.aQuestion "big.example") tcDecoded
      val () =
        case tcResult of
            DnsResolve.Err DnsResolve.Truncated =>
              checkBool "TC bit -> Err Truncated" (true, true)
          | _ => checkBool "TC bit -> Err Truncated" (true, false)

      val () = section "iterative resolution fixture"

      (* A clean A query: question for example.com, answer 93.184.216.34.
         resolve should store it in the cache and return Ok. *)
      val okMsg =
        mkResponse
          { id = 5, rcode = 0, tc = false,
            question = { qname = "example.com", qtype = 1, qclass = 1 },
            answers =
              [ { name = "example.com", class = 1, ttl = 0w300,
                  rdata = Dns.A (93, 184, 216, 34) } ] }
      val okDecoded = Dns.decode okMsg
      val cacheStart = DnsResolve.makeCache { capacity = 10, ttl = 100 }
      val (cacheAfter, okResult) =
        DnsResolve.resolve cacheStart 7
          (DnsResolve.aQuestion "example.com") okDecoded
      val () =
        case okResult of
            DnsResolve.Ok rrs =>
              (checkInt "resolve yields one record" (1, List.length rrs);
               case rrs of
                   [DnsResolve.ARec { address, ... }] =>
                     checkBool "resolve address correct"
                       (true, address = (93, 184, 216, 34))
                 | _ => checkBool "resolve shape" (true, false))
          | _ => checkBool "resolve Ok" (true, false)
      (* The cache should now contain the answer. *)
      val cached = DnsResolve.lookup cacheAfter 8
        ("example.com", DnsResolve.typeA)
      val () = checkBool "resolve stored in cache" (true, Option.isSome cached)

      val () = section "MX and TXT extraction"

      val mxMsg =
        mkResponse
          { id = 6, rcode = 0, tc = false,
            question = { qname = "example.com", qtype = 15, qclass = 1 },
            answers =
              [ { name = "example.com", class = 1, ttl = 0w300,
                  rdata = Dns.MX { pref = 10, exchange = "mail.example.com" } },
                { name = "example.com", class = 1, ttl = 0w300,
                  rdata = Dns.MX { pref = 20, exchange = "mx2.example.com" } } ] }
      val mxDecoded = Dns.decode mxMsg
      val mxAnswer = DnsResolve.extract mxDecoded DnsResolve.maxCnameDepth
      val () = checkInt "MX answer count" (2, List.length mxAnswer)

      val txtMsg =
        mkResponse
          { id = 7, rcode = 0, tc = false,
            question = { qname = "example.com", qtype = 16, qclass = 1 },
            answers =
              [ { name = "example.com", class = 1, ttl = 0w300,
                  rdata = Dns.TXT ["v=spf1 -all"] } ] }
      val txtDecoded = Dns.decode txtMsg
      val txtAnswer = DnsResolve.extract txtDecoded DnsResolve.maxCnameDepth
      val () = checkInt "TXT answer count" (1, List.length txtAnswer)
    in
      ()
    end
end
