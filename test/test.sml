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

  structure D = DnsResolve

  fun aRR (name, class, ttl) : Dns.rr =
    { name = name, class = class, ttl = ttl, rdata = Dns.A (192, 0, 2, 1) }
  fun cnameRR (name, ttl, target) : Dns.rr =
    { name = name, class = 1, ttl = ttl, rdata = Dns.CNAME target }

  (* A decoded response, with the header fields that matter here. *)
  fun response { qr, tc, rcode, questions, answers } : Dns.message =
    { header =
        { id = 1, qr = qr, opcode = 0, aa = false, tc = tc,
          rd = true, ra = true, z = 0, rcode = rcode },
      questions = questions, answers = answers,
      authority = [], additional = [] }
  fun okResponse (question, answers) =
    response { qr = true, tc = false, rcode = 0,
               questions = [question], answers = answers }

  fun cacheOf capacity = D.makeCache { capacity = capacity, ttl = 1000 }
  fun aRec (name, ttl) = [D.ARec { name = name, ttl = ttl, address = (192, 0, 2, 1) }]
  fun has cache now name = Option.isSome (D.lookup cache now (name, D.typeA))
  fun isMismatch (_, D.Err e) = e = D.mismatch
    | isMismatch _ = false

  fun runMatching () =
    let
      val () = section "response matches the question"

      val bank = D.aQuestion "bank.example"
      fun ask msg = D.resolve (cacheOf 10) 0 bank msg
      val good = [aRR ("bank.example", 1, 0w60)]

      val evil = ask (okResponse (D.aQuestion "evil.example",
                                  [aRR ("evil.example", 1, 0w60)]))
      val () = check "other name -> Err Mismatch" (isMismatch evil)
      val () = checkInt "other name is not cached" (0, D.size (#1 evil))
      val () = check "other type -> Err Mismatch"
        (isMismatch (ask (okResponse (D.aaaaQuestion "bank.example", good))))
      val () = check "other class -> Err Mismatch"
        (isMismatch (ask (okResponse
          ({ qname = "bank.example", qtype = 1, qclass = 3 }, good))))
      val () = check "query (QR clear) -> Err Mismatch"
        (isMismatch (ask (response { qr = false, tc = false, rcode = 0,
                                     questions = [bank], answers = good })))
      val () = check "no question -> Err Mismatch"
        (isMismatch (ask (response { qr = true, tc = false, rcode = 0,
                                     questions = [], answers = good })))
      val () = check "two questions -> Err Mismatch"
        (isMismatch (ask (response { qr = true, tc = false, rcode = 0,
                                     questions = [bank, bank], answers = good })))
      val () = check "NXDOMAIN for another name -> Err Mismatch"
        (isMismatch (ask (response { qr = true, tc = false, rcode = 3,
                                     questions = [D.aQuestion "evil.example"],
                                     answers = [] })))
      val () = check "FORMERR without a question -> Err (Other 1)"
        (case ask (response { qr = true, tc = false, rcode = 1,
                              questions = [], answers = [] }) of
             (_, D.Err (D.Other 1)) => true
           | _ => false)
      val () = check "name matches in any case"
        (case ask (okResponse (D.aQuestion "BANK.example", good)) of
             (_, D.Ok [_]) => true
           | _ => false)
      val () = check "answer of another class is ignored"
        (case ask (okResponse (bank, [aRR ("bank.example", 3, 0w60)])) of
             (_, D.Ok []) => true
           | _ => false)
      val chaos = { qname = "bank.example", qtype = 1, qclass = 3 }
      val () = check "class CH answer is returned but not cached as IN"
        (case D.resolve (cacheOf 10) 0 chaos
                (okResponse (chaos, [aRR ("bank.example", 3, 0w60)])) of
             (c, D.Ok [_]) => D.size c = 0
           | _ => false)

      val any = { qname = "bank.example", qtype = 1, qclass = 255 }
      val () = check "class ANY accepts an IN answer"
        (case D.resolve (cacheOf 10) 0 any (okResponse (any, good)) of
             (_, D.Ok [_]) => true
           | _ => false)

      val () = section "spellings of a name"
      (* asked and answered as the name reads after a trip over the wire *)
      fun viaWire name =
        let
          val question = D.aQuestion name
          val msg = Dns.decode (Dns.encode (okResponse (question, [aRR (name, 1, 0w60)])))
        in
          case D.resolve (cacheOf 10) 0 question msg of
              (c, D.Ok [_]) => has c 1 name andalso has c 1 (#qname (hd (#questions msg)))
            | _ => false
        end
      val () = check "escaped dot as \\\\046" (viaWire "a\\046b.example")
      val () = check "escaped letter" (viaWire "\\119ww.example")
      val () = check "escaped bytes" (viaWire "caf\\195\\169.example")
      val () = check "an escaped dot is not a separator"
        (not (has (D.store (cacheOf 10) 0 ("a\\.b", D.typeA) (aRec ("a\\.b", 60))) 1 "a.b"))
      val () = check "a name with no wire form is its own key"
        (let val c = D.store (cacheOf 10) 0 ("a..b", D.typeA) (aRec ("a..b", 60))
         in has c 1 "A..b" andalso not (has c 1 "a.b") end)
      val abs = D.aQuestion "example.com."
      val msg = Dns.decode (Dns.encode
                  (okResponse (abs, [aRR ("example.com", 1, 0w60)])))
      val (c, _) = D.resolve (cacheOf 10) 0 abs msg
      val () = check "stored absolute, found relative" (has c 1 "example.com")
      val () = check "stored absolute, found absolute" (has c 1 "Example.com.")
      val c = D.store (cacheOf 10) 0 ("a\\.", D.typeA) (aRec ("a\\.", 60))
      val () = check "escaped final dot is part of the label"
        (has c 1 "a\\." andalso has c 1 "a\\.." andalso not (has c 1 "a\\"))
    in
      ()
    end

  fun runRecordTtl () =
    let
      val () = section "record TTL"

      fun ttlAt cache now name =
        case D.lookup cache now (name, D.typeA) of
            SOME [D.ARec { ttl, ... }] => ttl
          | _ => ~1
      val c = D.store (cacheOf 10) 100 ("x.com", D.typeA) (aRec ("x.com", 5))
      val () = checkInt "full TTL when stored" (5, ttlAt c 100 "x.com")
      val () = checkInt "TTL counts down" (2, ttlAt c 103 "x.com")
      val () = check "present at its TTL" (has c 105 "x.com")
      val () = check "gone after its TTL" (not (has c 106 "x.com"))
      val c = D.store (cacheOf 10) 0 ("x.com", D.typeA)
                (aRec ("x.com", 50) @ aRec ("x.com", 7))
      val () = check "smallest TTL of the set decides"
        (has c 7 "x.com" andalso not (has c 8 "x.com"))
      val c = D.store (D.makeCache { capacity = 10, ttl = 10 }) 0
                ("x.com", D.typeA) (aRec ("x.com", 50))
      val () = check "cache ttl is still the upper bound"
        (has c 10 "x.com" andalso not (has c 11 "x.com"))

      val www = D.aQuestion "www.x.com"
      val chain = [cnameRR ("www.x.com", 0w5, "x.com"), aRR ("x.com", 1, 0w300)]
      val (c, _) = D.resolve (cacheOf 10) 0 www (okResponse (www, chain))
      val () = check "TTL of a followed CNAME counts"
        (has c 5 "www.x.com" andalso not (has c 6 "www.x.com"))

      fun wireTtl w =
        case D.extract (okResponse (www, [aRR ("www.x.com", 1, w)])) 8 of
            [D.ARec { ttl, ... }] => ttl
          | _ => ~1
      val () = checkInt "largest TTL" (2147483647, wireTtl 0wx7FFFFFFF)
      val () = checkInt "top bit set reads as 0" (0, wireTtl 0wx80000000)
      val () = checkInt "all bits set reads as 0" (0, wireTtl 0wxFFFFFFFF)
      val c = D.store (D.makeCache { capacity = 10, ttl = 2147483647 }) 0
                ("x.com", D.typeA) (aRec ("x.com", 2147483647))
      val () = check "largest TTLs do not overflow" (has c 2147483647 "x.com")
    in
      ()
    end

  fun runCache () =
    let
      val () = section "cache reads, expiry and capacity"

      fun put (name, now, c) = D.store c now (name, D.typeA) (aRec (name, 500))
      val c = put ("b.com", 2, put ("a.com", 1, cacheOf 2))
      val (hit, c') = D.fetch c 3 ("a.com", D.typeA)
      val () = check "fetch finds what lookup finds"
        (hit = D.lookup c 3 ("a.com", D.typeA) andalso Option.isSome hit)
      val c'' = put ("c.com", 4, c')
      val () = check "fetched entry survives eviction" (has c'' 5 "a.com")
      val () = check "entry not fetched is evicted" (not (has c'' 5 "b.com"))
      val () = check "fetch of a missing name"
        (not (Option.isSome (#1 (D.fetch c 3 ("z.com", D.typeA)))))

      val c = D.makeCache { capacity = 10, ttl = 10 }
      val c = D.store c 0 ("old.com", D.typeA) (aRec ("old.com", 500))
      val c = D.store c 5 ("short.com", D.typeA) (aRec ("short.com", 2))
      val c = D.store c 5 ("none.com", D.typeA) []
      val (c0, n0) = D.expire c 7
      val () = checkInt "nothing expired: count" (0, n0)
      val () = checkInt "nothing expired: size" (3, D.size c0)
      val (c1, n1) = D.expire c 11
      val () = checkInt "expire counts both kinds" (2, n1)
      val () = checkInt "expire drops them" (1, D.size c1)
      val () = check "expire keeps the live entry" (has c1 15 "none.com")
      val () = check "kept entry still expires on time" (not (has c1 16 "none.com"))
      val (c2, n2) = D.expire c 100
      val () = checkInt "all expired: count" (3, n2)
      val () = checkInt "all expired: size" (0, D.size c2)

      (* expire must keep the recency order: a.com was used last *)
      val c = put ("b.com", 2, put ("a.com", 1, cacheOf 2))
      val (_, c) = D.fetch c 3 ("a.com", D.typeA)
      val c = put ("c.com", 5, #1 (D.expire c 4))
      val () = check "expire keeps recency order"
        (has c 6 "a.com" andalso not (has c 6 "b.com"))

      val () = checkInt "capacity 0 stores nothing" (0, D.size (put ("a.com", 0, cacheOf 0)))
      val () = checkInt "capacity ~1 stores nothing" (0, D.size (put ("a.com", 0, cacheOf ~1)))
      val none = D.makeCache { capacity = 10, ttl = ~1 }
      val () = checkInt "negative ttl stores nothing" (0, D.size (put ("a.com", 0, none)))
      val () = check "negative ttl finds nothing" (not (has (put ("a.com", 0, none)) 0 "a.com"))
      val () = checkInt "cache that stores nothing: expire" (0, #2 (D.expire none 5))
      val zero = put ("a.com", 3, D.makeCache { capacity = 10, ttl = 0 })
      val () = check "ttl 0 lasts for its own tick"
        (has zero 3 "a.com" andalso not (has zero 4 "a.com"))
      val () = checkInt "capacity 1 stores one"
        (1, D.size (put ("b.com", 1, put ("a.com", 0, cacheOf 1))))
    in
      ()
    end

  fun runOtherTypes () =
    let
      val () = section "PTR and other record types"

      val ptr = D.ptrQuestion "4.3.2.1.in-addr.arpa"
      fun ptrWith data =
        D.records
          (okResponse (ptr,
            [ { name = #qname ptr, class = 1, ttl = 0w60,
                rdata = Dns.UNKNOWN { rtype = 12, data = data } } ])) 8
      val name = Dns.encodeName "host.example"
      val () = check "PTR answer"
        (List.map D.ptrTarget (ptrWith name) = [SOME "host.example"])
      val () = check "PTR RDATA that is not a name"
        (List.map D.ptrTarget (ptrWith (Word8Vector.fromList [0w9, 0w65])) = [NONE])
      val () = check "PTR RDATA with bytes after the name"
        (List.map D.ptrTarget (ptrWith (Word8Vector.concat [name, name])) = [NONE])
      val () = check "an A record has no PTR target"
        (D.ptrTarget (aRR ("x.com", 1, 0w60)) = NONE)

      val (c, res) = D.resolve (cacheOf 10) 0 ptr
        (okResponse (ptr,
          [ { name = #qname ptr, class = 1, ttl = 0w60,
              rdata = Dns.UNKNOWN { rtype = 12, data = name } } ]))
      val () = check "PTR answer leaves no typed record"
        (case res of D.Ok [] => true | _ => false)
      fun cached now =
        Option.map (List.map (fn r => (D.ptrTarget r, #ttl r)))
          (D.lookupRecords c now (#qname ptr, D.typePTR))
      val () = check "PTR answer is cached, with the TTL left"
        (cached 20 = SOME [(SOME "host.example", 0w40)])
      val () = check "PTR answer expires after its TTL"
        (cached 60 = SOME [(SOME "host.example", 0w0)] andalso cached 61 = NONE)
      val c = D.store (cacheOf 10) 0 ("x.com", D.typeA) (aRec ("x.com", 9))
      val () = check "lookupRecords of a stored typed record"
        (D.lookupRecords c 4 ("x.com", D.typeA) = SOME [aRR ("x.com", 1, 0w5)])

      val soa = Dns.SOA { mname = "ns.x.com", rname = "admin.x.com", serial = 0w1,
                          refresh = 0w2, retry = 0w3, expire = 0w4, minimum = 0w5 }
      val soaQ = { qname = "x.com", qtype = 6, qclass = 1 }
      val () = check "SOA answer is not dropped"
        (D.records (okResponse (soaQ,
           [{ name = "x.com", class = 1, ttl = 0w60, rdata = soa }])) 8
         = [{ name = "x.com", class = 1, ttl = 0w60, rdata = soa }])
    in
      ()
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
      runMatching (); runRecordTtl (); runCache (); runOtherTypes ()
    end
end
