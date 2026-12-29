(* dnsresolve.sml

   Implementation of the DNS_RESOLVE signature. A pure TTL-aware cache (built
   on the vendored sml-lru) plus typed answer extraction with CNAME chain
   following. *)

structure DnsResolve :> DNS_RESOLVE =
struct

  (* ---- type codes ---- *)
  val typeA     = 1
  val typeNS    = 2
  val typeCNAME = 5
  val typePTR   = 12
  val typeMX    = 15
  val typeTXT   = 16
  val typeAAAA  = 28
  val classIN   = 1

  type question = { qname : string, qtype : int, qclass : int }

  fun q (qtype, name) : question =
    { qname = name, qtype = qtype, qclass = classIN }

  fun aQuestion name    = q (typeA, name)
  fun aaaaQuestion name = q (typeAAAA, name)
  fun mxQuestion name   = q (typeMX, name)
  fun txtQuestion name  = q (typeTXT, name)
  fun ptrQuestion name  = q (typePTR, name)

  (* ---- typed records ---- *)

  datatype rr =
      ARec    of { name : string, ttl : int, address : int * int * int * int }
    | AAAARec of { name : string, ttl : int, address : int list }
    | CnameRec of { name : string, ttl : int, target : string }
    | MXRec   of { name : string, ttl : int, pref : int, exchange : string }
    | TXTRec  of { name : string, ttl : int, text : string list }
    | NSRec   of { name : string, ttl : int, ns : string }
    | PtrRec  of { name : string, ttl : int, target : string }
    | OtherRec of { name : string, ttl : int, rdata : Dns.rdata }

  (* Word32 -> int. A TTL with the top bit set counts as zero (RFC 2181 section
     8); every other one fits a 32-bit Int. *)
  fun w32toInt (w : Word32.word) : int =
    if Word32.andb (w, 0wx80000000) <> 0w0 then 0 else Word32.toInt w

  (* The record with f applied to its ttl. *)
  fun mapTtl f r =
    case r of
        ARec { name, ttl, address } =>
          ARec { name = name, ttl = f ttl, address = address }
      | AAAARec { name, ttl, address } =>
          AAAARec { name = name, ttl = f ttl, address = address }
      | CnameRec { name, ttl, target } =>
          CnameRec { name = name, ttl = f ttl, target = target }
      | MXRec { name, ttl, pref, exchange } =>
          MXRec { name = name, ttl = f ttl, pref = pref, exchange = exchange }
      | TXTRec { name, ttl, text } =>
          TXTRec { name = name, ttl = f ttl, text = text }
      | NSRec { name, ttl, ns } =>
          NSRec { name = name, ttl = f ttl, ns = ns }
      | PtrRec { name, ttl, target } =>
          PtrRec { name = name, ttl = f ttl, target = target }
      | OtherRec { name, ttl, rdata } =>
          OtherRec { name = name, ttl = f ttl, rdata = rdata }

  fun ttlOf r =
    case r of
        ARec { ttl, ... } => ttl
      | AAAARec { ttl, ... } => ttl
      | CnameRec { ttl, ... } => ttl
      | MXRec { ttl, ... } => ttl
      | TXTRec { ttl, ... } => ttl
      | NSRec { ttl, ... } => ttl
      | PtrRec { ttl, ... } => ttl
      | OtherRec { ttl, ... } => ttl

  (* The name that fills a PTR record's RDATA, or NONE if it holds anything
     else. sml-dns has already undone compression. *)
  fun ptrTarget data =
    let val (target, stop) = Dns.readName (data, 0)
    in if stop = Word8Vector.length data then SOME target else NONE end
    handle Dns.Dns _ => NONE

  (* Convert a Dns.rdata to a typed rr, given name and ttl. A type without a
     constructor of its own becomes an OtherRec. *)
  fun fromRdata (name, ttl, rdata) =
    case rdata of
        Dns.A (a, b, c, d) =>
          ARec { name = name, ttl = ttl, address = (a, b, c, d) }
      | Dns.AAAA groups =>
          AAAARec { name = name, ttl = ttl, address = groups }
      | Dns.CNAME target =>
          CnameRec { name = name, ttl = ttl, target = target }
      | Dns.MX { pref, exchange } =>
          MXRec { name = name, ttl = ttl, pref = pref, exchange = exchange }
      | Dns.TXT strs =>
          TXTRec { name = name, ttl = ttl, text = strs }
      | Dns.NS ns =>
          NSRec { name = name, ttl = ttl, ns = ns }
      | Dns.UNKNOWN { rtype = 12, data } =>
          (case ptrTarget data of
               SOME target => PtrRec { name = name, ttl = ttl, target = target }
             | NONE => OtherRec { name = name, ttl = ttl, rdata = rdata })
      | _ => OtherRec { name = name, ttl = ttl, rdata = rdata }

  (* The form of a name used for matching: lowercase (RFC 4343) and without the
     trailing dot of an absolute name. A dot after an odd number of backslashes
     is escaped, so it belongs to the last label and stays. *)
  fun canonName s =
    let
      val n = String.size s
      fun backslashes i =
        if i >= 0 andalso String.sub (s, i) = #"\\"
        then 1 + backslashes (i - 1) else 0
      val rooted =
        n > 0 andalso String.sub (s, n - 1) = #"."
        andalso backslashes (n - 2) mod 2 = 0
    in String.map Char.toLower (if rooted then String.substring (s, 0, n - 1) else s) end

  (* ---- CNAME chain following ---- *)

  (* Walk the CNAME chain in the answer section from the name in the message's
     question to the records of the type it asks for, over at most maxDepth
     hops. Returns those records (NOT the intermediate CNAMEs) and the TTLs of
     the CNAMEs followed. Records of a class other than the question's are not
     answers to it and are ignored. *)
  fun answer (msg : Dns.message) maxDepth =
    let
      val { qname, qtype, qclass } : Dns.question =
        case #questions msg of
            [] => q (typeA, "")
          | question :: _ => question

      fun rrsForName nm =
        let val cnm = canonName nm
        in
          List.filter
            (fn (rr : Dns.rr) =>
              #class rr = qclass andalso canonName (#name rr) = cnm)
            (#answers msg)
        end

      fun follow currentName depth ttls =
        if depth > maxDepth then ([], ttls)
        else
          let
            val matching = rrsForName currentName
            val direct =
              List.filter
                (fn (rr : Dns.rr) => Dns.rtypeOf (#rdata rr) = qtype) matching
            val cnames =
              List.mapPartial
                (fn (rr : Dns.rr) =>
                  case #rdata rr of
                      Dns.CNAME target => SOME (target, w32toInt (#ttl rr))
                    | _ => NONE)
                matching
          in
            case (direct, cnames) of
                ([], (target, ttl) :: _) => follow target (depth + 1) (ttl :: ttls)
              | _ => (direct, ttls)
          end

      val (rrs, ttls) = follow qname 0 []
    in
      (List.map
         (fn (rr : Dns.rr) => fromRdata (#name rr, w32toInt (#ttl rr), #rdata rr))
         rrs,
       ttls)
    end

  fun extract msg maxDepth = #1 (answer msg maxDepth)

  (* ---- result ---- *)

  datatype resolveError =
      NxDomain
    | ServFail
    | Truncated
    | Refused
    | Mismatch
    | Other of int

  datatype 'a result = Ok of 'a | Err of resolveError

  (* ---- cache ---- *)

  (* The cache stores, for each (canon-name, qtype) key, the typed rr list, the
     time it was stored, and the smallest record TTL behind it (NONE if there was
     no record). We use the vendored sml-lru with TTL, which knows only the one
     ttl of the cache; the record TTLs are checked here. The key is a pair
     encoded as a string "qtype\tname" for string-keyed comparison. *)

  type entry = { storedAt : int, life : int option, rrs : rr list }

  datatype cache = Cache of
    { capacity : int,
      ttl : int,
      inner : (string, entry) Lru.cache }

  fun alive now ({ storedAt, life, ... } : entry) =
    case life of
        NONE => true
      | SOME l => now - storedAt <= l

  fun keyOf (name, qtype) =
    Int.toString qtype ^ "\t" ^ canonName name

  fun emptyInner (capacity, ttl) : (string, entry) Lru.cache =
    Lru.makeTtl { capacity = capacity, policy = Lru.LRU, ttl = ttl,
                  eq = (fn (a, b) => a = b) }

  fun makeCache { capacity, ttl } =
    Cache { capacity = capacity, ttl = ttl, inner = emptyInner (capacity, ttl) }

  fun fetch (cache as Cache { capacity, ttl, inner }) now (name, qtype) =
    case Lru.getAt inner now (keyOf (name, qtype)) of
        (NONE, _) => (NONE, cache)
      | (SOME e, inner') =>
          if not (alive now e) then (NONE, cache)
          else
            let val age = Int.max (0, now - #storedAt e)
            in
              (SOME (List.map (mapTtl (fn t => t - age)) (#rrs e)),
               Cache { capacity = capacity, ttl = ttl, inner = inner' })
            end

  fun lookup cache now key = #1 (fetch cache now key)

  (* `store` for an answer that also rests on records with the TTLs in `ttls`.
     sml-lru would keep the newest entry even at capacity 0. *)
  fun storeWith ttls (cache as Cache { capacity, ttl, inner }) now (name, qtype) rrs =
    if capacity < 1 then cache
    else
      let
        val life =
          case List.map ttlOf rrs @ ttls of
              [] => NONE
            | t :: ts => SOME (List.foldl Int.min t ts)
        val entry = { storedAt = now, life = life, rrs = rrs }
      in
        Cache { capacity = capacity, ttl = ttl,
                inner = Lru.putAt inner now (keyOf (name, qtype)) entry }
      end

  fun store cache = storeWith [] cache

  fun expire (Cache { capacity, ttl, inner }) now =
    let
      (* any access at `now` drops the entries older than ttl *)
      val (_, inner') = Lru.getAt inner now ""
      (* sml-lru cannot remove a key, so put the live entries, least recently
         used first, into a new cache *)
      val inner'' =
        List.foldl
          (fn ((k, e : entry), c) =>
            if alive now e then Lru.putAt c (#storedAt e) k e else c)
          (emptyInner (capacity, ttl)) (Lru.toList inner')
    in
      (Cache { capacity = capacity, ttl = ttl, inner = inner'' },
       Lru.size inner - Lru.size inner'')
    end

  fun size (Cache { inner, ... }) = Lru.size inner

  (* ---- resolver ---- *)

  val maxCnameDepth = 8

  (* Is this message a response to that question? An error or truncated response
     may leave the question out; there is nothing in it to mistake for an answer
     to another one. *)
  fun answers ({ qname, qtype, qclass } : question) (msg : Dns.message) =
    #qr (#header msg)
    andalso
      (case #questions msg of
           [asked] =>
             #qtype asked = qtype andalso #qclass asked = qclass
             andalso canonName (#qname asked) = canonName qname
         | [] =>
             #tc (#header msg)
             orelse (#rcode (#header msg) <> 0 andalso #rcode (#header msg) <> 3)
         | _ => false)

  fun resolve (cache : cache) now (question : question) (msg : Dns.message) =
    let
      val header = #header msg
    in
      if not (answers question msg) then
        (cache, Err Mismatch)
      else if #tc header then
        (cache, Err Truncated)
      else
        (case #rcode header of
             0 =>
               let
                 val (rrs, ttls) = answer msg maxCnameDepth
                 (* cache keys have no class: they stand for class IN *)
                 val cache' =
                   if #qclass question = classIN
                   then storeWith ttls cache now
                          (#qname question, #qtype question) rrs
                   else cache
               in
                 (cache', Ok rrs)
               end
           | 2 => (cache, Err ServFail)
           | 3 => (cache, Err NxDomain)
           | 5 => (cache, Err Refused)
           | r => (cache, Err (Other r)))
    end

end
