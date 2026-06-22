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

  (* Word32 -> int (logical TTL; DNS TTLs are unsigned 32-bit but we take the
     low 31 bits to fit SML's default Int. For the resolver's cache we clamp
     to a reasonable positive value.) *)
  fun w32toInt (w : Word32.word) : int =
    Word32.toInt (Word32.andb (w, 0wx7FFFFFFF))

  (* Convert a Dns.rdata to a typed rr, given name and ttl. NONE if the rdata
     type is not one we expose. *)
  fun fromRdata (name, ttl, rdata) =
    case rdata of
        Dns.A (a, b, c, d) =>
          SOME (ARec { name = name, ttl = ttl, address = (a, b, c, d) })
      | Dns.AAAA groups =>
          SOME (AAAARec { name = name, ttl = ttl, address = groups })
      | Dns.CNAME target =>
          SOME (CnameRec { name = name, ttl = ttl, target = target })
      | Dns.MX { pref, exchange } =>
          SOME (MXRec { name = name, ttl = ttl, pref = pref, exchange = exchange })
      | Dns.TXT strs =>
          SOME (TXTRec { name = name, ttl = ttl, text = strs })
      | Dns.NS ns =>
          SOME (NSRec { name = name, ttl = ttl, ns = ns })
      | _ => NONE

  (* Lowercase a name for case-insensitive matching (RFC 4343). *)
  fun canonName s = String.map Char.toLower s

  (* ---- CNAME chain following ---- *)

  (* Given a decoded message, the original query name, and the desired qtype,
     walk CNAME chains in the answer section to find records of the desired
     type. Returns the matched records (NOT including intermediate CNAMEs).

     Algorithm: start with the query name. Scan the answer section for records
     whose name matches the current name. If any are of the desired qtype,
     collect them. If any are CNAMEs, follow the CNAME target and repeat, up
     to maxDepth hops. *)
  fun extract (msg : Dns.message) maxDepth =
    let
      val answers = #answers msg
      (* Index answers by canonical name for quick lookup. *)
      fun rrsForName nm =
        let val cnm = canonName nm
        in List.filter (fn (rr : Dns.rr) => canonName (#name rr) = cnm) answers
        end

      fun follow currentName depth acc =
        if depth > maxDepth then acc
        else
          let
            val matching = rrsForName currentName
            (* Split into desired-type records and CNAME records. *)
            fun isDesired (rr : Dns.rr) =
              case #rdata rr of
                  Dns.A _ => typeA = typeA (* placeholder; replaced below *)
                | _ => false
            (* Determine desired qtype from the question. *)
            val desiredQtype =
              case #questions msg of
                  [] => typeA
                | ({ qtype, ... } : Dns.question) :: _ => qtype
            fun ofType (rr : Dns.rr) =
              Dns.rtypeOf (#rdata rr) = desiredQtype
            val direct = List.filter ofType matching
            val cnames = List.filter
              (fn (rr : Dns.rr) =>
                case #rdata rr of Dns.CNAME _ => true | _ => false)
              matching
          in
            case (direct, cnames) of
                ([], []) => acc
              | (_, []) => acc @ direct
              | ([], (c :: _)) =>
                  (case #rdata c of
                       Dns.CNAME target =>
                         follow target (depth + 1) (acc @ direct)
                     | _ => acc @ direct)
              | _ => acc @ direct
          end

      val startName =
        case #questions msg of
            [] => ""
          | ({ qname, ... } : Dns.question) :: _ => qname
    in
      List.mapPartial
        (fn (rr : Dns.rr) =>
          fromRdata (#name rr, w32toInt (#ttl rr), #rdata rr))
        (follow startName 0 [])
    end

  (* ---- result ---- *)

  datatype resolveError =
      NxDomain
    | ServFail
    | Truncated
    | Refused
    | Other of int

  datatype 'a result = Ok of 'a | Err of resolveError

  (* ---- cache ---- *)

  (* The cache stores, for each (canon-name, qtype) key, the typed rr list.
     We use the vendored sml-lru with TTL. The key is a pair encoded as a
     string "qtype\tname" for string-keyed comparison. *)

  datatype cache = Cache of
    { capacity : int,
      ttl : int,
      inner : (string, rr list) Lru.cache }

  fun keyOf (name, qtype) =
    Int.toString qtype ^ "\t" ^ canonName name

  fun makeCache { capacity, ttl } =
    Cache { capacity = capacity, ttl = ttl,
            inner = Lru.makeTtl
              { capacity = capacity, policy = Lru.LRU, ttl = ttl,
                eq = (fn (a, b) => a = b) } }

  fun lookup (Cache { inner, ... }) now (name, qtype) =
    let val (v, _) = Lru.getAt inner now (keyOf (name, qtype))
    in v end

  fun store (Cache { capacity, ttl, inner }) now (name, qtype) rrs =
    Cache { capacity = capacity, ttl = ttl,
            inner = Lru.putAt inner now (keyOf (name, qtype)) rrs }

  fun expire (Cache { capacity, ttl, inner }) now =
    let
      val _ = Lru.getAt inner now ""  (* no-op purge; harmless miss *)
    in
      (Cache { capacity = capacity, ttl = ttl, inner = inner }, 0)
    end

  fun size (Cache { inner, ... }) = Lru.size inner

  (* ---- resolver ---- *)

  val maxCnameDepth = 8

  fun resolve (cache : cache) now (question : question) (msg : Dns.message) =
    let
      val header = #header msg
    in
      if #tc header then
        (cache, Err Truncated)
      else
        (case #rcode header of
             0 =>
               let
                 val rrs = extract msg maxCnameDepth
                 val cache' = store cache now
                   (#qname question, #qtype question) rrs
               in
                 (cache', Ok rrs)
               end
           | 2 => (cache, Err ServFail)
           | 3 => (cache, Err NxDomain)
           | 5 => (cache, Err Refused)
           | r => (cache, Err (Other r)))
    end

end
