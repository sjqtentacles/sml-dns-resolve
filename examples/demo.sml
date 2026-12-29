(* demo.sml - a pure TTL-aware DNS cache plus typed answer extraction and
   CNAME-chain following, driven entirely off hand-built Dns.message values
   (no sockets, no wall clock -- logical time is a plain int). Deterministic:
   identical output on every run and both compilers. *)

structure DR = DnsResolve

fun mkHeader rcode =
  { id = 1, qr = true, opcode = 0, aa = false, tc = false,
    rd = true, ra = true, z = 0, rcode = rcode }

fun aRR (name, ttl, addr) : Dns.rr =
  { name = name, class = DR.classIN, ttl = Word32.fromInt ttl, rdata = Dns.A addr }

fun cnameRR (name, ttl, target) : Dns.rr =
  { name = name, class = DR.classIN, ttl = Word32.fromInt ttl, rdata = Dns.CNAME target }

fun rrToString (DR.ARec {name, ttl, address = (a, b, c, d)}) =
      name ^ " A " ^ Int.toString a ^ "." ^ Int.toString b ^ "."
      ^ Int.toString c ^ "." ^ Int.toString d ^ " (ttl " ^ Int.toString ttl ^ ")"
  | rrToString (DR.CnameRec {name, ttl, target}) =
      name ^ " CNAME " ^ target ^ " (ttl " ^ Int.toString ttl ^ ")"
  | rrToString _ = "<other record>"

fun rrsToString rrs = String.concatWith "; " (List.map rrToString rrs)

fun resultToString (DR.Ok rrs) = "Ok [" ^ rrsToString rrs ^ "]"
  | resultToString (DR.Err DR.NxDomain) = "Err NxDomain"
  | resultToString (DR.Err DR.ServFail) = "Err ServFail"
  | resultToString (DR.Err DR.Truncated) = "Err Truncated"
  | resultToString (DR.Err DR.Refused) = "Err Refused"
  | resultToString (DR.Err DR.Mismatch) = "Err Mismatch"
  | resultToString (DR.Err (DR.Other n)) = "Err Other " ^ Int.toString n

val () = print "DNS resolve demo\n"

(* -- direct A answer -- *)
val qDirect = DR.aQuestion "example.com"
val respDirect : Dns.message =
  { header = mkHeader 0, questions = [qDirect],
    answers = [aRR ("example.com", 300, (93, 184, 216, 34))],
    authority = [], additional = [] }

val cache0 = DR.makeCache { capacity = 8, ttl = 10 }
val (cache1, resDirect) = DR.resolve cache0 0 qDirect respDirect
val () = print ("resolve example.com/A at t=0  -> " ^ resultToString resDirect ^ "\n")
val () = print ("cache size after store        = " ^ Int.toString (DR.size cache1) ^ "\n")

(* -- cache hit within TTL, then expiry past TTL -- *)
val hitAt5  = DR.lookup cache1 5  ("example.com", DR.typeA)
val hitAt20 = DR.lookup cache1 20 ("example.com", DR.typeA)
val () = print ("lookup at t=5  (within ttl=10) -> "
                ^ (case hitAt5 of NONE => "NONE" | SOME rrs => rrsToString rrs) ^ "\n")
val () = print ("lookup at t=20 (past ttl=10)   -> "
                ^ (case hitAt20 of NONE => "NONE" | SOME rrs => rrsToString rrs) ^ "\n")

(* -- CNAME chain: www.example.com -> example.com -> A -- *)
val qChain = DR.aQuestion "www.example.com"
val respChain : Dns.message =
  { header = mkHeader 0, questions = [qChain],
    answers = [ cnameRR ("www.example.com", 300, "example.com"),
                aRR ("example.com", 300, (93, 184, 216, 34)) ],
    authority = [], additional = [] }
val (cache2, resChain) = DR.resolve cache1 1 qChain respChain
val () = print ("resolve www.example.com/A (via CNAME) -> " ^ resultToString resChain ^ "\n")

(* -- NXDOMAIN error -- *)
val qMissing = DR.aQuestion "nonexistent.example"
val respMissing : Dns.message =
  { header = mkHeader 3, questions = [qMissing],
    answers = [], authority = [], additional = [] }
val (cache3, resMissing) = DR.resolve cache2 2 qMissing respMissing
val () = print ("resolve nonexistent.example/A          -> " ^ resultToString resMissing ^ "\n")

val () = print ("final cache size                       = " ^ Int.toString (DR.size cache3) ^ "\n")
