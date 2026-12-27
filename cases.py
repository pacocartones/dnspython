import sys

sys.path.insert(0, ".")

import dns.name
import dns.transaction
import dns.zone
import dns.zonefile

S = "soa a. b. 1 2 3 4 5"


def case(label, f):
    try:
        r = f()
    except Exception as e:
        r = f"{type(e).__name__}: {e}"
    print(f"{label}\t{r}".replace("\n", " | "))


def rr(text, **kw):
    return " / ".join(str(r) for r in dns.zonefile.read_rrsets(text, **kw)) or "[]"


case("SOA over several lines, with comments", lambda: rr("example. 300 soa a. b. (\n 1 ; serial\n 2 3 4 5 )\n"))
case("relative MNAME and RNAME, origin=", lambda: rr("foo 300 soa ns1 admin 1 2 3 4 5", origin="example."))
case("relative MNAME and RNAME, origin=, relativize", lambda: rr("foo 300 soa ns1 admin 1 2 3 4 5", origin="example.", relativize=True))
case("relative name=, origin=", lambda: rr(S, name="foo", ttl=300, origin="example."))
case("name= the origin", lambda: rr(S, name="example.", ttl=300, origin="example."))
case("name= the origin, relativize", lambda: rr(S, name="example.", ttl=300, origin="example.", relativize=True))
case("name= outside origin=", lambda: rr(S, name="other.", ttl=300, origin="example."))
case("name= outside origin=, MX", lambda: rr("mx 10 a.", name="other.", ttl=300, origin="example."))
case("name= a Name without the root", lambda: rr(S, name=dns.name.from_text("foo", None), ttl=300))
case("relative owner, no origin=", lambda: rr(f"example 300 {S}"))
case("$ORIGIN line, SOA at @", lambda: rr(f"$ORIGIN example.\n@ 300 {S}"))
case("$ORIGIN line, MX at @", lambda: rr("$ORIGIN example.\n@ 300 mx 10 a."))
case("SOA at the origin and one below", lambda: rr(f"@ 300 {S}\nfoo 300 {S}", origin="example."))
case("SOA at the origin and one below, relativize", lambda: rr(f"@ 300 {S}\nfoo 300 {S}", origin="example.", relativize=True))
case("rdclass=CH forced, default IN", lambda: rr(f"example. 300 {S}", rdclass="CH"))
case("rdclass=CH forced, default IN, MX", lambda: rr("example. 300 mx 10 a.", rdclass="CH"))
case("rdclass=CH forced, default CH", lambda: rr(f"example. 300 {S}", rdclass="CH", default_rdclass="CH"))
case("rdtype=soa forced, two owners", lambda: rr("a. 300 a. b. 1 2 3 4 5\nb. 300 a. b. 1 2 3 4 5", rdtype="soa"))
case("the same SOA twice", lambda: rr(f"a. 300 {S}\na. 300 {S}"))
case("the same SOA twice, owner in capitals", lambda: rr(f"a. 300 {S}\nA. 300 {S}"))
case("two CNAMEs at one name", lambda: rr("a. 300 cname b.\na. 300 cname c."))
case("A and CNAME at one name", lambda: rr("a. 300 a 192.0.2.1\na. 300 cname b."))
case("CNAME, then SOA, at one name", lambda: rr(f"a. 300 cname b.\na. 300 {S}"))
case("default_ttl=, no TTL in the text", lambda: rr(f"a. {S}", default_ttl=60))
case("MX with no TTL", lambda: rr("a. mx 10 a."))
case("root SOA with no TTL, then an A with none", lambda: rr(f". {S}\nb. a 192.0.2.1"))
case("SOA with no TTL, then an A of another zone with none", lambda: rr(f"a. {S}\nb. a 192.0.2.1"))
case("SOA serial that is not a number", lambda: rr("example. 300 soa a. b. x 2 3 4 5"))
case("good SOA, then a bad line", lambda: rr(f"a. 300 {S}\nb. 300 mx x"))
case("3000 SOAs", lambda: len(dns.zonefile.read_rrsets("\n".join(f"n{i}. 300 {S}" for i in range(3000)))))

Z = f"@ 300 {S}\n@ 300 NS ns\n"
case("zone file, $ORIGIN moved, SOA at the new @", lambda: dns.zone.from_text(Z + f"$ORIGIN sub.example.\n@ 300 {S}\n", "example."))
case("zone file, $GENERATE of SOAs", lambda: dns.zone.from_text(Z + "$GENERATE 1-2 h$ 300 SOA a.\n", "example."))


def reader():
    zone = dns.zone.Zone(dns.name.from_text("example."))
    with zone.writer(True) as txn:
        import dns.tokenizer

        tok = dns.tokenizer.Tokenizer(f"foo 300 {S}\n", "x")
        dns.zonefile.Reader(tok, zone.rdclass, txn).read()
    return "accepted"


case("dns.zonefile.Reader into a zone, SOA below", reader)
