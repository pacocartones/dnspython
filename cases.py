import io
import sys

sys.path.insert(0, ".")

import dns.name
import dns.rdata
import dns.rdataset
import dns.transaction
import dns.versioned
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


case("SOA, no arguments", lambda: rr(f"example. 300 {S}"))
case("SOA with IN, no arguments", lambda: rr(f"example. 300 IN {S}"))
case("SOA with IN, rdclass=None", lambda: rr(f"example. 300 IN {S}", rdclass=None))
case("dig-style answer: SOA, NS, A", lambda: rr(f"example. 300 IN {S}\nexample. 300 IN NS ns.example.\nns.example. 300 IN A 192.0.2.1", rdclass=None))
case("text from a file object", lambda: rr(io.StringIO(f"example. 300 {S}\n")))
case("SOA at the root", lambda: rr(f". 300 {S}"))
case("SOAs of two zones", lambda: rr(f"a. 300 {S}\nb. 300 {S}"))
case("two SOAs at one name", lambda: rr(f"a. 300 {S}\na. 300 soa a. b. 9 2 3 4 5"))
case("name= and rdtype=", lambda: rr("a. b. 1 2 3 4 5", name="example.", ttl=300, rdtype="soa"))
case("origin= the zone, absolute owner", lambda: rr(f"example. 300 {S}", origin="example."))
case("origin= the zone, @", lambda: rr(f"@ 300 {S}", origin="example."))
case("origin= the zone, @, relativize", lambda: rr(f"@ 300 {S}", origin="example.", relativize=True))
case("below origin=", lambda: rr(f"foo 300 {S}", origin="example."))
case("below origin=, relativize", lambda: rr(f"foo 300 {S}", origin="example.", relativize=True))
case("outside origin=", lambda: rr(f"other. 300 {S}", origin="example."))
case("origin=None", lambda: rr(f"example. 300 {S}", origin=None))
case("origin=None, name=", lambda: rr(f"300 {S}", origin=None, name="example."))
case("class CH, rdclass=None", lambda: rr(f"example. 300 CH {S}", rdclass=None))
case("two SOAs at the origin", lambda: rr(f"@ 300 {S}\n@ 300 soa a. b. 9 2 3 4 5", origin="example."))
case("absolute name=, relativize, SOA", lambda: rr(S, name="foo.example.", ttl=300, origin="example.", relativize=True))
case("absolute name=, relativize, MX", lambda: rr("MX 10 a.example.", name="foo.example.", ttl=300, origin="example.", relativize=True))
case("class CH, default_rdclass=CH", lambda: rr(f"example. 300 CH {S}", rdclass=None, default_rdclass="CH"))
case("no TTL on the SOA", lambda: rr(f"example. {S}"))
case("no TTL on the next record", lambda: rr(f"example. 300 {S}\nfoo. A 192.0.2.1"))
case("no TTL on the next record, old rule", lambda: rr(f"example. 300 {S}\nfoo. A 192.0.2.1", rfc2308_ttl=False))
case("two zones, no TTL at all", lambda: rr("a. soa a. b. 1 2 3 4 5\nb. soa a. b. 1 2 3 4 9"))
case("two zones, TTL on the first", lambda: rr("a. 300 soa a. b. 1 2 3 4 5\nb. soa a. b. 1 2 3 4 9"))
case("SOA and CNAME at one name", lambda: rr(f"a. 300 {S}\na. 300 CNAME b."))
case("short SOA", lambda: rr("example. 300 soa a. b. 1 2 3"))
case("empty text", lambda: rr(""))
case("MX, unchanged", lambda: rr("example. 300 MX 10 a."))


def bind(public):
    import dns.dnssecalgs.serialization

    return dns.dnssecalgs.serialization.Key.from_bind_bytes(b"", public.encode())


DNSKEY = "example. 300 IN DNSKEY 257 3 15 " + "A" * 43 + "="
case("BIND key text, DNSKEY alone", lambda: bind(DNSKEY))
case("BIND key text, A and DNSKEY", lambda: bind("example. 300 IN A 192.0.2.1\n" + DNSKEY))
case("BIND key text, SOA and DNSKEY", lambda: bind(f"example. 300 IN {S}\n" + DNSKEY))

Z = f"@ 300 {S}\n@ 300 NS ns\n"
for zf in (dns.zone.Zone, dns.versioned.Zone):
    for rel in (True, False):
        t = f"{zf.__module__} relativize={rel}: "

        def make():
            return dns.zone.from_text(Z, "example.", relativize=rel, zone_factory=zf)

        case(t + "zone file, SOA below origin", lambda: dns.zone.from_text(Z + f"foo 300 {S}\n", "example.", relativize=rel, zone_factory=zf))

        def add(name, method):
            z = make()
            with z.writer() as txn:
                getattr(txn, method)(name, 300, dns.rdata.from_text("in", "soa", "a. b. 7 2 3 4 5"))
            return z.get_soa().serial

        for name in ("@", "example.", "foo", "foo.example.", "other."):
            n = dns.name.from_text(name, None)
            for m in ("add", "replace"):
                case(t + f"{m} SOA at {name}", lambda: add(n, m))

        def bump():
            z = make()
            with z.writer() as txn:
                txn.update_serial()
            return z.get_soa().serial

        case(t + "update_serial()", bump)
