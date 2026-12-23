import dns.dnssec, dns.name, dns.rdata, dns.rdataset, dns.rdatatype, dns.rrset, dns.versioned, dns.zone
Z = """$TTL 300
$ORIGIN example.
@ soa a b 1 2 3 4 5
@ ns ns
ns a 10.0.0.1
w a 10.0.0.1
w a 10.0.0.2
w txt "t"
"""
w = dns.name.from_text("w", None)
no = dns.name.from_text("absent", None)
RS = dns.rdataset.Rdataset
ft = dns.rdataset.from_text
A, TXT, MX = dns.rdatatype.A, dns.rdatatype.TXT, dns.rdatatype.MX
cases = {
 "name only": (w,),
 "name, type A": (w, A),
 "both A records": (w, ft("in", "a", 300, "10.0.0.1", "10.0.0.2")),
 "one A record": (w, ft("in", "a", 300, "10.0.0.1")),
 "one present and one absent A": (w, ft("in", "a", 300, "10.0.0.1", "10.0.0.9")),
 "an absent A record": (w, ft("in", "a", 300, "10.0.0.9")),
 "MX, type absent": (w, ft("in", "mx", 300, "0 m")),
 "single rdata": (w, dns.rdata.from_text("in", "a", "10.0.0.1")),
 "empty A rdataset": (w, RS(1, A)),
 "empty MX rdataset, type absent": (w, RS(1, MX)),
 "empty immutable A rdataset": (w, dns.rdataset.ImmutableRdataset(RS(1, A))),
 "difference that is empty": (w, ft("in", "a", 300, "10.0.0.1").difference(ft("in", "a", 300, "10.0.0.1"))),
 "empty A rrset": (dns.rrset.RRset(w, 1, A),),
 "name and empty A rrset": (w, dns.rrset.RRset(w, 1, A)),
 "empty A rdataset, class CH": (w, RS(3, A)),
 "empty A rdataset, absent name": (no, RS(1, A)),
 "None": (w, None),
}
def test_table():
    lines = []
    for f in (dns.zone.Zone, dns.versioned.Zone):
        for m in ("delete", "delete_exact"):
            for label, args in cases.items():
                z = dns.zone.from_text(Z, zone_factory=f)
                n = len(z.nodes)
                try:
                    with z.writer() as txn:
                        getattr(txn, m)(*args)
                        ch = txn.changed()
                    node = z.get_node(w)
                    left = "NAME GONE" if node is None else " ".join(sorted(f"{r.rdtype.name}={len(r)}" for r in node.rdatasets))
                    res = f"{left} changed={ch}"
                except Exception as e:
                    res = f"{type(e).__name__}: {e}"
                lines.append(f"TABLE|{f.__module__}|{m}|{label}|{res}")
    k = ft("in", "dnskey", 3600, "257 3 8 AwEAAQ==")
    c = dns.dnssec.dnskey_rdataset_to_cdnskey_rdataset(k)
    lines.append(f"CK|{c.to_text()}|{type(c[0]).__name__}|{c.rdtype.name}")
    z = dns.zone.from_text(Z)
    with z.writer() as txn:
        txn.add(dns.name.empty, k)
        txn.add(dns.name.empty, c)
    lines += ["CKZONE|" + l for l in z.get_node("@").to_text(dns.name.empty).splitlines()]
    print("\n" + "\n".join(lines))
