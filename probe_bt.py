import dns.btreezone, dns.rdataset, dns.zone
z = dns.zone.from_text("@ 300 SOA a b 1 2 3 4 5\n@ 300 NS ns\nw 300 A 10.0.0.1\n", "example.", zone_factory=dns.btreezone.Zone)
for m in ("delete", "delete_exact"):
    with z.writer() as txn:
        getattr(txn, m)("w", dns.rdataset.Rdataset(1, 1))
        print("btreezone", m, "exists", txn.name_exists("w"), "changed", txn.changed())
        txn.rollback()
