import dns.rdataset
import dns.zone

zone = dns.zone.from_text("@ 300 SOA a b 1 2 3 4 5\n@ 300 NS ns\nw 300 A 10.0.0.1\nw 300 TXT t\n", "example.")
with zone.writer() as txn:
    current = txn.get("w", "A")
    keep = dns.rdataset.from_text("IN", "A", 300, "10.0.0.1")
    txn.delete("w", current.difference(keep))  # there is nothing to delete
print(zone.get_node("w"))  # None: the A and TXT records are both gone
