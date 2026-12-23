import dns.dnssec
import dns.rdataset

dnskeys = dns.rdataset.from_text("IN", "DNSKEY", 3600, "257 3 8 AwEAAQ==")
print(dns.dnssec.dnskey_rdataset_to_cdnskey_rdataset(dnskeys))
# 3600 IN DNSKEY 257 3 8 AwEAAQ==
