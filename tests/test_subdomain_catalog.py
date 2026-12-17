import copy
import unittest

from ddm.cycle import dnsname
from ddm.subdomain_catalog import (
    CatalogUnverified, MAX_SUBDOMAINS, TABLE, capture_zone, prepare, row_identity,
)

PARENT="tw-domain-14"
ZONE="test.example"
T0="2026-01-02T03:04:05Z"
T1="2026-01-02T04:04:05Z"

def capture(children, parent=PARENT, zone=ZONE):
    result={}
    capture_zone(result,set(),parent,zone,children,dnsname)
    return result


class FixtureDB:
    def __init__(self, rows=()):
        self.data=list(rows)
    def rows(self, table, cap=1000):
        assert table==TABLE and cap==MAX_SUBDOMAINS
        yield from copy.deepcopy(self.data)


class SubdomainCatalogTests(unittest.TestCase):
    def test_explicit_child_only_and_ignores_linked_ip_or_unknown_metadata(self):
        a=capture([{"id":13,"fqdn":"Nested.WWW.test.example","linked_ip":"192.0.2.3","other":1}])
        b=capture([{"id":13,"fqdn":"nested.www.test.example","linked_ip":None,"changed-extra":[] }])
        self.assertEqual(a,b)
        self.assertEqual(a[row_identity(PARENT,"13")],{
            "timeweb_subdomain_id":"13","domain_row_id":PARENT,"fqdn":"nested.www.test.example",
        })
        other=capture([{"id":13,"fqdn":"www.other.example"}],"tw-domain-15","other.example")
        self.assertTrue(a.keys().isdisjoint(other.keys()))

    def test_missing_null_malformed_external_wildcard_or_duplicate_fail_closed(self):
        for children in (
            None, {}, [{"id":"13","fqdn":"www.test.example"}],
            [{"id":True,"fqdn":"www.test.example"}],
            [{"id":13,"fqdn":"outside.example"}], [{"id":13,"fqdn":"test.example"}],
            [{"id":13,"fqdn":"*.test.example"}], [{"id":13,"fqdn":"_dmarc.test.example"}],
            [{"id":13,"fqdn":" www.test.example"}],
            [{"id":13,"fqdn":"a.test.example"},{"id":13,"fqdn":"b.test.example"}],
            [{"id":13,"fqdn":"a.test.example"},{"id":14,"fqdn":"A.test.example"}],
            [{} for _ in range(MAX_SUBDOMAINS+1)],
        ):
            with self.subTest(children=str(children)[:120]), self.assertRaises(CatalogUnverified):
                capture(children)

    def test_add_update_tombstone_preserves_history_no_management_flags(self):
        source=capture([{"id":13,"fqdn":"new.test.example"},{"id":14,"fqdn":"fresh.test.example"}])
        before=[
            {"$id":row_identity(PARENT,"13"),"timeweb_subdomain_id":"13","domain_row_id":PARENT,
             "fqdn":"old.test.example","is_active":False,"first_seen_at":T0},
            {"$id":row_identity(PARENT,"15"),"timeweb_subdomain_id":"15","domain_row_id":PARENT,
             "fqdn":"missing.test.example","is_active":True,"first_seen_at":T0},
        ]
        db=FixtureDB(before)
        result={rid:(entry,create) for _,rid,entry,create in prepare(db,source,T1)}
        self.assertEqual(result[row_identity(PARENT,"13")],(
            {"fqdn":"new.test.example","is_active":True,"updated_at":T1},False))
        self.assertEqual(result[row_identity(PARENT,"15")],({"is_active":False,"updated_at":T1},False))
        added,create=result[row_identity(PARENT,"14")]
        self.assertTrue(create)
        self.assertEqual(added["first_seen_at"],T1)
        self.assertNotIn("is_managed",added)
        self.assertNotIn("linked_ip",added)
        self.assertEqual(db.data,before)

    def test_stable_noop_and_tampered_identity_rejected(self):
        source=capture([{"id":13,"fqdn":"www.test.example"}])
        identity=row_identity(PARENT,"13")
        row={"$id":identity,"is_active":True,"first_seen_at":T0} | source[identity]
        self.assertEqual(prepare(FixtureDB([row]),source,T1),[])
        with self.assertRaises(CatalogUnverified):
            prepare(FixtureDB([row|{"$id":"unexpected"}]),source,T1)
