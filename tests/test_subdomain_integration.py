import copy
import json
import unittest
from unittest.mock import patch

from ddm.subdomain_catalog import row_identity

import test_manualsync
from test_manualsync import fixture


class SubdomainIntegrationTests(unittest.TestCase):
    def configured(self, db, net, shape):
        call = net.request
        pages = 0

        def request(method, url, **kw):
            nonlocal pages
            status, body = call(method, url, **kw)
            if method == "GET" and "/api/v1/domains?" in url:
                pages += 1
                document = json.loads(body)
                for d in document["domains"]:
                    d["subdomains"] = [] if d["id"] == 15 else [
                        {"id": 13, "fqdn": "www.test.example", "linked_ip": str(pages)}
                    ]
                if shape == "missing":
                    del document["domains"][0]["subdomains"]
                if shape == "unstable" and pages == 2:
                    document["domains"][0]["subdomains"] = []
                body = json.dumps(document).encode()
            return status, body

        before = copy.deepcopy(db.items)
        with patch.object(net, "request", side_effect=request):
            result, _ = test_manualsync.ManualAdapterTests().invoke(db, net, env={"DDM_ENABLE_SUBDOMAIN_CATALOG":"1"})
        return result, before

    def test_feature_valid_atomic_catalog_and_no_managed_side_effects(self):
        db, net = fixture()
        answer, _ = self.configured(db, net, "valid")
        self.assertEqual((answer[0], answer[1]["subdomain_changes"],answer[1]["dns_confirmed"]), (200,1,3))
        row = db.get("subdomains",row_identity("tw-domain-14","13"))
        self.assertTrue(row["is_active"])
        self.assertNotIn("is_managed",row)
        self.assertTrue(all(m=="GET" for m,_ in net.methods))

    def test_feature_unverified_aborts_full_manual_inventory_and_dns(self):
        for shape in ("missing","unstable"):
            db, net=fixture()
            out,before=self.configured(db,net,shape)
            self.assertEqual((out[0],out[1]["status"]),(503,"subdomain-catalog-unverified"))
            self.assertEqual(db.items,before)
            self.assertTrue(all(m=="GET" for m,_ in net.methods))
