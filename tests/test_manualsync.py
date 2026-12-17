import copy
import json
import os
import unittest
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import patch

from ddm import inventory, manualsync
from ddm.cycle import IP_SOURCES
from ddm.net import Error, key
from ip_cycle import main
from test_runtime import NEW, OLD, seed
from test_telegramflow import TOKEN, CHAT

ID = "eeeeeeee-eeee-4eee-aeee-eeeeeeeeeeee"
SECOND = "aaaaaaaa-aaaa-4aaa-baaa-aaaaaaaaaaaa"
SYNC_SECRET = "dummy-manual-sync-fixture-only-1234567"
CTRL_SECRET = "dummy-read-only-control-fixture-1234567"
CURRENT = "2026-01-02T12:15:00Z"


class Provider:
    def __init__(self):
        self.ip = NEW
        self.remaining_time = 80
        self.remote = {13: NEW, 24: NEW, 25: NEW, 22: OLD}
        self.methods = []
        self.scans = 0
        self.stable = True
        self.timeout = False

    def remaining(self):
        return self.remaining_time

    def request(self, method, url, *, data=None, headers=None, via=None, seconds=5):
        self.methods.append((method, url))
        if url == IP_SOURCES[0][1]:
            return 200, self.ip.encode()
        if "/api/v1/domains?" in url:
            self.scans += 1
            if not self.stable and self.scans % 2 == 0:
                return 200, b'{"meta":{"total":0},"domains":[]}'
            return 200, b'{"meta":{"total":2},"domains":[{"id":14,"fqdn":"test.example"},{"id":15,"fqdn":"other.example"}]}'
        if method == "GET" and "/api/v2/domains/" in url:
            other = "other.example" in url
            fqdn = "other.example" if other else "test.example"
            records = ((22, ""),) if other else ((13, "www"), (24, "blog"), (25, "shop"))
            result = {"meta": {"total": len(records)}, "dns_records": [{
                "id": nr, "type": "A", "ttl": 600, "fqdn": fqdn,
                "data": {"subdomain": name, "value": self.remote[nr]},
            } for nr, name in records]}
            return 200, json.dumps(result).encode()
        if method == "PATCH" and "/api/v2/domains/" in url:
            assert self.scans >= 2
            nr = int(url.split("/")[-1])
            assert nr in (13,24,25) and data["value"] == self.ip
            if self.timeout:
                raise Error("transport")
            self.remote[nr] = data["value"]
            return 200, b"{}"
        raise AssertionError("manual sync may not send direct notifications or call another provider")


def fixture(baseline=NEW):
    db = seed()
    db.change("system_state", "primary", {
        "last_ip_check_at": CURRENT, "last_domain_sync_at": CURRENT,
    })
    db.change("dns_records", "tw-record-13", {"value": baseline})
    for nr,name in ((24,"blog"),(25,"shop")):
        db.create("dns_records", "tw-record-"+str(nr), {
            "domain_row_id":"tw-domain-14", "timeweb_record_id":str(nr), "name":name+".test.example",
            "type":"A", "is_active":True, "is_managed":True, "ttl":600, "value":NEW,
        })
    # The existing native slot must not be overwritten or used for manual dedup.
    db.create("ip_checks", "existing-native", {"checked_at":CURRENT,"status":"SUCCESS"})
    return db, Provider()


class ManualAdapterTests(unittest.TestCase):
    def env(self):
        return {
            "DDM_MODE":"armed", "DDM_ARM_CONFIRM":"ddm-production", "DDM_DATABASE_ID":"ddm-production",
            "DDM_PROJECT_ID":"fixtureProject", "DDM_FUNCTION_ID":"fixtureFunction",
            "APPWRITE_FUNCTION_PROJECT_ID":"fixtureProject", "APPWRITE_FUNCTION_ID":"fixtureFunction",
            "DDM_TABLES_AUTH":"ephemeral", "DDM_TRUST_APPWRITE_SCHEDULER":"1",
            "DDM_NOTIFY_CHANNEL":"telegram", "DDM_ENABLE_TELEGRAM":"1",
            "DDM_TELEGRAM_BOT_TOKEN":TOKEN, "DDM_TELEGRAM_CHAT_ID":CHAT, "DDM_TELEGRAM_CHAT_CONFIRM":CHAT,
            "DDM_TELEGRAM_RELEASE_CONFIRM":"f"*64, "DDM_TIMEWEB_TOKEN":"fixture-provider-token",
            "DDM_ENABLE_MANUAL_SYNC":"1", "DDM_MANUAL_SYNC_SECRET":SYNC_SECRET,
            "DDM_CONTROL_SECRET":CTRL_SECRET, "DDM_INVENTORY_INTERVAL":"3600",
        }

    def invoke(self, db, net, *, env=None, method="POST", path="/sync", kwargs=None, now=310):
        args = {
            "headers":{
                "x-appwrite-trigger":"http", "x-ddm-sync-secret":SYNC_SECRET, "x-ddm-request-id":ID,
            },
            "body_binary":b"", "query_string":"",
        } | (kwargs or {})
        ctx = SimpleNamespace(
            req=SimpleNamespace(path=path,method=method,**args),
            res=SimpleNamespace(json=lambda body, status=200, headers=None: (status,body,headers or {})),
        )
        with (
            patch.dict(os.environ, self.env() | (env or {}), clear=True),
            patch("ddm.runtime.release", return_value="f"*64),
            patch("ddm.runtime.tables",return_value=(db,net)) as clients,
            patch("ddm.manualsync.time.time",return_value=now),
        ):
            response=main(ctx)
        return response, clients.call_count

    def test_exact_healthy_three_managed_a_and_replay_no_patch_or_alert(self):
        db,net=fixture()
        obs=copy.deepcopy(db.get("ip_checks","existing-native"))
        out, calls=self.invoke(db,net)
        self.assertEqual(calls,1)
        self.assertEqual(out[0],200)
        self.assertEqual(out[1]["dns_confirmed"],3)
        self.assertEqual(out[1]["dns_attention"],0)
        self.assertEqual(out[1]["catalog_changes"],2)
        self.assertFalse(out[1]["replayed"])
        self.assertEqual(net.scans,2)
        self.assertTrue(all(method=="GET" for method,_ in net.methods))
        self.assertFalse(db.get("dns_records","tw-record-22")["is_managed"])
        self.assertFalse(db.get("domains","tw-domain-15")["is_monitoring"])
        self.assertEqual(db.get("system_state","primary")["last_domain_sync_at"],CURRENT)
        self.assertEqual(list(db.rows("ip_checks")),[obs])
        self.assertEqual(list(db.rows("ip_events")),[])
        self.assertEqual([x["kind"] for x in db.rows("ddm_effects")],["manual-sync"])
        calls_before=list(net.methods)
        again,_=self.invoke(db,net,now=599)
        self.assertTrue(again[1]["replayed"])
        self.assertEqual(net.methods,calls_before)

    def test_confirmed_patch_queues_existing_telegram_but_never_sends(self):
        db,net=fixture(OLD)
        net.remote[13]=OLD
        out,_=self.invoke(db,net)
        self.assertEqual((out[0],out[1]["dns_confirmed"]),(200,3))
        self.assertEqual([url for method,url in net.methods if method=="PATCH"],[
            "https://api.timeweb.cloud/api/v2/domains/www.test.example/dns-records/13"
        ])
        self.assertEqual(db.get("dns_records","tw-record-13")["value"],NEW)
        notices=[r for r in db.rows("ddm_effects") if r["kind"]=="telegram"]
        self.assertEqual(len(notices),1)
        self.assertEqual(notices[0]["status"],"queued")
        self.assertEqual(notices[0]["attempts"],0)

    def test_repeated_uncertain_patch_is_not_replayed_even_with_new_request(self):
        db,net=fixture(OLD)
        net.remote[13]=OLD
        net.timeout=True
        first,_=self.invoke(db,net)
        self.assertEqual((first[0],first[1]["dns_confirmed"],first[1]["dns_attention"]),(200,2,1))
        second,_=self.invoke(db,net)
        self.assertTrue(second[1]["replayed"])
        headers={"x-appwrite-trigger":"http","x-ddm-sync-secret":SYNC_SECRET,"x-ddm-request-id":SECOND}
        third,_=self.invoke(db,net,kwargs={"headers":headers})
        self.assertEqual((third[0],third[1]["dns_confirmed"],third[1]["dns_attention"]),(200,2,1))
        self.assertEqual(sum(m=="PATCH" for m,_ in net.methods),1)
        self.assertTrue(any(r["status"]=="held" and r["kind"]=="dns" for r in db.rows("ddm_effects")))

    def test_previous_ip_readback_clears_old_effect_but_rechecks_current_ip(self):
        db,net=fixture(OLD)
        net.remote[13]=OLD
        db.create("ddm_effects", "held-from-old-ip", {
            "kind":"dns","status":"held","record_key":"13","attempts":1,
            "payload":json.dumps({"zone":"test.example","name":"www.test.example",
                "record_id":"13","domain":"tw-domain-14","ttl":600,
                "prior":"198.51.100.54","desired":OLD}),
        })
        result,_=self.invoke(db,net)
        self.assertEqual((result[0],result[1]["dns_confirmed"],result[1]["dns_attention"]),(200,3,0))
        self.assertEqual(db.get("ddm_effects","held-from-old-ip")["status"],"done")
        self.assertEqual(sum(m=="PATCH" for m,_ in net.methods),1)
        self.assertEqual(db.get("dns_records","tw-record-13")["value"],NEW)

    def test_insufficient_preflight_budget_does_not_consume_request(self):
        db,net=fixture()
        before=copy.deepcopy(db.items)
        net.remaining_time=24
        out,_=self.invoke(db,net)
        self.assertEqual((out[0],out[1]["status"],out[1]["retryable"]),
                         (503,"insufficient-time-before-effects",True))
        self.assertEqual(db.items,before)
        self.assertTrue(all(m=="GET" for m,_ in net.methods))
        net.remaining_time=80
        out,_=self.invoke(db,net)
        self.assertEqual(out[0],200)

    def test_preflight_mismatch_and_unstable_inventory_are_retryable_without_effects(self):
        for kind,num in (("ip",409),("inventory",503)):
            db,net=fixture()
            before=copy.deepcopy(db.items)
            if kind=="ip":
                net.ip=OLD
            else:
                net.stable=False
            response,_=self.invoke(db,net)
            self.assertEqual(response[0],num)
            self.assertTrue(response[1]["retryable"])
            self.assertEqual(db.items,before)
            self.assertTrue(all(m=="GET" for m,_ in net.methods))
            net.ip,net.stable=NEW,True
            response,_=self.invoke(db,net)
            self.assertEqual(response[0],200)

    def test_boundary_and_existing_lock_retry_without_consuming_request(self):
        db,net=fixture()
        response,_=self.invoke(db,net,now=525)
        self.assertEqual((response[0],response[1]["status"],response[2]["Retry-After"]),
                         (409,"scheduled-cycle-near","83"))
        self.assertEqual(net.methods,[])
        head,_=self.invoke(db,net,now=600)
        self.assertEqual((head[0],head[2]["Retry-After"]),(409,"8"))
        self.assertEqual(net.methods,[])
        db.create("ddm_locks","dns-cycle",{"owner":"native-execution"})
        response,_=self.invoke(db,net,now=524)
        self.assertEqual((response[0],response[1]["status"]),(409,"busy"))
        self.assertEqual(net.methods,[])
        self.assertEqual(list(db.rows("ddm_effects")),[])
        db.delete("ddm_locks","dns-cycle")
        response,_=self.invoke(db,net,now=524)
        self.assertEqual(response[0],200)

    def test_authentication_scope_path_and_body_before_creating_client(self):
        cases=[
            ({"method":"GET"},405),
            ({"path":"/sync/"},401),
            ({"env":{"DDM_ENABLE_MANUAL_SYNC":"0"}},403),
            ({"env":{"DDM_MODE":"dry-run"}},403),
            ({"env":{"APPWRITE_FUNCTION_ID":"otherFunction"}},403),
            ({"env":{"DDM_TABLES_AUTH":"pinned"}},403),
            ({"env":{"DDM_MANUAL_SYNC_SECRET":CTRL_SECRET}},401),
            ({"kwargs":{"body_binary":b'{"ip":"198.51.100.2"}'}},400),
            ({"kwargs":{"query_string":"ip=198.51.100.2"}},400),
            ({"kwargs":{"headers":{"x-appwrite-trigger":"http","x-ddm-sync-secret":SYNC_SECRET,
                                  "x-ddm-request-id":"not-a-uuid"}}},400),
            ({"kwargs":{"headers":{"x-appwrite-trigger":"http","x-ddm-control-secret":CTRL_SECRET,
                                  "x-ddm-request-id":ID}}},401),
            ({"kwargs":{"headers":{"x-appwrite-trigger":"event","x-ddm-sync-secret":SYNC_SECRET,
                                  "x-ddm-request-id":ID}}},403),
        ]
        for data,code in cases:
            db,net=fixture()
            response,calls=self.invoke(db,net,**data)
            self.assertEqual((response[0],calls),(code,0),data)
            self.assertEqual(net.methods,[])

    def test_ambiguous_finish_reads_back_success_instead_of_resending(self):
        db,net=fixture(OLD)
        net.remote[13]=OLD
        orig=db.change
        manual_id=key("manual-sync",ID)
        def lost_reply(table,row,patch,tx=None,**kwargs):
            orig(table,row,patch,tx,**kwargs)
            if table=="ddm_effects" and row==manual_id and patch.get("status")=="done":
                raise Error("after commit connection lost")
        with patch.object(db,"change",side_effect=lost_reply):
            out,_=self.invoke(db,net)
            self.assertTrue(out[1]["replayed"])
        out,_=self.invoke(db,net)
        self.assertTrue(out[1]["replayed"])
        self.assertEqual(sum(m=="PATCH" for m,_ in net.methods),1)


class InventorySlotTests(unittest.TestCase):
    def test_epoch_aligned_hourly_cadence_missed_slot_and_manual_watermark(self):
        db, net=fixture()
        instant=datetime(2026,1,2,13,0,tzinfo=UTC)
        with patch("ddm.inventory.datetime",wraps=datetime) as clock:
            clock.now.return_value=instant-timedelta(seconds=1)
            self.assertFalse(inventory.due(db,3600))
            clock.now.return_value=instant
            self.assertTrue(inventory.due(db,3600))
            clock.now.return_value=instant+timedelta(minutes=20)
            self.assertTrue(inventory.due(db,3600))
            db.change("system_state","primary",{"last_domain_sync_at":(instant+timedelta(minutes=2)).isoformat()})
            self.assertFalse(inventory.due(db,3600))
            self.assertFalse(inventory.due(db,0))
