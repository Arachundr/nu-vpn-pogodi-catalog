"""Проверки правил сборки каталога (только стандартная библиотека)."""

import os
import sys
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import build_catalog as catalog  # noqa: E402


class FakeProvider:
    def __init__(self, name, ptype=None, url="", nodes=(), sessions=None, fail=False):
        self.name = name
        self.type = ptype or name
        self.url = url
        self.enabled = True
        self.nodes = list(nodes)
        self.sessions = sessions or {}
        self.fail = fail
        self.calls = 0

    def servers(self):
        return list(self.nodes)

    def get(self, key):
        self.calls += 1
        if self.fail:
            raise catalog.providers.ProviderError("session unavailable")
        return self.sessions[key]


def session(host="1.2.3.4", port=443, scheme="http"):
    return {"host": host, "port": port, "scheme": scheme,
            "username": "", "password": ""}


def record(source, key, host, ping, status="ok", place="Германия",
           short=None, scheme="http", port=443):
    short = short or catalog.short_for(source)
    return {
        "id": f"{source}:{key}",
        "source": source,
        "key": key,
        "title": key,
        "place": place,
        "short": short,
        "label": f"{place} · {short}",
        "sources": [source],
        "scheme": scheme,
        "host": host,
        "port": port,
        "ping_ms": ping,
        "status": status,
    }


class CollectTest(unittest.TestCase):
    def test_skips_unified_and_catalog_url(self):
        class Trap(FakeProvider):
            def servers(self):
                raise AssertionError("провайдер не должен читаться")

        registry = {
            "unified": Trap("unified", ptype="unified",
                            url="https://example.org/servers.json"),
            "other-unified": Trap("other-unified", ptype="unified"),
            "self-catalog": Trap(
                "self-catalog", ptype="bunny",
                url="https://raw.githubusercontent.com/Arachundr/"
                    "nu-vpn-pogodi-catalog/master/servers.json"),
            "bunny": FakeProvider("bunny", nodes=[("frankfurt", "Франкфурт")],
                                  sessions={"frankfurt": session()}),
        }
        items = catalog.collect_servers(registry, 0)
        self.assertEqual([(s, k) for s, _p, _t, k in items],
                         [("bunny", "frankfurt")])

    def test_servers_retried_after_error(self):
        class Flaky(FakeProvider):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                self.server_calls = 0

            def servers(self):
                self.server_calls += 1
                if self.server_calls == 1:
                    raise OSError("temporary HTTPError")
                return list(self.nodes)

        provider = Flaky("censor", nodes=[("ct-relay-ru-14",
                                           "CT · ct-relay-ru-14")])
        with mock.patch.object(catalog.time, "sleep") as sleep:
            items = catalog.collect_servers({"censor": provider}, 0)
        self.assertEqual([k for _s, _p, _t, k in items], ["ct-relay-ru-14"])
        self.assertEqual(provider.server_calls, 2)
        sleep.assert_called_once_with(2)

        class Broken(FakeProvider):
            def servers(self):
                raise OSError("HTTPError still failing")

        with mock.patch.object(catalog.time, "sleep") as sleep, \
                mock.patch("builtins.print"):
            items = catalog.collect_servers({"censor": Broken("censor")}, 0)
        self.assertEqual(items, [])
        sleep.assert_called_once_with(2)


class SignatureTest(unittest.TestCase):
    def test_place_short_label_and_title(self):
        cases = [
            ("bunny", "frankfurt", "Франкфурт", "Германия", "BN",
             "Германия · BN"),
            ("bunny", "netherlands_backup_9", "Нидерланды", "Нидерланды",
             "BN", "Нидерланды · BN"),
            ("bunny", "vienna_free", "Вена", "Австрия", "BN", "Австрия · BN"),
            ("censor", "ct-relay-ru-14", "CT · ct-relay-ru-14", "Россия",
             "CT", "Россия · CT"),
            ("dp", "auto", "Авто-пул", "Россия", "DP", "Россия · DP"),
            ("rusvpn", "de-frankfurt", "Франкфурт · Германия", "Германия",
             "RV", "Германия · RV"),
            ("browsec", "lv", "Browsec Латвия · lv", "Латвия", "BR",
             "Латвия · BR"),
            ("anonvpn", "5.6.7.8:80", "SE · 5.6.7.8", "Швеция", "AV",
             "Швеция · AV"),
            ("anonvpn", "5.6.7.9:80", "ZZ · 5.6.7.9", "Другое", "AV",
             "Другое · AV"),
            ("bunny", "unknown_node", "неизвестный узел", "Другое", "BN",
             "Другое · BN"),
        ]
        for source, key, title, place, short, label in cases:
            with self.subTest(source=source, key=key):
                provider = FakeProvider(source, sessions={key: session()})
                with mock.patch.object(catalog, "probe_node",
                                       return_value=("9.9.9.9", 100)):
                    rec = catalog.check_item((source, provider, title, key),
                                             None)
                self.assertEqual(rec["place"], place)
                self.assertEqual(rec["short"], short)
                self.assertEqual(rec["label"], label)
                self.assertEqual(rec["title"], title)
                self.assertEqual(rec["status"], "ok")
                self.assertEqual(rec["sources"], [source])


class DedupeTest(unittest.TestCase):
    def test_source_priority_wins(self):
        records = [
            record("censor", "ct-1", "1.2.3.4", 100),
            record("bunny", "frankfurt", "1.2.3.4", 900),
        ]
        result = catalog.dedupe_servers(records)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["source"], "bunny")
        self.assertEqual(result[0]["id"], "bunny:frankfurt")
        self.assertEqual(result[0]["sources"], ["bunny", "censor"])

    def test_equal_priority_keeps_lower_ping(self):
        records = [
            record("censor", "ct-relay-ru-09", "1.2.3.4", 500),
            record("censor", "ct-relay-ru-12", "1.2.3.4", 120),
        ]
        result = catalog.dedupe_servers(records)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["id"], "censor:ct-relay-ru-12")
        self.assertEqual(result[0]["sources"], ["censor"])

    def test_address_includes_scheme_and_port(self):
        records = [
            record("bunny", "a", "1.2.3.4", 100),
            record("censor", "b", "1.2.3.4", 90, scheme="https"),
            record("rusvpn", "c", "1.2.3.4", 80, port=80),
        ]
        self.assertEqual(len(catalog.dedupe_servers(records)), 3)

    def test_nodes_without_host_are_not_merged(self):
        records = [
            record("bunny", "a", "1.2.3.4", 100),
            record("bunny", "no-session", "", None, status="no-session"),
        ]
        result = catalog.dedupe_servers(records)
        self.assertEqual(len(result), 2)
        self.assertEqual(result[1]["status"], "no-session")


class BunnySessionTest(unittest.TestCase):
    def test_retry_then_no_session_status_and_counter(self):
        provider = FakeProvider("bunny", fail=True)
        with mock.patch.object(catalog.time, "sleep") as sleep:
            rec = catalog.check_item(
                ("bunny", provider, "Франкфурт", "frankfurt"), None)
            other = FakeProvider("censor", fail=True)
            other_rec = catalog.check_item(
                ("censor", other, "CT · ct-relay-ru-14", "ct-relay-ru-14"),
                None)
        self.assertEqual(rec["status"], "no-session")
        self.assertEqual(provider.calls, 2)
        self.assertEqual(other_rec["status"], "fail")
        self.assertEqual(other.calls, 1)
        self.assertIn("ProviderError", other_rec["error"])
        sleep.assert_called_once_with(3)

        summary = catalog.build_summary([rec])
        self.assertEqual(summary["bunny"]["total"], 1)
        self.assertEqual(summary["bunny"]["alive"], 0)
        self.assertEqual(summary["bunny"]["no_session"], 1)

    def test_session_recovered_after_one_retry(self):
        class Once(FakeProvider):
            def get(self, key):
                self.calls += 1
                if self.calls == 1:
                    raise catalog.providers.ProviderError("session unavailable")
                return session()

        provider = Once("bunny")
        with mock.patch.object(catalog.time, "sleep") as sleep, \
                mock.patch.object(catalog, "probe_node",
                                  return_value=("9.9.9.9", 100)):
            rec = catalog.check_item(
                ("bunny", provider, "Франкфурт", "frankfurt"), None)
        self.assertEqual(rec["status"], "ok")
        self.assertEqual(provider.calls, 2)
        sleep.assert_called_once_with(3)

    def test_probe_retried_after_curl_timeout(self):
        provider = FakeProvider("bunny", sessions={"frankfurt": session()})
        started = time.monotonic()
        with mock.patch.object(catalog.time, "sleep") as sleep, \
                mock.patch.object(
                    catalog, "probe_node",
                    side_effect=[RuntimeError("curl: код возврата 28"),
                                 ("9.9.9.9", 100)]) as probe:
            rec = catalog.check_item(
                ("bunny", provider, "Франкфурт", "frankfurt"), None)
        self.assertEqual(rec["status"], "ok")
        self.assertEqual(rec["ping_ms"], 100)
        self.assertEqual(probe.call_count, 2)
        sleep.assert_called_once_with(2)
        self.assertLessEqual(probe.call_args_list[0].args[1] - started,
                             catalog.NODE_TIMEOUT + 1)
        self.assertLessEqual(probe.call_args_list[1].args[1] - started, 11.0)

        with mock.patch.object(catalog.time, "sleep") as sleep, \
                mock.patch.object(
                    catalog, "probe_node",
                    side_effect=[RuntimeError("curl: код возврата 28"),
                                 RuntimeError("curl: код возврата 28")]):
            rec = catalog.check_item(
                ("bunny", provider, "Франкфурт", "frankfurt"), None)
        self.assertEqual(rec["status"], "fail")
        self.assertIn("код возврата 28", rec["error"])
        sleep.assert_called_once_with(2)

    def test_bunny_is_serial_with_pause(self):
        self.assertEqual(catalog.SOURCE_CONCURRENCY["bunny"], 1)
        self.assertEqual(catalog.SOURCE_PAUSE_SEC["bunny"], 1.0)


class PlacesTest(unittest.TestCase):
    def test_groups_best_node_and_counters(self):
        servers = [
            record("bunny", "frankfurt_1", "1.1.1.1", 900),
            record("bunny", "frankfurt_2", "1.1.1.2", 120),
            record("bunny", "frankfurt_3", "1.1.1.3", None, status="fail"),
            record("bunny", "no-session", "", None, status="no-session"),
            record("censor", "ct-relay-ru-14", "2.2.2.2", 300,
                   place="Россия", short="CT"),
        ]
        groups = catalog.build_places(servers)["groups"]
        self.assertEqual(set(groups), {"Германия|BN", "Россия|CT"})

        best = groups["Германия|BN"]
        self.assertEqual(best["place"], "Германия")
        self.assertEqual(best["short"], "BN")
        self.assertEqual(best["source"], "bunny")
        self.assertEqual(best["best_id"], "bunny:frankfurt_2")
        self.assertEqual(best["host"], "1.1.1.2")
        self.assertEqual(best["port"], 443)
        self.assertEqual(best["scheme"], "http")
        self.assertEqual(best["ping_ms"], 120)
        self.assertEqual(best["alive"], 2)
        self.assertEqual(best["total"], 4)

    def test_group_only_when_ok_node_exists(self):
        servers = [
            record("bunny", "x", "1.1.1.1", None, status="fail",
                   place="Австрия", short="BN")
        ]
        self.assertEqual(catalog.build_places(servers)["groups"], {})


if __name__ == "__main__":
    unittest.main()
