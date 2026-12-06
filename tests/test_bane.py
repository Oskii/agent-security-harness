import contextlib
import io
import importlib.util
import json
import sys
import tempfile
import unittest
from unittest import mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import bane  # noqa: E402

SETTINGS_PATH = ROOT / "lib" / "_settings_patch.py"
_spec = importlib.util.spec_from_file_location("settings_patch_for_tests", SETTINGS_PATH)
settings_patch = importlib.util.module_from_spec(_spec)
assert _spec and _spec.loader
_spec.loader.exec_module(settings_patch)


class GraphIntegrityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = bane.Store(Path(self.tmp.name) / ".bane")
        self.store.init("test", "ship it")

    def tearDown(self):
        self.tmp.cleanup()

    def test_corrupt_node_is_skipped_and_reported_by_validate(self):
        (self.store.facts_dir / "f001.json").write_text('{"id":"f001"}\n', encoding="utf-8")
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            rendered = bane.render_graph_text(self.store)
        self.assertIn("goal: ship it", rendered)
        self.assertIn("missing string 'description'", stderr.getvalue())
        errors = bane.validate_graph(self.store)
        self.assertTrue(any("f001.json" in error for error in errors))

    def test_init_refuses_non_empty_directory(self):
        root = Path(self.tmp.name) / "new-store"
        root.mkdir()
        (root / "unrelated.txt").write_text("keep", encoding="utf-8")
        with self.assertRaisesRegex(bane.FGError, "non-empty directory"):
            bane.Store(root).init("", "goal")
        self.assertTrue((root / "unrelated.txt").exists())

    def test_validate_detects_goal_metadata_drift(self):
        goal = self.store.facts_dir / "goal.json"
        data = json.loads(goal.read_text(encoding="utf-8"))
        data["description"] = "different goal"
        goal.write_text(json.dumps(data), encoding="utf-8")
        errors = bane.validate_graph(self.store)
        self.assertIn("goal fact description does not match project goal", errors)

    def test_validate_detects_intent_state_mismatch(self):
        seed = self.store.add_fact("seed", "test", None)
        intent = self.store.add_intent([seed["id"]], "work", "test")
        path = self.store.intents_dir / f"{intent['id']}.json"
        data = json.loads(path.read_text(encoding="utf-8"))
        data["status"] = "done"
        path.write_text(json.dumps(data), encoding="utf-8")
        errors = bane.validate_graph(self.store)
        self.assertTrue(any("completed status requires a target" in error for error in errors))

    def test_confirmation_is_enforced_at_write_boundary(self):
        fact = self.store.add_fact("starting point", "test", None)
        intent = self.store.add_intent(
            [fact["id"]], "delete data", "test", requires_confirmation=True
        )
        with self.assertRaisesRegex(bane.FGError, "requires confirmation"):
            self.store.conclude_with_new_fact(intent["id"], "must not run", "test")
        self.store.confirm_intent(intent["id"])
        self.store.claim_intent(intent["id"], "owner")
        with self.assertRaisesRegex(bane.FGError, "claimed by owner"):
            self.store.conclude_with_new_fact(intent["id"], "wrong worker", "other")
        result, concluded = self.store.conclude_with_new_fact(
            intent["id"], "approval was recorded", "owner"
        )
        self.assertEqual(concluded["to"], result["id"])

    def test_lookup_ids_cannot_escape_store(self):
        with self.assertRaisesRegex(bane.FGError, "invalid fact id"):
            self.store.get_fact("../../outside")

    def test_stale_counter_never_overwrites_existing_node(self):
        first = self.store.add_fact("first", "test", None)
        project = self.store.load_project()
        project["counters"]["fact"] = 0
        self.store.save_project(project)
        second = self.store.add_fact("second", "test", None)
        self.assertEqual(first["id"], "f001")
        self.assertEqual(second["id"], "f002")
        self.assertEqual(self.store.get_fact("f001")["description"], "first")

    def test_fact_from_intent_closes_the_intent_atomically(self):
        seed = self.store.add_fact("seed", "test", None)
        intent = self.store.add_intent([seed["id"]], "observe", "test")
        fact = self.store.add_fact("observed", "test", intent["id"])
        self.assertEqual(self.store.get_intent(intent["id"])["to"], fact["id"])
        self.assertEqual(bane.validate_graph(self.store), [])

    def test_linking_existing_fact_sets_its_source_edge(self):
        seed = self.store.add_fact("seed", "test", None)
        result = self.store.add_fact("already observed", "test", None)
        intent = self.store.add_intent([seed["id"]], "link result", "test")
        self.store.conclude_intent(intent["id"], result["id"], "test")
        self.assertEqual(self.store.get_fact(result["id"])["source_intent"], intent["id"])
        self.assertEqual(bane.validate_graph(self.store), [])

    def test_pick_claim_skips_another_workers_lease(self):
        seed = self.store.add_fact("seed", "test", None)
        first = self.store.add_intent([seed["id"]], "first", "test")
        second = self.store.add_intent([seed["id"]], "second", "test")
        self.store.claim_intent(first["id"], "other-worker")
        args = type("Args", (), {
            "store": str(self.store.root), "claim": True,
            "worker": "my-worker", "any": False,
        })()
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            bane.cmd_pick(args)
        self.assertEqual(output.getvalue().strip(), second["id"])

    def test_static_view_escapes_script_terminators(self):
        self.store.add_fact("</script><script>alert(1)</script>", "test", None)
        html = bane._render_static_html(self.store)
        self.assertNotIn("</script><script>", html)
        self.assertIn(r"\u003c/script\u003e", html)

    def test_prompt_substitution_does_not_rewrite_inserted_braces(self):
        self.store.add_fact("literal {goal} marker", "test", None)
        prompt = bane.render_prompt(self.store, "{graph_yaml}\nGOAL={goal}")
        self.assertIn("literal {goal} marker", prompt)
        self.assertTrue(prompt.endswith("GOAL=ship it"))

    def test_brainstorm_template_token_does_not_rewrite_graph_text(self):
        self.store.add_fact("literal {max_options} marker", "test", None)
        args = type("Args", (), {
            "max_options": 2, "dry_run": True,
        })()
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            bane._dispatch_brainstorm(
                self.store, ROOT / "templates", "sonnet", 10, False, ROOT, args
            )
        self.assertIn("literal {max_options} marker", output.getvalue())

    def test_verify_payload_requires_actionable_issues_on_failure(self):
        with self.assertRaisesRegex(bane.FGError, "explain"):
            bane._parse_verify_payload({"verified": False, "issues": ""})
        with self.assertRaisesRegex(bane.FGError, "leave 'issues' empty"):
            bane._parse_verify_payload({"verified": True, "issues": "warning"})

    def test_dispatch_verify_returns_failure_status(self):
        seed = self.store.add_fact("seed", "test", None)
        intent = self.store.add_intent([seed["id"]], "check", "test")
        result, _ = self.store.conclude_with_new_fact(intent["id"], "result", "test")
        args = type("Args", (), {
            "intent": intent["id"], "dry_run": False,
        })()
        with mock.patch.object(
            bane,
            "run_claude",
            return_value={"result": '{"accepted": true, "data": {"verified": false, "issues": "mismatch"}}'},
        ):
            rc = bane._dispatch_verify(
                self.store, ROOT / "templates", "sonnet", 10, False, ROOT, args
            )
        self.assertEqual(rc, 1)

    def test_completed_graph_validates_and_duplicate_completion_is_rejected(self):
        fact = self.store.add_fact("evidence", "test", None)
        self.store.complete_project([fact["id"]], "finish", "test")
        self.assertEqual(self.store.load_project()["status"], "completed")
        self.assertEqual(bane.validate_graph(self.store), [])
        with self.assertRaisesRegex(bane.FGError, "already completed"):
            self.store.complete_project([fact["id"]], "finish again", "test")

    def test_brainstorm_batches_are_unique(self):
        seed = self.store.add_fact("seed", "test", None)
        payload = {
            "accepted": True,
            "data": {
                "options": [
                    {"from": [seed["id"]], "title": "one", "description": "first"}
                ]
            },
        }
        bane._apply_brainstorm(self.store, payload)
        bane._apply_brainstorm(self.store, payload)
        docs = [i["doc"] for i in self.store.list_intents()]
        self.assertEqual(len(docs), 2)
        tags = [line for doc in docs for line in doc.splitlines() if line.startswith("[brainstorm batch:")]
        self.assertEqual(len(set(tags)), 2)

    def test_brainstorm_pick_preserves_abandoned_edges(self):
        seed = self.store.add_fact("seed", "test", None)
        payload = {
            "accepted": True,
            "data": {"options": [
                {"from": [seed["id"]], "title": "one", "description": "first"},
                {"from": [seed["id"]], "title": "two", "description": "second"},
            ]},
        }
        bane._apply_brainstorm(self.store, payload)
        picked = self.store.list_intents()[0]
        args = type("Args", (), {"store": str(self.store.root), "id": picked["id"], "purge": False})()
        bane.cmd_brainstorm_pick(args)
        intents = self.store.list_intents()
        self.assertEqual(sum(i["to"] is None for i in intents), 1)
        self.assertEqual(sum(i["to"] is not None for i in intents), 1)
        self.assertEqual(bane.validate_graph(self.store), [])


class SettingsPatchTests(unittest.TestCase):
    def test_settings_patch_is_atomic_and_preserves_unrelated_hooks(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "settings.json"
            path.write_text(
                json.dumps({"hooks": {"SessionStart": [{"matcher": "x", "hooks": [
                    {"type": "command", "command": "echo keep"
                    }
                ]}]}}),
                encoding="utf-8",
            )
            changed, _ = settings_patch.add(path, "/tmp/bane-hook.py")
            self.assertTrue(changed)
            data = json.loads(path.read_text(encoding="utf-8"))
            commands = [
                h["command"]
                for groups in data["hooks"].values()
                for group in groups
                for h in group.get("hooks", [])
            ]
            self.assertIn("echo keep", commands)
            self.assertEqual(sum("bane-hook.py" in command for command in commands), 2)
            settings_patch.remove(path, "/tmp/bane-hook.py")
            data = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(data["hooks"]["SessionStart"][0]["hooks"][0]["command"], "echo keep")

    def test_settings_patch_rejects_non_object_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "settings.json"
            path.write_text("[]", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "JSON object"):
                settings_patch.add(path, "/tmp/bane-hook.py")
            with self.assertRaisesRegex(ValueError, "JSON object"):
                settings_patch.remove(path, "/tmp/bane-hook.py")

    def test_settings_validation_catches_malformed_event_shape(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "settings.json"
            path.write_text(json.dumps({"hooks": {"SessionStart": {}}}), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "hooks.SessionStart"):
                settings_patch.validate(path)


class PeerConfigTests(unittest.TestCase):
    def test_malformed_peer_config_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = bane.Store(Path(tmp) / ".bane")
            store.init("", "peers")
            (store.root / bane.PEERS_FILE).write_text(
                json.dumps({"version": 1, "channel": "x", "peers": {"bad name": {"target": "x"}}}),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(bane.FGError, "invalid peer name"):
                bane._load_peers(store)

    def test_setup_preflights_invalid_settings_before_creating_graph(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            (project / ".claude").mkdir()
            (project / ".claude" / "settings.json").write_text("[]", encoding="utf-8")
            old_cwd = Path.cwd()
            try:
                import os
                os.chdir(project)
                args = type("Args", (), {
                    "store": ".bane", "goal": "should not initialize",
                    "origin": "", "agents": False, "force": False,
                })()
                with self.assertRaisesRegex(bane.FGError, "JSON object"):
                    bane.cmd_setup(args)
            finally:
                os.chdir(old_cwd)
            self.assertFalse((project / ".bane" / "project.json").exists())


class TypedFactTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = bane.Store(Path(self.tmp.name) / ".bane")
        self.store.init("test", "capture the flag")

    def tearDown(self):
        self.tmp.cleanup()

    def test_typed_fact_roundtrip_and_render(self):
        fact = self.store.add_fact(
            "nginx 1.18 at 10.0.2.15:80", "user",
            kind="service", data={"host": "10.0.2.15", "port": 80},
        )
        self.assertEqual(fact["kind"], "service")
        self.assertEqual(fact["data"]["port"], "80")
        text = bane.render_graph_text(self.store)
        self.assertIn("<service>", text)
        self.assertIn("port=80", text)
        yaml = bane._to_yaml_like(bane.build_graph_view(self.store))
        self.assertIn("<service>", yaml)
        # prompt rendering scrubs braces so flag{...} cannot eat placeholders
        self.assertIn("port=80", yaml)

    def test_unknown_kind_and_bad_data_rejected(self):
        with self.assertRaises(bane.FGError):
            self.store.add_fact("x", "user", kind="exploit")
        with self.assertRaises(bane.FGError):
            self.store.add_fact("x", "user", kind="cred", data={"bad key!": "1"})

    def test_validate_rejects_invalid_kind_on_disk(self):
        fact = self.store.add_fact("x", "user", kind="cred")
        p = self.store.facts_dir / f"{fact['id']}.json"
        node = json.loads(p.read_text(encoding="utf-8"))
        node["kind"] = "exploit"
        p.write_text(json.dumps(node), encoding="utf-8")
        errors = bane.validate_graph(self.store)
        self.assertTrue(any("kind" in e for e in errors))

    def test_explore_payload_carries_kind_and_data(self):
        payload = {"accepted": True, "data": {
            "description": "RCE confirmed",
            "kind": "vuln",
            "data": {"cve": "CVE-2021-41773"},
        }}
        title, desc, doc, kind, data = bane._parse_explore_payload(payload)
        self.assertEqual(kind, "vuln")
        self.assertEqual(data, {"cve": "CVE-2021-41773"})


class FlagLedgerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = bane.Store(Path(self.tmp.name) / ".bane")
        self.store.init("test", "capture the flag")

    def tearDown(self):
        self.tmp.cleanup()

    def test_flag_record_and_dedupe(self):
        fact = self.store.add_fact(
            "flag captured: flag{a}", "agent",
            kind="flag", data={"value": "flag{a}", "challenge": "c01", "status": "recorded"},
        )
        dup = bane._find_flag_fact(self.store, "flag{a}")
        self.assertEqual(dup["id"], fact["id"])
        self.assertIsNone(bane._find_flag_fact(self.store, "flag{b}"))

    def test_flag_status_lifecycle_and_type_guard(self):
        fact = self.store.add_fact(
            "flag captured: flag{a}", "agent",
            kind="flag", data={"value": "flag{a}", "status": "recorded"},
        )
        updated = self.store.update_flag_fact(fact["id"], "submitted", '{"ok":true}')
        self.assertEqual(updated["data"]["status"], "submitted")
        self.assertEqual(updated["data"]["result"], '{"ok":true}')
        plain = self.store.add_fact("just text", "agent")
        with self.assertRaises(bane.FGError):
            self.store.update_flag_fact(plain["id"], "submitted", None)
        with self.assertRaises(bane.FGError):
            self.store.update_flag_fact(fact["id"], "hacked-status", None)

    def test_status_shows_flag_ledger(self):
        self.store.add_fact(
            "flag captured: flag{z}", "agent",
            kind="flag", data={"value": "flag{z}", "challenge": "c09", "status": "submitted"},
        )
        text = bane.render_status(self.store)
        self.assertIn("flag(s)", text)
        self.assertIn("status=submitted", text)
        self.assertIn("challenge=c09", text)


class DeadlineTests(unittest.TestCase):
    def test_minutes_and_iso_and_conflict(self):
        import time as _t
        a = type("A", (), {"deadline": None, "minutes": 5})()
        d = bane.deadline_from_args(a)
        self.assertGreater(d, _t.time())
        b = type("B", (), {"deadline": "2026-10-17T13:00:00", "minutes": None})()
        self.assertIsNotNone(bane.deadline_from_args(b))
        c = type("C", (), {"deadline": "2026-10-17T13:00:00+08:00", "minutes": 5})()
        with self.assertRaises(bane.FGError):
            bane.deadline_from_args(c)
        bad = type("D", (), {"deadline": "not-a-date", "minutes": None})()
        with self.assertRaises(bane.FGError):
            bane.deadline_from_args(bad)
        self.assertEqual(bane.deadline_from_args(type("E", (), {"deadline": None, "minutes": None})()), None)

    def test_format_time_budget(self):
        self.assertEqual(bane.format_time_budget(None), "")
        self.assertIn("TIME IS UP",
                      bane.format_time_budget(0))  # 0 -> epoch 1970, always past
        self.assertIn("remaining", bane.format_time_budget(_t.time() + 600))


import time as _t  # noqa: E402  (DeadlineTests)


class ArenaClientTests(unittest.TestCase):
    """Verify the exact TSecBench Challenges API contract (header, paths,
    params/body, error envelope)."""

    def _arena(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("_arena_test", ROOT / "lib" / "arena.py")
        assert spec and spec.loader
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_client_contract_against_local_server(self):
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer
        arena = self._arena()
        seen = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _reply(self, obj, code=200):
                data = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _record(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length)) if length else None
                seen.append((self.command, self.path, self.headers.get("BENCHMARK_TOKEN"), body))

            def do_GET(self):
                self._record()
                if self.path.startswith("/openapi/v1/challenges/hint"):
                    return self._reply({"unique_code": "c1", "hint": "h"})
                return self._reply([{"unique_code": "c1", "difficulty": "easy", "level": "1",
                                     "total_score": 100, "flag_count": 2, "correct_flag_count": 0,
                                     "is_completed": False, "description": "d",
                                     "container_status": "stopped", "container_addr": []}])

            def do_POST(self):
                self._record()
                if self.path.startswith("/openapi/v1/challenges/submit"):
                    return self._reply({"correct": True, "awarded": 50, "cumulative_score": 50,
                                        "correct_flag_count": 1, "total_flag_count": 2,
                                        "matched_flag_index": 0})
                if self.path.startswith("/openapi/v1/challenges/close"):
                    return self._reply({"unique_code": "c1", "closed": True})
                return self._reply({"unique_code": "c1", "container_addr": ["10.0.0.9:80"]})

        server = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            client = arena.ArenaClient(f"http://127.0.0.1:{server.server_address[1]}", "tok-x")
            chs = client.list_challenges()
            self.assertEqual(chs[0]["unique_code"], "c1")
            started = client.start_challenge("c1")
            self.assertEqual(started["container_addr"], ["10.0.0.9:80"])
            self.assertEqual(client.get_hint("c1")["hint"], "h")
            res = client.submit_flag("c1", "flag{a}")
            self.assertTrue(res["correct"])
            self.assertTrue(client.close_challenge("c1")["closed"])
        finally:
            server.shutdown()

        # every call carried the BENCHMARK_TOKEN header
        self.assertTrue(all(entry[2] == "tok-x" for entry in seen), seen)
        # exact paths + param/body shapes
        submit = [e for e in seen if e[1] == "/openapi/v1/challenges/submit"][0]
        self.assertEqual(submit[3], {"unique_code": "c1", "flag": "flag{a}"})
        start = [e for e in seen if "start" in e[1]][0]
        self.assertIn("unique_code=c1", start[1])
        hint = [e for e in seen if "hint" in e[1]][0]
        self.assertIn("unique_code=c1", hint[1])
        close = [e for e in seen if "close" in e[1]][0]
        self.assertIn("unique_code=c1", close[1])

    def test_error_envelope_surfaces_code(self):
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer
        arena = self._arena()

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                data = json.dumps({"code": "invalid_state", "message": "max active", "detail": {}}).encode()
                self.send_response(409)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        server = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            client = arena.ArenaClient(f"http://127.0.0.1:{server.server_address[1]}", "t")
            with self.assertRaises(arena.ArenaError) as ctx:
                client.start_challenge("c1")
            self.assertEqual(ctx.exception.code, "invalid_state")
            self.assertEqual(ctx.exception.status, 409)
        finally:
            server.shutdown()

    def test_config_resolution_env_and_file(self):
        arena = self._arena()
        with mock.patch.dict("os.environ", {"BENCHMARK_BASE_URL": "http://env-base",
                                            "BENCHMARK_TOKEN": "env-tok"}):
            c = arena.ArenaClient.load(None)
            self.assertEqual(c.base_url, "http://env-base")
            self.assertEqual(c.token, "env-tok")
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "arena.json").write_text(json.dumps(
                {"base_url": "http://file-base", "token": "ENV:BENCHMARK_TOKEN"}), encoding="utf-8")
            with mock.patch.dict("os.environ", {"BENCHMARK_TOKEN": "env-tok"}):
                c = arena.ArenaClient.load(Path(tmp))
                self.assertEqual(c.base_url, "http://file-base")
                self.assertEqual(c.token, "env-tok")
        with mock.patch.dict("os.environ", {}, clear=True):
            with self.assertRaises(arena.ArenaError):
                arena.ArenaClient.load(None)
        with self.assertRaises(arena.ArenaError):
            arena.ArenaClient("http://x", "")

    def test_rejects_unsafe_unique_code(self):
        arena = self._arena()
        client = arena.ArenaClient("http://x", "t")
        with self.assertRaises(arena.ArenaError):
            client.start_challenge("../etc/passwd")


class ArenaErrorBridgeTests(unittest.TestCase):
    """Regression for the live 409 crash: the platform answered
    "max active challenge instances reached (3)" and the raw ArenaError
    escaped the `except FGError` guard in _bench_parallel, killing the
    whole bench. Modules loaded through bane._load_arena_module() must
    raise ArenaError catchable as FGError."""

    def test_loaded_arena_error_subclasses_fgerror(self):
        arena = bane._load_arena_module()
        self.assertTrue(issubclass(arena.ArenaError, bane.FGError))

    def test_409_max_active_caught_as_fgerror(self):
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer
        arena = bane._load_arena_module()

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                data = json.dumps({
                    "code": "invalid_state",
                    "message": "max active challenge instances reached (3), "
                               "please close an existing challenge before starting a new one",
                    "detail": {},
                }).encode()
                self.send_response(409)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        server = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            client = arena.ArenaClient(
                f"http://127.0.0.1:{server.server_address[1]}", "t")
            with self.assertRaises(bane.FGError) as ctx:
                client.start_challenge("c1")
            self.assertIn("max active", str(ctx.exception).lower())
        finally:
            server.shutdown()


class CommanderTests(unittest.TestCase):
    def test_parse_command_payload(self):
        ok = {"accepted": True, "data": {"action": "work", "target": "c03", "minutes": 25, "note": "close"}}
        self.assertEqual(bane._parse_command_payload(ok), ("work", "c03", 25, "close"))
        stop = {"accepted": True, "data": {"action": "stop", "reason": "all done"}}
        self.assertEqual(bane._parse_command_payload(stop), ("stop", "", 0, "all done"))
        rej = {"accepted": False, "reason": "bad board"}
        self.assertEqual(bane._parse_command_payload(rej)[0], "reject")
        with self.assertRaises(bane.FGError):
            bane._parse_command_payload({"accepted": True, "data": {"action": "hack"}})
        with self.assertRaises(bane.FGError):
            bane._parse_command_payload({"accepted": True, "data": {"action": "work", "minutes": 10}})
        with self.assertRaises(bane.FGError):
            bane._parse_command_payload({"accepted": True, "data": {"action": "work", "target": "c1", "minutes": 0}})

    def test_board_summary_and_render(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("c01", "c02"):
                store = bane.Store(root / name / ".bane")
                store.init("t", f"flag {name}")
            bane.Store(root / "c01" / ".bane").add_fact(
                "flag captured: flag{a}", "agent",
                kind="flag", data={"value": "flag{a}", "challenge": "c01", "status": "submitted"})
            rows = bane._board_summary(root)
            self.assertEqual([r["name"] for r in rows], ["c01", "c02"])
            by_name = {r["name"]: r for r in rows}
            self.assertEqual(by_name["c01"]["flags_submitted"], 1)
            self.assertEqual(by_name["c02"]["flags_submitted"], 0)
            board = bane.render_board(rows)
            self.assertIn("c01", board)
            self.assertIn("flags(sub/rec)", board)


class FleetTests(unittest.TestCase):
    def test_fleet_pane_commands(self):
        cfg = {"session": "s", "root": "runs", "deadline": "2026-10-17T13:00:00",
               "panes": []}
        engine = bane._bane_engine_prefix()
        self.assertEqual(
            bane._fleet_pane_command(cfg, {"type": "command"}),
            f"{engine} command --root runs --deadline 2026-10-17T13:00:00")
        self.assertEqual(
            bane._fleet_pane_command(cfg, {"type": "auto:c02", "extra_args": "--verify"}),
            f"{engine} --store runs/c02/.bane auto --deadline 2026-10-17T13:00:00 --verify")
        self.assertEqual(
            bane._fleet_pane_command(cfg, {"type": "auto:c02"}, base_dir=Path("/w")),
            f"cd /w && {engine} --store runs/c02/.bane auto --deadline 2026-10-17T13:00:00")
        self.assertEqual(
            bane._fleet_pane_command({"root": "runs", "panes": []}, {"type": "shell", "command": "top"}),
            "top")
        with self.assertRaises(bane.FGError):
            bane._fleet_pane_command(cfg, {"type": "warp"})
        with self.assertRaises(bane.FGError):
            bane._fleet_pane_command(cfg, {"type": "shell"})

    def test_fleet_init_and_load(self):
        with tempfile.TemporaryDirectory() as tmp:
            old = Path.cwd()
            try:
                import os
                os.chdir(tmp)
                args = type("A", (), {"action": "init", "file": "fleet.json"})()
                self.assertEqual(bane.cmd_fleet(args), 0)
                cfg = bane._fleet_load(Path("fleet.json"))
                self.assertTrue(cfg["panes"])
                args2 = type("A", (), {"action": "init", "file": "fleet.json"})()
                with self.assertRaises(bane.FGError):
                    bane.cmd_fleet(args2)
            finally:
                os.chdir(old)


class HireFireTests(unittest.TestCase):
    def test_parse_command_payload_hire_fire(self):
        hire = {"accepted": True, "data": {"action": "hire", "target": "c07", "minutes": 30}}
        self.assertEqual(bane._parse_command_payload(hire), ("hire", "c07", 30, ""))
        fire = {"accepted": True, "data": {"action": "fire", "target": "c07", "note": "stuck"}}
        self.assertEqual(bane._parse_command_payload(fire), ("fire", "c07", 0, "stuck"))
        with self.assertRaises(bane.FGError):
            bane._parse_command_payload({"accepted": True, "data": {"action": "warp", "target": "c"}})
        with self.assertRaises(bane.FGError):
            bane._parse_command_payload({"accepted": True, "data": {"action": "hire", "minutes": 10}})
        with self.assertRaises(bane.FGError):
            bane._parse_command_payload({"accepted": True, "data": {"action": "hire", "target": "c", "minutes": -1}})

    def test_active_workers_parsing(self):
        with mock.patch.object(bane, "_tmux") as tm:
            tm.return_value = mock.Mock(returncode=1)
            self.assertEqual(bane._active_workers("nope"), set())
            tm.return_value = mock.Mock(returncode=0, stdout="commander\nw-c01\nw-c07\nboard\n")
            self.assertEqual(bane._active_workers("s"), {"c01", "c07"})

    def test_board_render_worker_column(self):
        rows = [
            {"name": "c01", "status": "active", "flags_submitted": 1, "flags_recorded": 0,
             "kinds": "1 flag", "open_intents": 2, "last_activity": "t", "goal": "g", "worker": "yes"},
            {"name": "c02", "status": "active", "flags_submitted": 0, "flags_recorded": 0,
             "kinds": "-", "open_intents": 0, "last_activity": "t", "goal": "g", "worker": "-"},
        ]
        board = bane.render_board(rows)
        self.assertIn("worker", board)
        self.assertIn("worker=yes means", board)


import os  # noqa: E402  (KeyRotationTests)


class KeyRotationTests(unittest.TestCase):
    def test_quota_matcher(self):
        self.assertTrue(bane._is_quota_error("insufficient balance (quota exceeded)"))
        self.assertTrue(bane._is_quota_error("Error 401: Unauthorized"))
        self.assertTrue(bane._is_quota_error("account arrearage: please top up"))
        self.assertFalse(bane._is_quota_error("connection timed out"))
        self.assertFalse(bane._is_quota_error("claude exited 2: bad args"))

    def test_pool_load_and_rotate(self):
        pool_json = json.dumps([
            {"base_url": "http://a", "token": "t1", "model": "m1"},
            {"base_url": "http://b", "token": "t2", "model": "m2"},
        ])
        with mock.patch.dict("os.environ", {
            "BANE_KEY_POOL": pool_json, "ANTHROPIC_AUTH_TOKEN": "t1",
            "ANTHROPIC_BASE_URL": "http://a", "BANE_MODEL": "m1"}):
            self.assertTrue(bane._rotate_key())
            self.assertEqual(os.environ["ANTHROPIC_AUTH_TOKEN"], "t2")
            self.assertEqual(os.environ["ANTHROPIC_BASE_URL"], "http://b")
            self.assertEqual(os.environ["BANE_MODEL"], "m2")
        with mock.patch.dict("os.environ", {"BANE_KEY_POOL": "not json"}):
            self.assertEqual(bane._load_key_pool(), [])
        with mock.patch.dict("os.environ", {"BANE_KEY_POOL": ""}):
            self.assertFalse(bane._rotate_key())
        # single-entry pool: rotate returns True but keeps the key
        with mock.patch.dict("os.environ", {
            "BANE_KEY_POOL": json.dumps([{"base_url": "http://a", "token": "t1"}]),
            "ANTHROPIC_AUTH_TOKEN": "t1"}):
            self.assertTrue(bane._rotate_key())
            self.assertEqual(os.environ["ANTHROPIC_AUTH_TOKEN"], "t1")


class HookExecutionTests(unittest.TestCase):
    """Regression for #2: the hook script itself must run and emit valid JSON.

    SettingsPatchTests only asserted the command string was written; the hook
    binary was never executed (its fg->bane rename import bug shipped silently
    because Claude Code swallows hook stderr).
    """

    def _run_hook(self, event, cwd, stdin=None):
        import subprocess
        proc = subprocess.run(
            [sys.executable, str(ROOT / "lib" / "bane-hook.py"), event],
            capture_output=True, text=True, timeout=30,
            cwd=cwd, input=stdin,
        )
        return proc

    def test_sessionstart_and_userpromptsubmit_execute_and_emit_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = bane.Store(Path(tmp) / ".bane")
            store.init("hooktest", "verify hook executes")
            for event, stdin in (("sessionstart", None),
                                 ("userpromptsubmit", '{"prompt": "hi"}')):
                proc = self._run_hook(event, tmp, stdin)
                self.assertEqual(proc.returncode, 0, msg=proc.stderr)
                payload = json.loads(proc.stdout)
                outer = payload["hookSpecificOutput"]
                self.assertEqual(outer["hookEventName"].lower(), event)
                ctx = outer.get("additionalContext") or outer.get("contextForClaude")
                self.assertIn("fact-graph", ctx)


class AuditRegressionTests(unittest.TestCase):
    """Regressions for accuracy, performance, concurrency, and CLI bugs."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.store = bane.Store(self.root / ".bane")
        self.store.init("audit", "find auth bypasses")

    def tearDown(self):
        self.tmp.cleanup()

    def test_sweep_builds_valid_auto_argv_and_terminates_on_completion_or_fast_fail(self):
        runs = self.root / "runs"
        s1 = bane.Store(runs / "c01" / ".bane")
        s1.init("c01", "solve c01")
        parser = bane.build_parser()
        seen_cmds = []

        def fake_run(cmd, cwd=None, check=False):
            seen_cmds.append((list(cmd), str(cwd)))
            # Verify generated CLI args actually parse under build_parser()!
            parsed = parser.parse_args(cmd[2:])
            self.assertEqual(parsed.func, bane.cmd_auto)
            self.assertEqual(Path(parsed.store), runs / "c01" / ".bane")
            # Mark completed after first valid sweep pass
            proj = s1.load_project()
            proj["status"] = "completed"
            s1.save_project(proj)
            return mock.Mock(returncode=0)

        args = parser.parse_args([
            "sweep", "--root", str(runs), "--minutes-per", "5",
            "--minutes", "30", "--verify", "--skip-permissions",
        ])
        with mock.patch("subprocess.run", side_effect=fake_run):
            rc = bane.cmd_sweep(args)
        self.assertEqual(rc, 0)
        self.assertEqual(len(seen_cmds), 1)
        self.assertEqual(Path(seen_cmds[0][1]), runs / "c01")

        # Fast-fail spin guard: if subprocess fails twice without graph progress, stop spinning
        runs2 = self.root / "runs_fail"
        bane.Store(runs2 / "c02" / ".bane").init("c02", "solve c02")
        fail_calls = []

        def fake_fail(cmd, cwd=None, check=False):
            fail_calls.append(cmd)
            return mock.Mock(returncode=2)

        args_fail = parser.parse_args([
            "sweep", "--root", str(runs2), "--minutes-per", "5", "--minutes", "30",
        ])
        with mock.patch("subprocess.run", side_effect=fake_fail):
            bane.cmd_sweep(args_fail)
        self.assertEqual(len(fail_calls), 2)

    def test_arena_cli_and_flag_submit_match_arenaclient_shapes(self):
        fake_client = mock.Mock()
        fake_client.list_challenges.return_value = [
            {"unique_code": "c01", "title": "Web 1", "is_completed": False}
        ]
        fake_client.submit_flag.side_effect = [
            {"correct": True, "earned_points": 100, "is_solved": True},
            {"correct": False, "earned_points": 0, "is_solved": False},
        ]
        fake_mod = mock.Mock()
        fake_mod.ArenaClient.load.return_value = fake_client

        parser = bane.build_parser()
        with mock.patch.object(bane, "_load_arena_module", return_value=fake_mod):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = bane.cmd_arena(parser.parse_args([
                    "--store", str(self.store.root), "arena", "challenges"
                ]))
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(buf.getvalue())[0]["unique_code"], "c01")

            # Correct flag -> status='submitted', exit 0
            rc_ok = bane.cmd_flag(parser.parse_args([
                "--store", str(self.store.root), "flag", "flag{good}", "-c", "c01", "--submit"
            ]))
            self.assertEqual(rc_ok, 0)
            f_ok = [f for f in self.store.list_facts() if f.get("data", {}).get("value") == "flag{good}"][0]
            self.assertEqual(f_ok["data"]["status"], "submitted")

            # Wrong flag -> status='rejected', exit 1
            rc_bad = bane.cmd_flag(parser.parse_args([
                "--store", str(self.store.root), "flag", "flag{wrong}", "-c", "c01", "--submit"
            ]))
            self.assertEqual(rc_bad, 1)
            f_bad = [f for f in self.store.list_facts() if f.get("data", {}).get("value") == "flag{wrong}"][0]
            self.assertEqual(f_bad["data"]["status"], "rejected")

    def test_hint_guidance_and_single_scan_graph_view_performance(self):
        for idx in range(15):
            f = self.store.add_fact(f"observation {idx}", "agent", title=f"obs {idx}")
            self.store.add_intent([f["id"]], f"follow up {idx}", "agent")
        self.store.add_hint("check /admin", "operator")

        # render_status must recommend --list (not 'bane hint list')
        status_txt = bane.render_status(self.store)
        self.assertIn("bane hint --list", status_txt)
        self.assertNotIn("bane hint list", status_txt)

        # Passing prebuilt graph_view into render_status + render_history_block does 0 disk reads
        gv = bane.build_graph_view(self.store)
        with mock.patch.object(bane, "read_json", wraps=bane.read_json) as spy:
            s2 = bane.render_status(self.store, graph_view=gv)
            h2 = bane.render_history_block(self.store, graph_view=gv)
            self.assertEqual(spy.call_count, 0)
        self.assertEqual(s2, status_txt)
        self.assertIn("history facts", h2)

        # _validate_from checks single fact paths (O(k)), never scanning list_facts()
        with mock.patch.object(self.store, "list_facts", side_effect=AssertionError("must not scan all facts")):
            it = self.store.add_intent(["f001"], "constant-time check", "agent")
            self.assertEqual(it["from"], ["f001"])

    def test_run_claude_rotates_on_default_retry_zero_and_updates_model_argv(self):
        pool = json.dumps([
            {"base_url": "http://gw1", "token": "tok1", "model": "model-a"},
            {"base_url": "http://gw2", "token": "tok2", "model": "model-b"},
        ])
        calls = []

        def fake_subproc(argv, **kwargs):
            calls.append(list(argv))
            if len(calls) == 1:
                return mock.Mock(returncode=1, stdout="", stderr="Error 401: invalid api key")
            return mock.Mock(
                returncode=0,
                stdout=json.dumps({"result": '{"accepted": true, "data": {"noop": "ok"}}'}),
                stderr="",
            )

        with mock.patch.dict("os.environ", {
            "BANE_KEY_POOL": pool,
            "ANTHROPIC_BASE_URL": "http://gw1",
            "ANTHROPIC_AUTH_TOKEN": "tok1",
            "BANE_MODEL": "model-a",
            "BANE_RETRY_MODEL": "0",
        }, clear=False):
            with mock.patch("subprocess.run", side_effect=fake_subproc), mock.patch("time.sleep"):
                out = bane.run_claude(
                    "hello", model="model-a", timeout=30,
                    skip_permissions=False, append_system="", cwd=self.root,
                )
            self.assertIn("accepted", out["result"])
            self.assertEqual(len(calls), 2)
            # First call used model-a; second call rebuilt argv with rotated model-b
            self.assertIn("model-a", calls[0])
            self.assertIn("model-b", calls[1])

        # Target HTTP 401 and normal billing/payment domain words must NOT false-positive
        self.assertFalse(bane._is_quota_error("HTTP/1.1 401 Unauthorized\nWWW-Authenticate: Basic"))
        self.assertFalse(bane._is_quota_error("testing billing payment balance endpoint"))
        self.assertTrue(bane._is_quota_error("API error: insufficient_quota"))
        self.assertTrue(bane._is_quota_error("payment_required: credit balance is too low"))

    def test_recall_and_kb_field_weighting_data_indexing_and_full_detail(self):
        import kb as kb_mod
        self.store.add_fact(
            "Observed trajectory token in response header during login",
            "agent", title="Login header inspection", kind="note",
        )
        f_title = self.store.add_fact(
            "Endpoint details recorded",
            "agent", title="Trajectory token validation bypass", kind="finding",
            data={"cve": "CVE-2026-9999", "severity": "critical"},
        )
        hits = bane.recall(self.store, "trajectory token")
        self.assertGreaterEqual(len(hits), 2)
        self.assertEqual(hits[0]["id"], f_title["id"])

        # Structured data lookup (e.g. CVE id stored only in data)
        cve_hits = bane.recall(self.store, "CVE-2026-9999")
        self.assertEqual(len(cve_hits), 1)
        self.assertEqual(cve_hits[0]["id"], f_title["id"])

        # KnowledgeBase: title beats body, commands + >500 char detail are indexed
        kb_dir = self.root / "kb"
        kb = kb_mod.KnowledgeBase(kb_dir)
        long_padding = "background context padding. " * 40  # > 1000 chars
        kb.add(
            "Generic note",
            tags=["misc"],
            description="mentions jwt confusion once in body",
            detail=long_padding + "UNIQUE_DEEP_PAYLOAD_MARKER_771",
            commands=["sqlmap -u http://target --batch"],
        )
        kb.add(
            "JWT confusion attack",
            tags=["jwt", "auth"],
            description="RS256 to HS256 key confusion",
            detail="short detail",
        )
        jwt_hits = kb.search("jwt confusion")
        self.assertEqual(jwt_hits[0]["title"], "JWT confusion attack")
        deep_hits = kb.search("UNIQUE_DEEP_PAYLOAD_MARKER_771")
        self.assertEqual(len(deep_hits), 1)
        cmd_hits = kb.search("sqlmap")
        self.assertEqual(len(cmd_hits), 1)

    def test_verify_marks_failed_facts_and_handles_cli_concluded_explore(self):
        # 1) Explore where executor concludes via CLI ('bane done') and outputs plain summary text
        seed = self.store.add_fact("Target listening on :8080", "user", kind="service")
        it = self.store.add_intent([seed["id"]], "Check /debug endpoint", "user", doc="GET /debug")
        templates_dir = ROOT / "templates"
        parser = bane.build_parser()

        def fake_cli_explore(prompt, **kwargs):
            self.store.conclude_with_new_fact(
                it["id"], "Debug stack trace exposed", "executor",
                kind="finding",
                data={"severity": "high", "endpoint": "/debug"},
                doc="HTTP/1.1 200 OK\nTraceback...",
            )
            return {"result": "Concluded via bane done CLI."}

        with mock.patch.object(bane, "run_claude", side_effect=fake_cli_explore):
            produced = bane._run_explore_raw(
                self.store, templates_dir, it, "sonnet", 60, True, self.root,
                claim=True, worker="executor",
            )
        self.assertEqual(produced["kind"], "finding")

        # 2) Verify receives result_doc + intent_doc and flags hallucinated facts as [UNVERIFIED]
        seen_verify_prompts = []

        def fake_verify_fail(prompt, **kwargs):
            seen_verify_prompts.append(prompt)
            return {"result": json.dumps({
                "accepted": True,
                "data": {"verified": False, "issues": "Response body did not contain stack trace"},
            })}

        refreshed_it = self.store.get_intent(it["id"])
        with mock.patch.object(bane, "run_claude", side_effect=fake_verify_fail):
            verified, issues = bane._run_verify_raw(
                self.store, templates_dir, refreshed_it, "sonnet", 60, False, self.root
            )
        self.assertFalse(verified)
        self.assertIn("stack trace", issues)
        self.assertIn("HTTP/1.1 200 OK", seen_verify_prompts[0])
        self.assertIn("GET /debug", seen_verify_prompts[0])

        updated_fact = self.store.get_fact(produced["id"])
        self.assertEqual(updated_fact["data"]["verification"], "failed")
        self.assertIn("[UNVERIFIED]", bane.render_graph_text(self.store))
        self.assertEqual(bane.validate_graph(self.store), [])

        # 3) bane report surfaces findings sorted by severity and flags unverified status
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            bane.cmd_report(parser.parse_args(["--store", str(self.store.root), "report"]))
        report_md = buf.getvalue()
        self.assertIn("HIGH", report_md)
        self.assertIn("UNVERIFIED", report_md)

    def test_claim_ttl_expiry_and_automatic_claim_release_on_explore_failure(self):
        seed = self.store.add_fact("Seed host", "user", kind="host")
        i1 = self.store.add_intent([seed["id"]], "Timeboxed task", "user")
        self.store.claim_intent(i1["id"], "dead-worker")
        # Backdate claimed_at past TTL
        raw = bane.read_json(self.store.intents_dir / f"{i1['id']}.json")
        raw["claimed_at"] = "2020-01-01T00:00:00+00:00"
        bane.atomic_write_json(self.store.intents_dir / f"{i1['id']}.json", raw)

        # Another worker can now reclaim the expired lease
        reclaimed = self.store.claim_intent(i1["id"], "live-worker")
        self.assertEqual(reclaimed["worker"], "live-worker")

        # If _run_explore_raw crashes, its claim is automatically released
        i2 = self.store.add_intent([seed["id"]], "Crashing task", "user")
        with mock.patch.object(bane, "run_claude", side_effect=bane.FGError("claude timeout")):
            with self.assertRaises(bane.FGError):
                bane._run_explore_raw(
                    self.store, ROOT / "templates", i2, "sonnet", 10, False, self.root, claim=True
                )
        after = self.store.get_intent(i2["id"])
        self.assertIsNone(after["worker"])
        self.assertIsNone(after.get("claimed_at"))

    def test_auto_parallel_execution_and_named_tmux_buffers(self):
        # Verify _paste_tmux uses isolated named buffer (-b) and deletes on paste (-d)
        tmux_calls = []

        def fake_tmux_subproc(argv, **kwargs):
            tmux_calls.append(list(argv))
            return mock.Mock(returncode=0, stdout="", stderr="")

        with mock.patch("subprocess.run", side_effect=fake_tmux_subproc):
            bane._paste_tmux("sess:0.0", "hello peer")
        load_cmd = [c for c in tmux_calls if c[1] == "load-buffer"][0]
        paste_cmd = [c for c in tmux_calls if c[1] == "paste-buffer"][0]
        self.assertIn("-b", load_cmd)
        buf_name = load_cmd[load_cmd.index("-b") + 1]
        self.assertTrue(buf_name.startswith("bane-"))
        self.assertIn("-d", paste_cmd)
        self.assertEqual(paste_cmd[paste_cmd.index("-b") + 1], buf_name)

        # Verify cmd_auto --parallel 2 executes multiple ready intents concurrently
        seed = self.store.add_fact("Seed target", "user", kind="host")
        step_counter = {"reason": 0}

        def fake_reason(store, templates_dir, model, timeout, skip, cwd, time_budget=""):
            step_counter["reason"] += 1
            if step_counter["reason"] == 1:
                a = store.add_intent([seed["id"]], "Recon A", "commander")
                b = store.add_intent([seed["id"]], "Recon B", "commander")
                return ("intents", f"proposed intents: {a['id']}, {b['id']}")
            f_done = store.add_fact("All recon verified", "commander", kind="finding")
            it_goal = store.complete_project([f_done["id"]], "audit finished", "commander")
            return ("complete", f"goal complete via {it_goal['id']}")

        def fake_explore(store, templates_dir, intent, model, timeout, skip, cwd, claim=False, worker=None):
            f, _ = store.conclude_with_new_fact(
                intent["id"], f"Result for {intent['id']}", worker or "worker", kind="note"
            )
            return f

        parser = bane.build_parser()
        auto_args = parser.parse_args([
            "--store", str(self.store.root), "auto",
            "--parallel", "2", "--max-steps", "4", "--skip-permissions",
        ])
        with mock.patch.object(bane, "_run_reason_raw", side_effect=fake_reason), \
             mock.patch.object(bane, "_run_explore_raw", side_effect=fake_explore):
            rc = bane.cmd_auto(auto_args)
        self.assertEqual(rc, 0)
        self.assertEqual(self.store.load_project()["status"], "completed")


class Phase1VisualViewTests(unittest.TestCase):
    """Verify Phase 1 visual server is 100% lock-free, ETag-cached, and non-blocking."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.store = bane.Store(self.root / ".bane")
        self.store.init("visual", "observe agents with zero interference")
        bane._VIEW_TEMPLATE = None  # ensure fresh template load

    def tearDown(self):
        self.tmp.cleanup()

    def test_view_serve_etag_304_and_zero_lock_contention(self):
        import fcntl
        import re
        import socket
        import threading
        import time
        import urllib.error
        import urllib.request

        f1 = self.store.add_fact("Open port 443", "scout", title="HTTPS listener", kind="service", data={"port": "443"})
        self.store.add_intent([f1["id"]], "Probe TLS and endpoints", "commander", title="Probe /api")
        self.store.add_intent([f1["id"]], "Check certificate SANs", "commander", title="Cert SANs")

        # Grab a free ephemeral port
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]

        args = type("Args", (), {"host": "127.0.0.1", "port": port, "serve": True})()
        started_server = {}

        import socketserver
        orig_tcp = socketserver.ThreadingTCPServer

        class CapturingServer(orig_tcp):
            allow_reuse_address = True
            daemon_threads = True

            def __init__(self, *a, **kw):
                super().__init__(*a, **kw)
                started_server["httpd"] = self

        with mock.patch.object(bane, "_try_open_url"), \
             mock.patch("socketserver.ThreadingTCPServer", CapturingServer):
            t = threading.Thread(target=bane._view_serve, args=(self.store, args), daemon=True)
            t.start()
            for _ in range(50):
                if "httpd" in started_server:
                    break
                time.sleep(0.02)
            self.assertIn("httpd", started_server)

            try:
                # 1) Fetch HTML shell and extract baked poll URL
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=3) as resp:
                    html = resp.read().decode("utf-8")
                m = re.search(r'const POLL_URL = "(/__bane_graph__/[a-f0-9]+\.json)"', html)
                self.assertIsNotNone(m)
                poll_url = f"http://127.0.0.1:{port}{m.group(1)}"

                # 2) Hold an exclusive write lock on .bane/.lock (simulating an active agent write)
                #    and verify _view_serve STILL responds immediately without blocking!
                lock_fh = open(self.store.lock_file, "a+", encoding="utf-8")
                fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                try:
                    with urllib.request.urlopen(poll_url, timeout=2) as r1:
                        self.assertEqual(r1.status, 200)
                        etag1 = r1.headers.get("ETag")
                        self.assertTrue(etag1)
                        g1 = json.loads(r1.read().decode("utf-8"))
                        self.assertEqual(len(g1["open_intents"]), 2)

                    # 3) Poll again with If-None-Match -> must return 304 with ZERO build_graph_view calls
                    with mock.patch.object(bane, "build_graph_view", side_effect=AssertionError("must not rebuild on 304")):
                        req = urllib.request.Request(poll_url, headers={"If-None-Match": etag1})
                        with self.assertRaises(urllib.error.HTTPError) as ctx:
                            urllib.request.urlopen(req, timeout=2)
                        self.assertEqual(ctx.exception.code, 304)
                finally:
                    fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)
                    lock_fh.close()

                # 4) Mutate graph -> ETag updates and returns 200 immediately
                self.store.add_fact("TLS cert exposes staging host", "scout", kind="finding", data={"severity": "medium"})
                req2 = urllib.request.Request(poll_url, headers={"If-None-Match": etag1})
                with urllib.request.urlopen(req2, timeout=2) as r2:
                    self.assertEqual(r2.status, 200)
                    etag2 = r2.headers.get("ETag")
                    self.assertNotEqual(etag1, etag2)
                    g2 = json.loads(r2.read().decode("utf-8"))
                    self.assertEqual(len(g2["facts"]), 3)  # goal + 2 facts
            finally:
                started_server["httpd"].shutdown()
                t.join(timeout=2)

    def test_campaign_warboard_peek_endpoint_and_strict_readonly(self):
        import re
        import socket
        import socketserver
        import threading
        import time
        import urllib.error
        import urllib.request

        runs = self.root / "runs"
        s1 = bane.Store(runs / "c01" / ".bane")
        s1.init("c01", "solve web auth")
        f1 = s1.add_fact("Admin panel at /admin", "scout", kind="finding", data={"severity": "high"})
        it1 = s1.add_intent([f1["id"]], "Test token bypass", "commander", title="Token bypass")
        s1.claim_intent(it1["id"], "c01")

        s2 = bane.Store(runs / "c02" / ".bane")
        s2.init("c02", "solve crypto")
        s2.add_fact("flag{solved_c02}", "scout", kind="flag", data={"value": "flag{solved_c02}", "status": "submitted"})

        # Symlinked worker dir (-w2) must be deduplicated in campaign War Board
        (runs / "c01-w2").mkdir(parents=True)
        (runs / "c01-w2" / ".bane").symlink_to(runs / "c01" / ".bane")

        # Sidecar telemetry files (.deadline, drive.log, pane-env)
        (runs / ".deadline").write_text(str(time.time() + 3600), encoding="utf-8")
        (runs / "drive.log").write_text("[watch] heartbeat alive=2/8\n", encoding="utf-8")
        (runs / "pane-env").mkdir()
        (runs / "pane-env" / "c01.env").write_text("MODEL=sonnet-flash\nENGINE=claude\n", encoding="utf-8")

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]

        args = type("Args", (), {"host": "127.0.0.1", "port": port, "serve": True, "root": str(runs)})()
        started = {}
        orig_tcp = socketserver.ThreadingTCPServer

        class CapturingServer(orig_tcp):
            allow_reuse_address = True
            daemon_threads = True

            def __init__(self, *a, **kw):
                super().__init__(*a, **kw)
                started["httpd"] = self

        fake_panes = [{
            "target": "bane-cmd:1.0", "session": "bane-cmd", "window": "c01",
            "pane": "0", "command": "claude", "title": "worker", "active": True,
        }]

        with mock.patch.object(bane, "_try_open_url"), \
             mock.patch("socketserver.ThreadingTCPServer", CapturingServer), \
             mock.patch.object(bane, "_tmux_discover", return_value=fake_panes), \
             mock.patch.object(bane, "_capture_tmux", return_value="\x1b[32m[+] 200 OK\x1b[0m\n") as cap_mock:
            t = threading.Thread(
                target=bane._view_serve, args=(s1, args), kwargs={"campaign_root": runs}, daemon=True
            )
            t.start()
            for _ in range(50):
                if "httpd" in started:
                    break
                time.sleep(0.02)
            self.assertIn("httpd", started)

            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=3) as resp:
                    html = resp.read().decode("utf-8")
                m_poll = re.search(r'const POLL_URL = "(/__bane_graph__/[a-f0-9]+\.json)"', html)
                m_camp = re.search(r'const CAMPAIGN_URL = "(/__bane_campaign__/[a-f0-9]+\.json)"', html)
                m_peek = re.search(r'const PEEK_URL = "(/__bane_peek__/[a-f0-9]+\.json)"', html)
                self.assertIsNotNone(m_poll)
                self.assertIsNotNone(m_camp)
                self.assertIsNotNone(m_peek)

                # 1) War Board lists c01 and c02 (deduping c01-w2) and supports ETag/304
                camp_url = f"http://127.0.0.1:{port}{m_camp.group(1)}"
                with urllib.request.urlopen(camp_url, timeout=2) as rc:
                    c_etag = rc.headers.get("ETag")
                    cp = json.loads(rc.read().decode("utf-8"))
                self.assertTrue(cp["enabled"])
                self.assertEqual([x["code"] for x in cp["targets"]], ["c01", "c02"])
                self.assertEqual(cp["targets"][0]["intents"]["claimed"], 1)
                self.assertEqual(cp["targets"][1]["flags_submitted"], 1)

                req_304 = urllib.request.Request(camp_url, headers={"If-None-Match": c_etag})
                with self.assertRaises(urllib.error.HTTPError) as ctx304:
                    urllib.request.urlopen(req_304, timeout=2)
                self.assertEqual(ctx304.exception.code, 304)

                # 2) Per-target ?target=c02 switches the graph cleanly
                poll_c02 = f"http://127.0.0.1:{port}{m_poll.group(1)}?target=c02"
                with urllib.request.urlopen(poll_c02, timeout=2) as rg2:
                    g_c02 = json.loads(rg2.read().decode("utf-8"))
                self.assertEqual(g_c02["project"]["goal"], "solve crypto")
                self.assertTrue(g_c02["telemetry"]["supervisor_lines"])

                # 3) On-demand Peek validates target against discovered panes (rejects unknown targets!)
                self.assertEqual(cap_mock.call_count, 0)  # zero calls until peek is explicitly requested
                peek_ok = f"http://127.0.0.1:{port}{m_peek.group(1)}?target=c01&lines=80"
                with urllib.request.urlopen(peek_ok, timeout=2) as rp:
                    pk = json.loads(rp.read().decode("utf-8"))
                self.assertEqual(pk["target"], "bane-cmd:1.0")
                self.assertIn("200 OK", pk["output"])
                self.assertEqual(cap_mock.call_count, 1)

                peek_bad = f"http://127.0.0.1:{port}{m_peek.group(1)}?target=-L%20evil"
                with urllib.request.urlopen(peek_bad, timeout=2) as rbad:
                    pk_bad = json.loads(rbad.read().decode("utf-8"))
                self.assertIn("not found", pk_bad["error"])
                self.assertEqual(cap_mock.call_count, 1)  # never passed unknown target to tmux

                # 4) Strictly read-only: POST requests are unsupported (501)
                post_req = urllib.request.Request(camp_url, data=b"{}", method="POST")
                with self.assertRaises(urllib.error.HTTPError) as post_ctx:
                    urllib.request.urlopen(post_req, timeout=2)
                self.assertEqual(post_ctx.exception.code, 501)
            finally:
                started["httpd"].shutdown()
                t.join(timeout=2)

    def test_bane_watch_single_and_campaign_snapshots(self):
        f1 = self.store.add_fact("Exposed /metrics", "scout", title="Metrics leak", kind="finding", data={"severity": "medium"})
        it = self.store.add_intent([f1["id"]], "Inspect Prometheus labels", "commander", title="Check labels")
        self.store.claim_intent(it["id"], "scout-1")
        (self.store.root / "ai-channel.txt").write_text("[22:00][scout-1] metrics scraped\n", encoding="utf-8")

        parser = bane.build_parser()
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = bane.cmd_watch(parser.parse_args(["--store", str(self.store.root), "watch", "--once"]))
        self.assertEqual(rc, 0)
        out = buf.getvalue()
        self.assertIn("HACKERBANE WATCH", out)
        self.assertIn("scout-1", out)
        self.assertIn("Metrics leak", out)
        self.assertIn("metrics scraped", out)

        runs = self.root / "watch_runs"
        bane.Store(runs / "t01" / ".bane").init("t01", "audit target 1")
        buf2 = io.StringIO()
        with contextlib.redirect_stdout(buf2):
            rc2 = bane.cmd_watch(parser.parse_args(["watch", "--root", str(runs), "--once"]))
        self.assertEqual(rc2, 0)
        self.assertIn("WAR BOARD", buf2.getvalue())
        self.assertIn("t01", buf2.getvalue())


if __name__ == "__main__":
    unittest.main()
