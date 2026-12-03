"""Exercise WorkerResource/1 through the real Linux daemon and kernel sockets."""

import array
import errno
import fcntl
import hashlib
import json
import os
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path


BINARY = Path(sys.argv.pop(1)).resolve()
PROTOCOL = "WorkerResource/1"


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def rpc(path, request, fds=()):
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as client:
        client.settimeout(3)
        client.connect(str(path))
        message = json.dumps(request).encode() if isinstance(request, dict) else request
        ancillary = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", fds))] if fds else []
        client.sendmsg([message], ancillary)
        return json.loads(client.recv(65536))


def receive_lease(path, packet, descriptors=()):
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as client:
        client.settimeout(3)
        client.connect(str(path))
        ancillary = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", descriptors))] if descriptors else []
        client.sendmsg([json.dumps(packet).encode()], ancillary)
        body, ancillary, flags, _ = client.recvmsg(
            65536, socket.CMSG_SPACE(array.array("i").itemsize * 64), socket.MSG_CMSG_CLOEXEC)
    fds = array.array("i")
    for _, _, contents in ancillary:
        fds.frombytes(contents)
    return json.loads(body), fds, flags


def request(method, payload=None, **scope):
    return {"protocol": PROTOCOL, "request_id": "test-request", "method": method, "payload": payload, **scope}


def fence(instance, epoch=0):
    return {"instance_id": instance, "incarnation_id": f"{instance}-exec" if epoch else None, "execution_epoch": epoch}


def operation(bundle, identifier, target):
    return {"bundle_digest": bundle, "route_id": "deep", "expected": target,
            "operation_id": identifier, "request_digest": digest(identifier.encode())}


class WorkerResource(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.path = self.root / "worker.sock"
        self.state = self.root / "state"
        self.bundle_a = digest(b"bundle-a")
        self.bundle_b = digest(b"bundle-b")
        self.start()
        binary = digest(Path(sys.executable).read_bytes())
        for bundle in (self.bundle_a, self.bundle_b):
            self.call("RegisterBundle", {"executable_sha256": binary}, bundle_digest=bundle)

    def start(self, env=None):
        self.process = subprocess.Popen(
            [BINARY, "serve", "--socket", self.path, "--state-dir", self.state],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env,
        )
        self.addCleanup(self.stop, self.process)
        for _ in range(100):
            if self.process.poll() is not None:
                self.fail(f"daemon exited with status {self.process.returncode}")
            try:
                rpc(self.path, request("Health"))
                return
            except (ConnectionError, FileNotFoundError):
                time.sleep(0.02)
        self.fail("daemon never listened")

    @staticmethod
    def stop(process):
        if process.poll() is None:
            process.terminate()
        process.communicate(timeout=5)

    def call(self, method, payload=None, *, error=None, **scope):
        response = rpc(self.path, request(method, payload, **scope))
        self.assertEqual(response["protocol"], PROTOCOL)
        if error:
            self.assertEqual(response.get("error", {}).get("code"), error, response)
            return
        self.assertIn("result", response, response)
        return response["result"]

    def test_memory_options_partial_updates_and_restart(self):
        before = self.call("GetMemoryOptions", {})
        self.assertEqual(set(before), {
            "hugepage_2mb_enabled", "trusted_ksm_enabled", "thp_available",
            "kernel_cow_pmd_supported", "ksm_available", "ksm_active",
            "pages_sharing", "ksm_status",
        })
        for field in ("hugepage_2mb_enabled", "trusted_ksm_enabled"):
            self.assertIs(before[field], False)
        self.call("SetMemoryOptions", {"hugepage_2mb": True, "trusted_ksm": True})
        self.call("SetMemoryOptions", {"hugepage_2mb": False, "trusted_ksm": 0},
                  error="E_INVALID_REQUEST")
        self.call("SetMemoryOptions", {"unknown": True}, error="E_INVALID_REQUEST")
        self.stop(self.process)
        self.start()
        after = self.call("SetMemoryOptions", {"hugepage_2mb": None})
        self.assertIs(after["trusted_ksm_enabled"], True)
        self.assertIs(after["hugepage_2mb_enabled"], True)
        paused = self.call("SetMemoryOptions", {"trusted_ksm": False})
        self.assertIs(paused["hugepage_2mb_enabled"], True)
        self.assertIs(paused["trusted_ksm_enabled"], False)
        self.assertEqual(paused["ksm_status"], "disabled")
        for method in ("Health", "QueryWorkerBudget"):
            report = self.call(method)
            for field in ("hugepage_2mb_enabled", "trusted_ksm_enabled", "thp_available",
                          "kernel_cow_pmd_supported", "ksm_available"):
                self.assertIs(report[field], paused[field])

    def test_memory_deployment_flags_yield_to_individual_overrides(self):
        self.stop(self.process)
        self.start(env={**os.environ, "SMOLVM_WORKER_HUGEPAGE_2MB": "true",
                        "SMOLVM_WORKER_KSM_TRUSTED": "1"})
        deployed = self.call("GetMemoryOptions")
        self.assertIs(deployed["hugepage_2mb_enabled"], True)
        self.assertIs(deployed["trusted_ksm_enabled"], True)
        self.call("SetMemoryOptions", {"trusted_ksm": False})
        self.stop(self.process)
        self.start(env={**os.environ, "SMOLVM_WORKER_HUGEPAGE_2MB": "0",
                        "SMOLVM_WORKER_KSM_TRUSTED": "true"})
        persisted = self.call("GetMemoryOptions")
        self.assertIs(persisted["hugepage_2mb_enabled"], False)
        self.assertIs(persisted["trusted_ksm_enabled"], False)

    def test_bulk_closures_keep_control_responsive_and_replay_exactly(self):
        executable = "1" * 64
        bundle_manifest = {
            "schema": "RuntimeBundle/1", "platform": "linux-x86_64",
            "artifacts": [{"path": "smolvm-bin", "sha256": executable}],
            "contracts": {"state_reader_id": "reader:fixture", "worker_resource": 1,
                          "capture_control": 1, "statepoint": 1, "guest_identity": 1,
                          "block_attachment": 1, "network_attachment": 1},
        }
        def encode(value):
            return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
        bundle = digest(encode(bundle_manifest))
        bundle_manifest["bundle_digest"] = bundle
        self.call("RegisterBundle", {"executable_sha256": "sha256:" + executable}, bundle_digest=bundle)
        scope = {"route_id": "deep", "bundle_digest": bundle}
        closure = self.root / "closure"
        capacity = 64 << 20
        generations = ["bulk-root", "bulk-attached"]
        blocks, digests, members = {}, {}, {}
        tail = bytes(1 << 20)
        for index, identifier in enumerate(generations, 1):
            member = f"blocks/{identifier}/data"
            path = closure / member
            path.parent.mkdir(parents=True)
            head = bytes([index]) + tail[1:]
            hasher = hashlib.sha256(head)
            for _ in range(63):
                hasher.update(tail)
            with path.open("wb") as output:
                output.write(head[:1])
                output.truncate(capacity)
            members[member] = capacity
            digests[identifier] = "sha256:" + hasher.hexdigest()
            blocks[identifier] = {
                "resource_id": identifier, "capacity_bytes": capacity, "volume_id": f"vol-{identifier}",
                "backing_id": None, "content_sha256": None, "sealed": True,
            }
        native = encode({"schema": "NativeBackupClosure/1", "backup_id": "bulk-source",
                         "bundle_digest": bundle, "state_reader_id": "reader:fixture", "captures": [],
                         "generations": generations, "blocks": blocks, "block_digests": digests,
                         "members": members})
        (closure / "closure.json").write_bytes(native)
        identity = {"closure_digest": digest(b"verified outer fixture"), "worker_manifest_digest": digest(native)}

        def query(identifier, kind):
            suffix = hashlib.sha256(f"{identifier}\0{kind}\0{0}".encode()).hexdigest()[:32]
            return self.call("QueryOperation", operation_id=f"{kind}-{suffix}", **scope)

        def send(method, payload, directory=None):
            client = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            self.addCleanup(client.close)
            client.settimeout(60)
            client.connect(str(self.path))
            packet = request(method, payload, **scope)
            ancillary = []
            if directory is not None:
                packet["fd_table"] = [{"index": 0, "resource_id": payload["import_id"],
                                       "role": "closure_directory"}]
                ancillary = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [directory]))]
            client.sendmsg([encode(packet)], ancillary)
            return client

        def check_control(identifier, kind):
            started = time.monotonic()
            self.assertEqual(query(identifier, kind)["phase"], "NEW")
            self.assertEqual(self.call("Health")["state"], "ready")
            self.assertIsInstance(self.call("QueryWorkerBudget"), dict)
            self.assertLess(time.monotonic() - started, 2)

        directory = os.open(closure, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, directory)
        payload = {**identity, "import_id": "bulk-cancelled", "state_reader_id": "reader:fixture",
                   "generation_ids": generations, "bundle_manifest": bundle_manifest}
        cancelled = send("ImportImmutableClosure", payload, directory)
        check_control(payload["import_id"], "disk_closure_import")
        self.assertEqual(self.call("ReleaseImmutableClosure", {**identity, "import_id": payload["import_id"]},
                                   **scope)["phase"], "released")
        self.assertIn("error", json.loads(cancelled.recv(65536)))
        self.assertEqual(query(payload["import_id"], "disk_closure_import")["phase"], "ABORTED")
        self.call("QueryResource", {"resource_id": generations[0]}, error="E_NOT_FOUND", **scope)

        payload["import_id"] = "bulk-committed"
        with send("ImportImmutableClosure", payload, directory):
            check_control(payload["import_id"], "disk_closure_import")
        deadline = time.monotonic() + 60
        while query(payload["import_id"], "disk_closure_import")["phase"] != "COMPLETED":
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.05)
        with send("ImportImmutableClosure", payload, directory) as replay:
            receipt = json.loads(replay.recv(65536))["result"]
            self.assertEqual(receipt["generation_ids"], generations)
            self.assertEqual(receipt["phase"], "imported")

        selection = {"backup_id": "bulk-backup", "state_reader_id": "reader:fixture",
                     "capture_ids": [], "generation_ids": generations, "bundle_manifest": bundle_manifest,
                     "require_member_digests": True}
        with send("PrepareBackupClosure", selection) as backup:
            check_control(selection["backup_id"], "backup_closure_prepare")
            self.assertEqual(self.call("ReleaseImmutableClosure", {**identity, "import_id": payload["import_id"]},
                                       **scope)["phase"], "released")
            self.call("MarkResourceForGC", {"resource_id": generations[0], "expected_revision": 1},
                      error="E_RESOURCE_PINNED")
            self.stop(self.process)
            self.assertEqual(backup.recv(65536), b"")
        self.start()
        session = {"broker_session_id": self.call("Health")["broker_session_id"]}
        self.assertEqual(self.call("CompleteRecovery", session)["state"], "ready")
        self.assertEqual(query(selection["backup_id"], "backup_closure_prepare")["phase"], "NEW")
        self.call("MarkResourceForGC", {"resource_id": generations[0], "expected_revision": 1},
                  error="E_RESOURCE_PINNED")
        with send("PrepareBackupClosure", selection) as backup:
            raw, ancillary, flags, _ = backup.recvmsg(65536, socket.CMSG_SPACE(4), socket.MSG_CMSG_CLOEXEC)
        received = array.array("i")
        for level, kind, value in ancillary:
            self.assertEqual((level, kind), (socket.SOL_SOCKET, socket.SCM_RIGHTS))
            received.frombytes(value)
        self.assertEqual(flags & socket.MSG_CTRUNC, 0)
        self.assertEqual(len(received), 1)
        with os.fdopen(received[0], "rb") as manifest:
            raw_manifest = manifest.read()
        self.assertEqual(json.loads(raw)["result"]["manifest_digest"], digest(raw_manifest))
        self.assertEqual(json.loads(json.loads(raw_manifest)["closure"])["block_digests"], digests)
        self.assertEqual(query(selection["backup_id"], "backup_closure_prepare")["phase"], "COMPLETED")
        self.assertEqual(self.call("ReleaseBackupClosure", {"backup_id": selection["backup_id"]},
                                   **scope)["phase"], "released")

    def test_replacement_policy_initializes_once_at_the_machine_revision(self):
        target = fence("replacement")
        policy = {"keep_running": True, "auto_hibernate": False}

        def apply(key, prior, desired, *, replacement=False, error=None):
            payload = {"expected_applied_revision": prior, "new_revision": desired, "effective_policy": policy}
            if replacement:
                payload["initialize_replacement"] = True
            return self.call("ApplyLifecyclePolicy", payload, error=error, **operation(self.bundle_a, key, target))

        apply("ordinary-skip", 0, 7, error="E_STALE_REVISION")
        installed = apply("initialize", 0, 7, replacement=True)
        self.assertEqual((installed["instance_id"], installed["applied_revision"]), ("replacement", 7))
        self.assertTrue(installed["effective_policy"]["keep_running"])
        self.assertFalse(installed["effective_policy"]["auto_hibernate"])
        self.assertEqual(apply("initialize", 0, 7, replacement=True), installed)
        apply("initialize-again", 7, 12, replacement=True, error="E_STALE_REVISION")
        apply("ordinary-skip-later", 7, 9, error="E_STALE_REVISION")
        self.assertEqual(apply("ordinary-next", 7, 8)["applied_revision"], 8)

    def test_private_network_reservation_is_scoped_and_unpublished(self):
        for network_id in ("home", "alternate"):
            self.call("RegisterPrivateNetwork", {
                "network_id": network_id, "route_domain_id": f"router-{network_id}",
                "cidr": "10.20.0.0/30",
            })
        a = operation(self.bundle_a, "net-a", fence("a"))
        b = operation(self.bundle_a, "net-b", fence("b"))
        for scope in (a, b):
            self.call("BeginOperation", {"kind": "network_reservation"}, **scope)
        native = {"attachment_id": "a-net", "network_id": "home", "device_id": "net0", "mode": "native"}
        receipt = self.call("ReserveNetworkAttachment", native, **a)
        self.assertEqual(receipt["state"], "reserved")
        self.assertEqual(receipt["guest_ipv4"], "10.20.0.2")
        self.assertEqual(receipt, self.call("ReserveNetworkAttachment", native, **a))
        self.call("QueryNetworkReservation", {"attachment_id": "a-net"}, error="E_NOT_FOUND", **b)
        fixed = {"attachment_id": "b-net", "network_id": "home", "device_id": "net0",
                 "mode": "fixed_internal", "guest_ipv4": "192.168.4.2"}
        self.call("ReserveNetworkAttachment", fixed, error="E_RESOURCE_EXHAUSTED", **b)
        other = self.call("ReserveNetworkAttachment", {**fixed, "network_id": "alternate"}, **b)
        self.assertEqual(other["private_ipv4"], receipt["private_ipv4"])
        self.assertNotEqual(other["route_domain_id"], receipt["route_domain_id"])
        self.assertEqual(other["guest_ipv4"], "192.168.4.2")
        release = {"attachment_id": "a-net", "expected_revision": receipt["revision"]}
        released = self.call("ReleaseNetworkReservation", release, **a)
        self.assertEqual(released["state"], "released")
        self.assertEqual(released, self.call("ReleaseNetworkReservation", release, **a))

    @unittest.skipUnless(os.geteuid() == 0 and os.path.exists("/dev/net/tun"),
                         "requires a privileged Worker inside an isolated network namespace")
    def test_private_tap_offer_matches_the_measured_execution_epoch(self):
        self.exercise_tap_offer(restart=False)

    @unittest.skipUnless(os.geteuid() == 0 and os.path.exists("/dev/net/tun"),
                         "requires a privileged Worker inside an isolated network namespace")
    def test_network_restart_holds_unknown_tap_ownership(self):
        self.exercise_tap_offer(restart=True)

    def exercise_tap_offer(self, restart):
        code = """
import array, fcntl, json, socket, struct, sys
held = []
for line in sys.stdin:
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as client:
        client.connect(sys.argv[1])
        client.send(line.encode())
        body, control, _, _ = client.recvmsg(65536, socket.CMSG_SPACE(16), socket.MSG_CMSG_CLOEXEC)
    response = json.loads(body)
    fds = array.array("i")
    for _, _, data in control:
        fds.frombytes(data)
    response["received_fds"] = len(fds)
    if fds:
        held.extend(fds)
        response["vnet_header"] = struct.unpack("i", fcntl.ioctl(fds[0], 0x800454d7, bytes(4)))[0]
    print(json.dumps(response), flush=True)
"""
        peer = subprocess.Popen([sys.executable, "-u", "-c", code, self.path],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.addCleanup(self.stop, peer)

        def exchange(method, data, scope):
            peer.stdin.write(json.dumps(request(method, data, **scope)) + "\n")
            peer.stdin.flush()
            return json.loads(peer.stdout.readline())

        self.call("RegisterPrivateNetwork", {
            "network_id": "private", "route_domain_id": "router", "cidr": "10.22.0.0/30",
        })
        start = operation(self.bundle_a, "worker-tap-launch", fence("isolated-vmm"))
        self.call("BeginOperation", {"kind": "launch"}, **start)
        self.call("ReserveNetworkAttachment", {
            "attachment_id": "endpoint", "network_id": "private", "device_id": "net0", "mode": "native",
        }, **start)
        payload = {"attachment_id": "endpoint"}
        port = self.call("PrepareNetworkAttachment", payload, **start)
        self.assertEqual(port["state"], "quarantined")
        self.assertEqual(port["gate"], "closed")
        self.assertEqual(port, self.call("PrepareNetworkAttachment", payload, **start))
        self.call("ReleaseNetworkReservation", {**payload, "expected_revision": 1}, **start,
                  error="E_FENCE_UNPROVEN")
        active = {**start, "expected": fence("isolated-vmm", 1)}
        permit = self.call("IssueLaunchPermit", {"pid": peer.pid, "uid": os.getuid()}, **active)
        registration = exchange("RegisterExecution", {"launch_permit": permit["launch_permit"]}, active)
        self.assertIn("result", registration)
        self.call("AcquireNetworkAttachment", payload, **active, error="E_PERMISSION_DENIED")
        stale = {**active, "expected": fence("isolated-vmm", 2)}
        revoked = exchange("AcquireNetworkAttachment", payload, stale)
        self.assertEqual(revoked["error"]["code"], "E_STALE_EXECUTION")
        self.assertEqual(revoked["received_fds"], 0)
        offer = exchange("AcquireNetworkAttachment", payload, active)
        self.assertEqual(offer["received_fds"], 1)
        self.assertEqual(offer["vnet_header"], 12)
        lease = offer["result"]
        self.assertEqual(lease["state"], "offered")
        self.assertEqual(lease["execution_epoch"], 1)
        ack = {**payload, "lease_id": lease["lease_id"], "expected_revision": lease["revision"]}
        attached = exchange("AckNetworkAttachment", ack, active)
        self.assertEqual(attached["result"]["state"], "attached")
        self.assertEqual(attached["result"]["gate"], "closed")
        self.assertEqual(attached["received_fds"], 0)
        if restart:
            self.stop(self.process)
            self.start()
            prior = self.call("QueryNetworkAttachment", payload, **start)
            self.assertEqual(prior["lease_id"], lease["lease_id"])
            self.assertEqual(prior["state"], "unknown")
            self.assertEqual(prior["gate"], "unknown")
            self.call("FenceNetworkAttachment", payload, **start, error="E_FENCE_UNPROVEN")
            self.call("ReleaseNetworkReservation", {**payload, "expected_revision": 1}, **start,
                      error="E_FENCE_UNPROVEN")
            self.assertEqual(exchange("AcquireNetworkAttachment", payload, active)["received_fds"], 0)
            return
        self.assertTrue(self.call("FenceNetworkAttachment", payload, **start)["fenced"])
        released = self.call("ReleaseNetworkReservation", {**payload, "expected_revision": 1}, **start)
        self.assertEqual(released["state"], "released")
        self.assertEqual(exchange("AcquireNetworkAttachment", payload, active)["received_fds"], 0)

    def process_peer(self):
        code = (
            "import json, socket, sys\n"
            "for line in sys.stdin:\n"
            "  with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as client:\n"
            "    client.connect(sys.argv[1])\n"
            "    client.send(line.encode())\n"
            "    print(client.recv(65536).decode(), flush=True)\n"
        )
        process = subprocess.Popen(
            [sys.executable, "-u", "-c", code, self.path],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
        )
        self.addCleanup(self.stop, process)
        return process

    def peer_call(self, process, method, data=None, **scope):
        process.stdin.write(json.dumps(request(method, data, **scope)) + "\n")
        process.stdin.flush()
        response = json.loads(process.stdout.readline())
        self.assertIn("result", response, response)
        return response["result"]

    def finish(self, scope, abort=False):
        return self.call("FinishOperation", {"abort": abort, "expected_revision": 1}, **scope)

    def launch(self, bundle, node):
        process = self.process_peer()
        launch = operation(bundle, f"launch-{node}", fence(node))
        self.call("BeginOperation", {"kind": "launch"}, **launch)
        launch["expected"] = fence(node, 1)
        permit = self.call("IssueLaunchPermit", {"pid": process.pid, "uid": os.getuid()}, **launch)
        token = {"launch_permit": permit["launch_permit"]}
        self.call("RegisterExecution", token, error="E_LAUNCH_PERMIT", **launch)
        result = self.peer_call(process, "RegisterExecution", token, **launch)
        self.assertEqual(result, self.peer_call(process, "RegisterExecution", token, **launch))
        self.assertEqual(result["execution"]["pid"], process.pid)
        self.assertEqual(result["network_state"], "closed")
        self.finish(launch)
        return process, launch

    def test_operation_replay_graph_and_gc(self):
        scope = operation(self.bundle_a, "catalog", fence("machine"))
        first = self.call("BeginOperation", {"kind": "catalog"}, **scope)
        self.assertEqual(first, self.call("BeginOperation", {"kind": "catalog"}, **scope))
        self.assertEqual(first, self.call("QueryOperation", operation_id="catalog", route_id="deep",
                                          bundle_digest=self.bundle_a))
        self.call("QueryOperation", operation_id="catalog", route_id="deep", bundle_digest=self.bundle_b,
                  error="E_NOT_FOUND")
        self.call("QueryOperation", operation_id="catalog", route_id="official", bundle_digest=self.bundle_a,
                  error="E_NOT_FOUND")
        conflict = {**scope, "request_digest": digest(b"other request")}
        self.call("BeginOperation", {"kind": "catalog"}, error="E_IDEMPOTENCY_CONFLICT", **conflict)
        self.call("BeginOperation", {"kind": "launch"}, error="E_IDEMPOTENCY_CONFLICT", **scope)

        for resource in ("root", "backing"):
            self.call("RegisterResource", {"resource_id": resource, "durability": "durable",
                                           "descriptor": {"name": resource}}, **scope)
        edge = {"owner_resource_id": "root", "child_resource_id": "backing", "role": "backing"}
        self.call("AddResourceEdge", edge, **scope)
        self.call("AddResourceEdge", {**edge, "owner_resource_id": "backing", "child_resource_id": "root"},
                  error="E_RESOURCE_CYCLE", **scope)
        owner = {"owner_kind": "checkpoint", "owner_id": "checkpoint-A"}
        root = {**owner, "resource_id": "root", "expected_revision": 0}
        self.call("AddOwnerRef", root, **scope)
        self.assertEqual([r["resource_id"] for r in self.call("QueryOwnerClosure", owner)["resources"]],
                         ["backing", "root"])
        self.finish(scope)
        for resource in ("root", "backing"):
            self.call("MarkResourceForGC", {"resource_id": resource, "expected_revision": 1},
                      error="E_RESOURCE_PINNED")

        drop = operation(self.bundle_a, "drop", fence("machine"))
        self.call("BeginOperation", {"kind": "catalog"}, **drop)
        dropped = self.call("DropOwnerRef", {**root, "expected_revision": 1}, **drop)
        self.assertEqual(dropped, self.call("DropOwnerRef", {**root, "expected_revision": 1}, **drop))
        self.finish(drop)
        for resource in ("root", "backing"):
            self.call("MarkResourceForGC", {"resource_id": resource, "expected_revision": 1})
            result = self.call("CollectResource", {"resource_id": resource, "expected_revision": 2})
            self.assertEqual(result["state"], "deleted")

    def test_alias_exclusion_and_recovery(self):
        process_a, launch_a = self.launch(self.bundle_a, "first")
        process_b, launch_b = self.launch(self.bundle_b, "second")
        self.call("FinalizeExecutionExit", error="E_FENCE_UNPROVEN", **launch_a)

        scope = operation(self.bundle_a, "volumes", fence("volumes"))
        self.call("BeginOperation", {"kind": "catalog"}, **scope)
        for head in ("head-a", "head-b", "unique"):
            (self.state / "objects" / head).mkdir()
        backing = self.state / "objects/head-a/data"
        backing.write_bytes(b"backing test")
        os.link(backing, self.state / "objects/head-b/data")
        (self.state / "objects/unique/data").write_bytes(b"second backing")
        heads = [{"volume_id": volume, "head_resource_id": head}
                 for volume, head in (("volume-a", "head-a"), ("volume-b", "head-b"), ("unique", "unique"))]
        for head in heads:
            self.call("RegisterVolumeHead", head, **scope)
        self.finish(scope)

        first = operation(self.bundle_a, "reserve-a", fence("first", 1))
        second = operation(self.bundle_b, "reserve-b", fence("second", 1))
        for scope in (first, second):
            self.call("BeginOperation", {"kind": "writer_reservation"}, **scope)
        with backing.open("r+b") as external:
            fcntl.lockf(external, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.call("ReserveWriterSet", {"heads": [heads[0]]}, error="E_VOLUME_WRITER_CONFLICT", **first)
            fcntl.lockf(external, fcntl.LOCK_UN)
        pending = self.call("ReserveWriterSet", {"heads": [heads[0]]}, **first)
        self.assertEqual(pending["state"], "reserved")
        self.assertFalse(pending["writer_authority"])
        with (self.state / "objects/head-b/data").open("r+b") as external:
            with self.assertRaises(OSError) as blocked:
                fcntl.lockf(external, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.assertIn(blocked.exception.errno, (errno.EACCES, errno.EAGAIN))
        self.assertEqual(pending, self.call("ReserveWriterSet", {"heads": [heads[0]]}, **first))
        self.call("ReserveWriterSet", {"heads": [heads[0]]}, error="E_VOLUME_WRITER_CONFLICT", **second)
        self.call("ReserveWriterSet", {"heads": [heads[2], heads[1]]}, error="E_VOLUME_WRITER_CONFLICT", **second)
        self.assertEqual(self.call("QueryWriterSet", operation_id="reserve-b")["state"], "absent")
        self.call("AcquireWriterSet", {"grant_id": "unauthorized", "expected_revision": 1},
                  error="E_PERMISSION_DENIED", **second)

        self.stop(self.process)
        self.start()
        health = self.call("Health")
        self.assertEqual(health["state"], "recovering")
        self.assertEqual(self.call("QueryWriterSet", operation_id="reserve-a")["state"], "unknown")
        with backing.open("r+b") as external:
            fcntl.lockf(external, fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.call("ReserveWriterSet", {"heads": [heads[2]]}, error="E_RECOVERING", **second)
        self.call("MarkResourceForGC", {"resource_id": "absent", "expected_revision": 1}, error="E_RECOVERING")
        session = {"broker_session_id": health["broker_session_id"]}
        self.call("CompleteRecovery", session, error="E_RECOVERING")
        self.peer_call(process_a, "ReconcileExecution", **launch_a)
        self.peer_call(process_b, "ReconcileExecution", **launch_b)
        released = self.call("ReleaseWriterReservation", {"expected_revision": 1}, **first)
        self.assertEqual(released["state"], "released")
        self.assertEqual(released, self.call("ReserveWriterSet", {"heads": [heads[0]]}, **first))
        self.finish(first)
        self.finish(second, abort=True)
        self.assertEqual(self.call("CompleteRecovery", session)["state"], "ready")

        followup = operation(self.bundle_b, "reserve-after-recovery", fence("second", 1))
        self.call("BeginOperation", {"kind": "writer_reservation"}, **followup)
        self.assertEqual(self.call("ReserveWriterSet", {"heads": [heads[1], heads[2]]}, **followup)["state"], "reserved")
        self.call("ReleaseWriterReservation", {"expected_revision": 1}, **followup)
        self.finish(followup)
        self.stop(process_b)
        self.assertEqual(self.call("FinalizeExecutionExit", **launch_b)["phase"], "exited")

    def test_packet_bounds_protocol_and_descriptor_rejection(self):
        self.assertEqual(rpc(self.path, b"x" * 65537)["error"]["code"], "E_PACKET_TRUNCATED")
        wrong = {**request("Health"), "protocol": "WorkerResource/2"}
        self.assertEqual(rpc(self.path, wrong)["error"]["code"], "E_PROTOCOL_UNSUPPORTED")
        with open(self.root / "descriptor", "w") as file:
            self.assertEqual(rpc(self.path, request("Health"), [file.fileno()])["error"]["code"],
                             "E_CAPABILITY_UNSUPPORTED")
            self.assertEqual(rpc(self.path, request("Health"), [file.fileno()] * 65)["error"]["code"],
                             "E_PACKET_TRUNCATED")
        self.assertEqual(self.call("Health")["state"], "ready")

    def historical_ram(self, scope, transfer, resource, backings):
        # Model committed data written by the old Worker before restarting on the new one.
        page = os.sysconf("SC_PAGE_SIZE")
        descriptor = {"backing_sizes": dict.fromkeys(backings, page), "regions": [{
            "gpa": 0, "length": page * len(backings),
            "extents": [{"offset": n * page, "length": page, "backing_id": key, "backing_offset": 0}
                        for n, key in enumerate(backings)],
        }]}
        encoded = json.dumps(descriptor, sort_keys=True, separators=(",", ":"))
        checksum = digest(encoded.encode())
        identities = []
        for key, fd in backings.items():
            data = os.fstat(fd)
            identities.append((key, data.st_dev, data.st_ino, data.st_size))
        owner = scope["operation_id"]
        self.stop(self.process)
        with sqlite3.connect(self.state / "catalog.sqlite") as db:
            db.execute("INSERT INTO resources VALUES(?,'descriptor','available','volatile',1,?,?,?,1)",
                       (resource, encoded, checksum, owner))
            db.execute("INSERT INTO fd_transfers VALUES(?,?,?,?,?,?,'committed')",
                       (transfer, resource, owner, scope["expected"]["incarnation_id"], encoded, checksum))
            db.execute("INSERT INTO fd_transfer_batches VALUES(?,0,?)",
                       (transfer, json.dumps(identities, separators=(",", ":"))))
            db.execute("INSERT INTO root_refs VALUES('operation',?,?,'active',1,?)", (owner, resource, owner))
        self.start()

    def test_retired_generation_methods_are_rejected_without_descriptors(self):
        scope = operation(self.bundle_a, "retired-generation", fence("escrow"))
        fd = os.memfd_create("retired-ram", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
        self.addCleanup(os.close, fd)
        os.ftruncate(fd, os.sysconf("SC_PAGE_SIZE"))
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK)
        begin = {"transfer_id": "retired", "resource_id": "retired-ram", "descriptor_digest": digest(b"{}"),
                 "descriptor": {}}
        batch = request("RegisterGenerationBatch", {"transfer_id": "retired", "batch_index": 0},
                        fd_table=[{"index": 0, "resource_id": "base", "role": "immutable_backing"}], **scope)
        for packet, descriptors in [
            (request("RegisterGenerationBegin", begin, **scope), []),
            (batch, [fd]),
            (request("RegisterGenerationCommit", {"transfer_id": "retired"}, **scope), []),
        ]:
            response, received, flags = receive_lease(self.path, packet, descriptors)
            for leaked in received:
                os.close(leaked)
            self.assertEqual(flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC), 0)
            self.assertFalse(received or response.get("fd_table"), response)
            self.assertEqual(response.get("error", {}).get("code"), "E_CAPABILITY_UNSUPPORTED", response)
        self.call("QueryResource", {"resource_id": "retired-ram"}, error="E_NOT_FOUND")
        self.assertEqual(self.call("Health")["state"], "ready")

    def test_committed_generation_and_readonly_lease(self):
        launch = operation(self.bundle_a, "launch-escrow", fence("escrow"))
        self.call("BeginOperation", {"kind": "launch"}, **launch)
        launch["expected"] = fence("escrow", 1)
        permit = self.call("IssueLaunchPermit", {"pid": os.getpid(), "uid": os.getuid()}, **launch)
        self.call("RegisterExecution", {"launch_permit": permit["launch_permit"]}, **launch)
        self.finish(launch)

        scope = operation(self.bundle_a, "generation-op", fence("escrow", 1))
        self.call("BeginOperation", {"kind": "generation"}, **scope)
        page = os.sysconf("SC_PAGE_SIZE")
        transfer = {"transfer_id": "transfer"}
        seals = fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK
        backings = {}
        for name in ("a", "b"):
            fd = os.memfd_create(f"ram-{name}", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
            backing = os.fdopen(fd, "wb")
            self.addCleanup(backing.close)
            os.ftruncate(fd, page)
            os.pwrite(fd, name.encode(), 0)
            fcntl.fcntl(fd, fcntl.F_ADD_SEALS, seals)
            backings[f"ram-{name}"] = fd
        self.historical_ram(scope, transfer["transfer_id"], "generation", backings)
        self.call("ReconcileExecution", **launch)
        table = [{"index": i, "resource_id": name, "role": "immutable_backing"} for i, name in enumerate(backings)]
        packet = request("ReconcileExecutionExports", transfer, fd_table=table, **scope)
        self.assertEqual(rpc(self.path, packet, list(backings.values()))["result"]["state"], "committed")
        self.assertEqual(self.call("QueryResource", {"resource_id": "generation"})["fd_state"], "committed")
        self.call("DropOwnerRef", {"owner_kind": "operation", "owner_id": "generation-op",
                                   "resource_id": "generation", "expected_revision": 1}, **scope)
        self.finish(scope)
        session = {"broker_session_id": self.call("Health")["broker_session_id"]}
        self.assertEqual(self.call("CompleteRecovery", session)["state"], "ready")

        lease_scope = operation(self.bundle_a, "lease-op", fence("escrow", 1))
        self.call("BeginOperation", {"kind": "resource_lease"}, **lease_scope)
        lease = {"lease_id": "lease", "resource_id": "generation", "access": "ro"}
        self.call("AcquireResourceLease", {**lease, "access": "rw"}, error="E_CAPABILITY_UNSUPPORTED", **lease_scope)
        response, held, flags = receive_lease(self.path, request("AcquireResourceLease", lease, **lease_scope))
        holds = [os.fdopen(fd, "rb") for fd in held]
        for backing in holds:
            self.addCleanup(backing.close)
        self.assertEqual(response["result"]["total"], 2, response)
        self.assertEqual([entry["resource_id"] for entry in response["fd_table"]], ["ram-a", "ram-b"])
        self.assertEqual(flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC), 0)
        for key, byte in zip(held, (b"a", b"b"), strict=True):
            self.assertEqual(os.pread(key, 1, 0), byte)
            self.assertEqual(fcntl.fcntl(key, fcntl.F_GETFL) & os.O_ACCMODE, os.O_RDONLY)
            self.assertEqual(fcntl.fcntl(key, fcntl.F_GETFD) & fcntl.FD_CLOEXEC, fcntl.FD_CLOEXEC)
        self.assertEqual(self.call("AckAttached", {"lease_id": "lease", "expected_revision": 1},
                                   **lease_scope)["state"], "attached")
        self.finish(lease_scope)
        generation = self.call("QueryResource", {"resource_id": "generation"})
        self.call("MarkResourceForGC", {"resource_id": "generation", "expected_revision": generation["revision"]},
                  error="E_RESOURCE_PINNED")

        self.stop(self.process)
        self.start()
        self.assertEqual(self.call("QueryResource", {"resource_id": "generation"})["state"], "missing")
        self.call("ReconcileExecution", **launch)
        session = {"broker_session_id": self.call("Health")["broker_session_id"]}
        self.call("CompleteRecovery", session, error="E_RECOVERING")
        update = {"lease_id": "lease", "expected_revision": 3}
        first, second = (request(
            "ReconcileExecutionExports", update,
            fd_table=[{"index": 0, "resource_id": f"ram-{name}", "role": "immutable_backing"}],
            **lease_scope,
        ) for name in ("a", "b"))
        self.assertEqual(rpc(self.path, first, [held[1]])["error"]["code"], "E_FENCE_UNPROVEN")
        self.assertEqual(rpc(self.path, first, [held[0]])["result"]["received"], 1)
        self.assertEqual(self.call("QueryResource", {"resource_id": "generation"})["state"], "missing")
        self.call("CompleteRecovery", session, error="E_RECOVERING")
        receipt = rpc(self.path, second, [held[1]])["result"]
        self.assertEqual(receipt["lease"]["state"], "attached")
        self.assertEqual(receipt["received"], 2)
        self.assertEqual(rpc(self.path, second, [held[1]])["result"], receipt)
        self.assertEqual(self.call("QueryResource", {"resource_id": "generation"})["state"], "available")
        self.assertEqual(self.call("CompleteRecovery", session)["state"], "ready")

        self.stop(self.process)
        self.start()
        self.call("ReconcileExecution", **launch)
        session = {"broker_session_id": self.call("Health")["broker_session_id"]}
        self.call("CompleteRecovery", session, error="E_RECOVERING")
        for backing in holds:
            backing.close()
        self.call("ReleaseResourceLease", {"lease_id": "lease", "expected_revision": 5}, **lease_scope)
        self.assertEqual(self.call("QueryResource", {"resource_id": "generation"})["state"], "lost")
        self.assertEqual(self.call("CompleteRecovery", session)["state"], "ready")

    def test_generation_publisher_recovers_while_operation_pin_is_held(self):
        launch = operation(self.bundle_a, "launch-publisher", fence("publisher"))
        self.call("BeginOperation", {"kind": "launch"}, **launch)
        launch["expected"] = fence("publisher", 1)
        permit = self.call("IssueLaunchPermit", {"pid": os.getpid(), "uid": os.getuid()}, **launch)
        self.call("RegisterExecution", {"launch_permit": permit["launch_permit"]}, **launch)
        self.finish(launch)
        scope = operation(self.bundle_a, "publisher-op", fence("publisher", 1))
        self.call("BeginOperation", {"kind": "generation"}, **scope)
        page = os.sysconf("SC_PAGE_SIZE")
        transfer = {"transfer_id": "publisher-transfer"}
        resource = {"resource_id": "publisher-generation"}
        table = [{"index": 0, "resource_id": "base", "role": "immutable_backing"}]
        fd = os.memfd_create("publisher-ram", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
        with os.fdopen(fd, "wb"):
            os.ftruncate(fd, page)
            fcntl.fcntl(fd, fcntl.F_ADD_SEALS, fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK)
            self.historical_ram(scope, transfer["transfer_id"], resource["resource_id"], {"base": fd})
            self.assertEqual(self.call("QueryResource", resource)["state"], "missing")
            reconcile = request("ReconcileExecutionExports", transfer, fd_table=table, **scope)
            self.assertEqual(rpc(self.path, reconcile, [fd])["error"]["code"], "E_PERMISSION_DENIED")
            self.call("ReconcileExecution", **launch)
            foreign = {**scope, "bundle_digest": self.bundle_b}
            wrong_scope = request("ReconcileExecutionExports", transfer, fd_table=table, **foreign)
            self.assertEqual(rpc(self.path, wrong_scope, [fd])["error"]["code"], "E_STALE_EXECUTION")
            receipt = rpc(self.path, reconcile, [fd])
            self.assertEqual(receipt["result"]["state"], "committed")
            self.assertEqual(rpc(self.path, reconcile, [fd]), receipt)
            self.assertEqual(self.call("QueryResource", resource)["state"], "available")

            self.stop(self.process)
            self.start()
            self.assertEqual(self.call("QueryResource", resource)["state"], "missing")
            self.call("ReconcileExecution", **launch)
            self.call("DropOwnerRef", {**resource, "owner_kind": "operation",
                      "owner_id": "publisher-op", "expected_revision": 1}, **scope)
            self.assertEqual(rpc(self.path, reconcile, [fd])["error"]["code"], "E_RESOURCE_UNAVAILABLE")
            self.assertEqual(self.call("QueryResource", resource)["state"], "lost")
            self.finish(scope)
            session = {"broker_session_id": self.call("Health")["broker_session_id"]}
            self.assertEqual(self.call("CompleteRecovery", session)["state"], "ready")

    def test_managed_block_read_lease_recovery_and_physical_gc(self):
        setup = operation(self.bundle_a, "prepare-blocks", fence("blocks"))
        self.call("BeginOperation", {"kind": "catalog"}, **setup)
        data = b"r" * 512
        imported = self.root / "raw-base"
        imported.write_bytes(data)
        payload = {"resource_id": "base", "capacity_bytes": len(data), "content_sha256": digest(data)}
        table = [{"index": 0, "resource_id": "base", "role": "block_import"}]
        with imported.open("rb") as source:
            wrong = request("ImportImmutableBlock", dict(payload, content_sha256=digest(b"wrong")),
                            fd_table=table, **setup)
            self.assertEqual(rpc(self.path, wrong, [source.fileno()])["error"]["code"], "E_CONTENT_MISMATCH")
            self.call("FinishOperation", {"abort": False, "expected_revision": 1},
                      error="E_OPERATION_HAS_EFFECTS", **setup)
            self.call("AbortBlockCreation", {"resource_id": "base"}, **setup)
            self.call("AbortBlockCreation", {"resource_id": "base"}, **setup)
            valid = request("ImportImmutableBlock", payload, fd_table=table, **setup)
            self.assertTrue(rpc(self.path, valid, [source.fileno()])["result"]["immutable"])
        self.call("CreateVolumeHead", {"resource_id": "raw-head", "volume_id": "vol", "capacity_bytes": len(data)}, **setup)
        self.finish(setup)
        imported.unlink()

        launch = operation(self.bundle_a, "launch-block-reader", fence("reader"))
        self.call("BeginOperation", {"kind": "launch"}, **launch)
        launch["expected"] = fence("reader", 1)
        permit = self.call("IssueLaunchPermit", {"pid": os.getpid(), "uid": os.getuid()}, **launch)
        self.call("RegisterExecution", {"launch_permit": permit["launch_permit"]}, **launch)
        self.finish(launch)
        scope = operation(self.bundle_a, "read-block", fence("reader", 1))
        self.call("BeginOperation", {"kind": "resource_lease"}, **scope)
        lease = {"lease_id": "read-base", "resource_id": "base", "access": "ro"}
        self.call("AcquireResourceLease", dict(lease, resource_id="raw-head"),
                  error="E_VOLUME_WRITER_CONFLICT", **scope)
        reply, fds, flags = receive_lease(self.path, request("AcquireResourceLease", lease, **scope))
        self.assertFalse(flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC))
        self.assertEqual(reply["fd_table"][0]["role"], "block_ancestor")
        with os.fdopen(fds[0], "rb") as held:
            self.assertEqual(os.pread(held.fileno(), len(data), 0), data)
            self.assertEqual(fcntl.fcntl(held.fileno(), fcntl.F_GETFL) & os.O_ACCMODE, os.O_RDONLY)
            self.call("AckAttached", {"lease_id": "read-base", "expected_revision": 1}, **scope)
            self.finish(scope)
            self.call("MarkResourceForGC", {"resource_id": "base", "expected_revision": 1},
                      error="E_RESOURCE_PINNED")
            self.stop(self.process)
            self.start()
            self.call("ReconcileExecution", **launch)
            reconcile = request("ReconcileExecutionExports", {"lease_id": "read-base", "expected_revision": 3},
                                fd_table=reply["fd_table"], **scope)
            receipt = rpc(self.path, reconcile, [held.fileno()])["result"]
            self.assertEqual(receipt["lease"]["state"], "attached")
            self.assertEqual(os.pread(held.fileno(), len(data), 0), data)
        session = {"broker_session_id": self.call("Health")["broker_session_id"]}
        self.assertEqual(self.call("CompleteRecovery", session)["state"], "ready")
        self.call("ReleaseResourceLease", {"lease_id": "read-base", "expected_revision": 4}, **scope)
        self.call("MarkResourceForGC", {"resource_id": "base", "expected_revision": 1})
        collect = {"resource_id": "base", "expected_revision": 2}
        self.assertEqual(self.call("CollectResource", collect)["state"], "deleted")
        self.assertFalse((self.state / "objects/base").exists())
        self.assertEqual(self.call("CollectResource", collect)["state"], "deleted")

    def test_writer_pivot_replays_after_restart_and_fences_every_old_head(self):
        data = b"r" * 512
        heads = [{"volume_id": f"volume-{suffix}", "head_resource_id": f"head-{suffix}"}
                 for suffix in ("a", "b")]
        setup = operation(self.bundle_a, "setup-pivot", fence("setup"))
        self.call("BeginOperation", {"kind": "catalog"}, **setup)
        for head in heads:
            self.call("CreateVolumeHead", {"resource_id": head["head_resource_id"],
                "volume_id": head["volume_id"], "capacity_bytes": len(data)}, **setup)
        self.finish(setup)

        launch = operation(self.bundle_a, "launch-pivot", fence("pivot"))
        self.call("BeginOperation", {"kind": "launch"}, **launch)
        launch["expected"] = fence("pivot", 1)
        permit = self.call("IssueLaunchPermit", {"pid": os.getpid(), "uid": os.getuid()}, **launch)
        self.call("RegisterExecution", {"launch_permit": permit["launch_permit"]}, **launch)
        self.finish(launch)
        writer = operation(self.bundle_a, "writer-for-pivot", fence("pivot", 1))
        self.call("BeginOperation", {"kind": "writer_reservation"}, **writer)
        self.call("ReserveWriterSet", {"heads": heads}, **writer)
        reply, fds, _ = receive_lease(self.path, request(
            "AcquireWriterSet", {"grant_id": "old-grant", "expected_revision": 1}, **writer))
        self.assertEqual(reply["result"]["grant"]["state"], "offered")
        old = [os.fdopen(fd, "r+b") for fd in fds]
        for n, fd in enumerate(old):
            self.addCleanup(fd.close)
            self.assertEqual(os.pwrite(fd.fileno(), bytes([n + 1]) * len(data), 0), len(data))
            os.fsync(fd.fileno())
        self.call("AckWriterSetAttached", {"grant_id": "old-grant", "expected_revision": 1}, **writer)
        self.finish(writer)

        hold = "ac" * 16

        def offer(tag):
            scope = operation(self.bundle_a, "pivot-" + tag, fence("pivot", 1))
            self.call("BeginOperation", {"kind": "writer_pivot"}, **scope)
            plan = {"previous_grant_id": "old-grant", "previous_grant_revision": 2,
                    "next_grant_id": f"grant-{tag}", "hold_token": hold,
                    "heads": [dict(head, next_resource_id=head["head_resource_id"] + "-" + tag)
                              for head in heads]}
            self.call("PrepareWriterPivot", dict(plan, heads=plan["heads"][:1]),
                      error="E_FENCE_UNPROVEN", **scope)
            response, received, flags = receive_lease(self.path, request("PrepareWriterPivot", plan, **scope))
            self.assertEqual(response["result"]["pivot"]["state"], "offered")
            self.assertFalse(flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC))
            files = []
            proof = []
            table = []
            for entry, fd in zip(response["fd_table"], received, strict=True):
                writable = entry["role"] == "block_writer"
                handle = os.fdopen(fd, "r+b" if writable else "rb")
                self.addCleanup(handle.close)
                files.append(handle)
                self.assertEqual(fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE,
                                 os.O_RDWR if writable else os.O_RDONLY)
                if writable:
                    table.append(dict(entry, index=len(proof)))
                    proof.append(fd)
            return scope, files, proof, table

        scope, offered, _, _ = offer("cancelled")
        version = {"hold_token": hold, "expected_revision": 2}
        self.call("AbortWriterPivot", version, error="E_FENCE_UNPROVEN", **scope)
        for handle in offered:
            handle.close()
        self.assertEqual(self.call("AbortWriterPivot", version, **scope)["state"], "aborted")
        self.assertFalse((self.state / "objects/head-a-cancelled").exists())
        self.finish(scope, abort=True)

        scope, _, proof, table = offer("next")
        incomplete = request("CommitWriterPivot", version, fd_table=table[:1], **scope)
        self.assertEqual(rpc(self.path, incomplete, proof[:1])["error"]["code"], "E_FENCE_UNPROVEN")
        commit = request("CommitWriterPivot", version, fd_table=table, **scope)
        self.assertEqual(rpc(self.path, commit, proof)["result"]["state"], "commit")
        self.call("AbortWriterPivot", dict(version, expected_revision=3), error="E_FENCE_UNPROVEN", **scope)

        self.stop(self.process)
        self.start()
        self.assertEqual(self.call("QueryWriterPivot", **scope)["state"], "commit")
        self.call("ReconcileExecution", **launch)
        finalize = request("FinalizeWriterPivot", dict(version, expected_revision=3), fd_table=table, **scope)
        self.assertEqual(rpc(self.path, finalize, proof)["error"]["code"], "E_FENCE_UNPROVEN")
        old[0].close()
        self.assertEqual(rpc(self.path, finalize, proof)["error"]["code"], "E_FENCE_UNPROVEN")
        self.assertFalse(self.call("QueryResource", {"resource_id": "head-a"})["immutable"])
        old[1].close()
        committed = rpc(self.path, finalize, proof)["result"]
        self.assertEqual(committed["state"], "complete")
        self.assertEqual(rpc(self.path, finalize, proof)["result"], committed)
        for n, head in enumerate(heads):
            previous = head["head_resource_id"]
            self.assertTrue(self.call("QueryResource", {"resource_id": previous})["immutable"])
            closure = self.call("QueryBlockClosure", {"resource_id": previous + "-next"})["layers"]
            self.assertEqual([layer["resource_id"] for layer in closure], [previous + "-next", previous])
            self.assertEqual((self.state / f"objects/{previous}/data").read_bytes(), bytes([n + 1]) * len(data))
            self.call("DropOwnerRef", {"owner_kind": "operation", "owner_id": scope["operation_id"],
                      "resource_id": previous, "expected_revision": 1}, **scope)
        self.finish(scope)
        session = {"broker_session_id": self.call("Health")["broker_session_id"]}
        self.assertEqual(self.call("CompleteRecovery", session)["state"], "ready")
        self.assertEqual(self.call("QueryWriterSet", operation_id=scope["operation_id"])["state"], "attached")


if __name__ == "__main__":
    unittest.main()
