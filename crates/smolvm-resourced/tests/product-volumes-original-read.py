"""Check exclusive read-only attachment of an original Worker volume without KVM."""

import hashlib
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile


spec = importlib.util.spec_from_file_location("generation", Path(__file__).with_name("kvm-generation.py"))
generation = importlib.util.module_from_spec(spec)
spec.loader.exec_module(generation)


def run(broker):
    volume, owner, size = "original", "original-owner", 2 << 20
    with tempfile.TemporaryDirectory(prefix="original-ro-") as temporary:
        state = Path(temporary) / "state"
        endpoint = Path(temporary) / "worker.sock"
        with subprocess.Popen([broker, "serve", "--state-dir", state, "--socket", endpoint]) as process:
            def call(method, body, **scope):
                return generation.rpc(endpoint, method, body, **scope)

            def mutate(label, revision, action, **fields):
                return call("ApplyProductVolume", {"volume_id": volume, "owner_id": owner,
                            "expected_revision": revision, "command": {"action": action, **fields}},
                            **generation.operation(volume, label, 0))["volume"]

            def attach(label, revision, instance, mode):
                return mutate(label, revision, "attach", attachment_id=label, instance_id=instance,
                              execution_epoch=0, device_key="data", mode=mode,
                              fork_policy="reject" if mode == "ro" else "clone")

            def refuses_attach(revision, mode):
                try:
                    attach("blocked-" + mode, revision, "other-target", mode)
                except RuntimeError as error:
                    generation.require("E_VOLUME_BUSY" in str(error), error)
                else:
                    raise AssertionError("the original volume acquired a second consumer")

            try:
                generation.until(endpoint.exists, process, "Worker socket")
                digest = "sha256:" + hashlib.sha256(Path(sys.executable).read_bytes()).hexdigest()
                call("RegisterBundle", {"executable_sha256": digest}, bundle_digest=generation.BUNDLE)
                created = mutate("create", 0, "create", capacity_bytes=size, lifecycle="persistent")
                original = created["head_resource_id"]
                payload = b"existing independent disk data"
                with (state / "objects" / original / "data").open("r+b") as file:
                    assert os.pwrite(file.fileno(), payload, 512) == len(payload)
                    os.fsync(file.fileno())

                writer = attach("original-writer", created["revision"], "first-target", "rw")
                refuses_attach(writer["revision"], "ro")
                free = mutate("detach-writer", writer["revision"], "detach", attachment_id="original-writer",
                              instance_id="first-target", execution_epoch=0)
                reader = attach("original-reader", free["revision"], "read-target", "ro")
                assert attach("original-reader", free["revision"], "read-target", "ro") == reader
                assert not reader["snapshots"] and reader["head_resource_id"] != original
                lease, = reader["attachments"]
                assert lease["mode"] == "ro" and lease["generation_id"] == original
                with (state / "objects" / original / "data").open("rb") as file:
                    assert os.pread(file.fileno(), len(payload), 512) == payload
                refuses_attach(reader["revision"], "ro")
                refuses_attach(reader["revision"], "rw")

                free = mutate("detach-reader", reader["revision"], "detach", attachment_id="original-reader",
                              instance_id="read-target", execution_epoch=0)
                again = attach("reattach-writer", free["revision"], "write-target", "rw")
                assert again["head_resource_id"] == reader["head_resource_id"] and again["generation_id"] == original
                expanded = mutate("expand", again["revision"], "grow", capacity_bytes=2 * size)
                with (state / "objects" / expanded["head_resource_id"] / "data").open("rb") as file:
                    assert os.pread(file.fileno(), len(payload), 512) == payload
                print("Original volume: exclusive read-only reservation, durable replay and writable reattachment preserve bytes.")
            finally:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()


if __name__ == "__main__":
    run(Path(sys.argv[1]).resolve(strict=True))
