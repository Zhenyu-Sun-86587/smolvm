"""Worker socket helpers for the resource and KVM integration fixtures."""

import array
import hashlib
import json
import socket
import time

PROTOCOL = "WorkerResource/1"
BUNDLE = "sha256:" + hashlib.sha256(b"deep-resource-probe").hexdigest()


def require(condition, *detail):
    if not condition:
        raise RuntimeError(*detail)


def rpc(worker, method, payload=None, *, fds=(), reply_fds=False, expect_error=None, **scope):
    request = dict(protocol=PROTOCOL, method=method, request_id=method, payload=payload, **scope)
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as conn:
        conn.settimeout(10)
        conn.connect(str(worker))
        ancillary = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", fds))] if fds else []
        conn.sendmsg([json.dumps(request).encode()], ancillary)
        if reply_fds:
            received = array.array("i")
            body, messages, flags, _ = conn.recvmsg(
                65536, socket.CMSG_SPACE(64 * received.itemsize), socket.MSG_CMSG_CLOEXEC)
            require(not (flags & (socket.MSG_CTRUNC | socket.MSG_TRUNC)), "truncated descriptor receipt")
            for level, tag, data in messages:
                require((level, tag) == (socket.SOL_SOCKET, socket.SCM_RIGHTS), "invalid ancillary data")
                received.frombytes(data)
            result = json.loads(body)
            if expect_error:
                for fd in received:
                    os.close(fd)
                require(not received and not result.get("fd_table"), result)
                require(result.get("error", {}).get("code") == expect_error, result)
                return result["error"]["code"]
            require("result" in result, result)
            return result["result"], result.get("fd_table", []), list(received)
        result = json.loads(conn.recv(65536))
        if expect_error:
            require(result.get("error", {}).get("code") == expect_error, result)
            return expect_error
        require("result" in result, result)
        return result["result"]


def operation(instance, kind, epoch=1):
    label = instance + "-" + kind
    return dict(bundle_digest=BUNDLE, route_id="deep", operation_id=label,
                request_digest="sha256:" + hashlib.sha256(label.encode()).hexdigest(),
                expected=dict(instance_id=instance, execution_epoch=epoch,
                              incarnation_id=instance + "-exec" if epoch else None))

def control(path, command):
    with socket.socket(socket.AF_UNIX) as conn:
        conn.settimeout(30)
        conn.connect(str(path))
        conn.sendall((command + "\n").encode())
        response = conn.recv(65536).decode()
        require(response.startswith("OK"), response)
        return response.strip()


def until(check, process, detail):
    for _ in range(300):
        value = check()
        if value:
            return value
        require(process.poll() is None, "process exited", process.returncode, detail)
        time.sleep(0.05)
    raise RuntimeError("timed out", detail)
