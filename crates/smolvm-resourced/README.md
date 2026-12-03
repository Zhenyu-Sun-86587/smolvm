# Worker resource catalog

`smolvm-resourced` is a Linux worker service with a private SQLite catalog. Use one daemon and one state directory per Worker. The service and its control client communicate over one JSON packet per connection on a local `SOCK_SEQPACKET` socket.

```sh
cargo build --locked -p smolvm-resourced
target/debug/smolvm-resourced serve --state-dir /run/user/"$(id -u)"/deep-catalog \
  --socket /run/user/"$(id -u)"/deep-worker.sock
printf '%s\n' '{"protocol":"WorkerResource/1","method":"Health","request_id":"health"}' |
  target/debug/smolvm-resourced call --socket /run/user/"$(id -u)"/deep-worker.sock
```

Use a persistent private state directory for a Worker deployment. The catalog owner's effective UID has control access by default. A service can give a control process access with `--admin-uid` and grant socket access to a group with `--socket-gid`. Filesystem access to the socket permits a connection and requests still require authenticated peer credentials.

The request envelope uses `protocol`, `method`, `request_id`, and `payload`. Scoped methods also take `route_id`, `bundle_digest`, and `expected` with `instance_id`, `incarnation_id`, and `execution_epoch`. Scope operation mutations with `operation_id` and `request_digest`. Use epoch zero and a null incarnation when accepting the first operation on a new instance. A request retry can reuse its operation ID and digest. Use `QueryOperation` after a disconnect to observe the durable record.

| Method | Additional payload and effect |
| --- | --- |
| `Health` | Reports the Worker boot, broker session, recovery status and supported authority. |
| `RegisterBundle` | Associates a trusted installed bundle digest with `executable_sha256`. Supply the executable digest reported by the bundle installer. |
| `BeginOperation` | Reserves the per-instance operation slot using the expected execution. Supported `kind` values are `catalog`, `launch`, `writer_reservation`, `generation`, and `resource_lease`. |
| `QueryOperation` | Returns the record for the envelope's `operation_id` within its `route_id` and `bundle_digest`. |
| `FinishOperation` | Releases the operation slot with `abort` and `expected_revision`. First drop operation pins and writer reservations. |
| `IssueLaunchPermit` | Short-lived permit for a target `pid` and `uid` under the accepted launch operation. Name the next epoch and the new incarnation in `expected`. |
| `RegisterExecution` | The actual process redeems `launch_permit` with that same scope and operation. Peer UID/PID, process start time, pidfd and the registered executable SHA-256 bind the permit. Registration records the broker's initial closed network state. Network enforcement is an independent runtime step. |
| `QueryExecution`, `FinalizeExecutionExit` | Query the named execution or confirm its process exit. Exit processing respects held reservations. |
| `RegisterResource`, `QueryResource` | Register a catalog descriptor with `resource_id`, `durability` and a JSON `descriptor`, or query by `resource_id`. |
| `AddResourceEdge` | Adds a directed edge using `owner_resource_id`, `child_resource_id` and `role`. Rejects cycles. |
| `AddOwnerRef`, `DropOwnerRef` | Manage a root with `owner_kind`, `owner_id`, `resource_id` and `expected_revision`. An `operation` root pins objects to that operation. |
| `QueryOwnerClosure` | Reads the graph reachable from `owner_kind` and `owner_id`. |
| `MarkResourceForGC`, `CollectResource` | Mark a descriptor by `resource_id` and `expected_revision` after checking roots, edges, consumers and its creating operation. Marking establishes a durable deletion fence. A ready Worker also resumes marked descriptors. Managed file removal and directory sync precede the deleted receipt. |
| `ReleaseStatePoint` | Release the retained root for `capture_id` and `manifest_digest` in the original route and bundle. A live restore or the current hibernated execution prevents release. Export pins remain active through their own protocol. The Worker collects the representation after the last reference goes away. |
| `RegisterVolumeHead` | Registers an administrator-staged regular file at `objects/<head_resource_id>/data` under the state directory. Supply `volume_id` and `head_resource_id`. |
| `ReserveWriterSet`, `QueryWriterSet`, `ReleaseWriterReservation` | Reserves a group of `heads` entries containing volume and head IDs. The broker keeps the backing OFD locks and enforces a global unique volume and inode identity. Query by operation ID and release using the reservation's `expected_revision`. |
| `ReconcileExecution` | An existing process reestablishes its recorded process identity after a broker restart. |
| `CompleteRecovery` | Transitions to ready using the current `broker_session_id` after resolving unknown executions and leases, pending intents and held reservations. |

Reservations report `writer_authority=false`. Managed block writer grants use the explicit FD protocol below. StatePoint publication and activation need the corresponding capture and identity protocols. Recovery retains unknown reservations and blocks new admissions and GC. The catalog uses WAL, foreign keys and NORMAL synchronous writes.

Local Linux control code can call `smolvm_resourced::client::query_operation(socket_path, bundle_digest, operation_id)`. It returns a typed operation receipt in the deep route and preserves the worker's error code.

## Sealed RAM descriptor escrow

For Native Fork, the Worker reads the parked VMM's `CAPTURE_EXPORT` over the registered process's authenticated local socket. The response binds the capture to its session and hold token. The Worker validates the complete page layout, memfd size and write/grow/shrink seals, matches every backing to its recorded device and inode, and keeps read-only handles. It publishes the captured generation and its operation pin in the catalog.

To receive descriptors, accept a `resource_lease` operation and have its execution call `AcquireResourceLease` with `lease_id`, `resource_id`, `access=ro`, and the zero-based `offset` into the backing list. The resource must belong to the same bundle. The broker persists the consumer root before passing FDs. Follow `next_offset` until it reaches `total`. Confirm receipt with `AckAttached` using `lease_id` and `expected_revision`, and use `ReleaseResourceLease` once the consumer has closed its references. Requests and responses with descriptors require a client that uses `sendmsg` and `recvmsg`.

After a broker restart on the same boot, a generation with a potentially live provider is missing. Existing leases remain unknown and pinned. A live provider can call `ReconcileExecution` and then send its retained handles through `ReconcileExecutionExports`, with up to 64 descriptor table entries per packet. A publisher can use its original `transfer_id` under the generation operation while its operation pin remains active. A consumer sends `lease_id` and the unknown lease's `expected_revision` under the original lease operation. The broker matches each sealed descriptor's device, inode and size against the committed capture. When the complete set arrives, one catalog transaction makes the generation available and reattaches the lease when applicable. A consumer receives the newest lease revision in that receipt.

A consumer that has closed its references can release the lease. The broker can also release it after confirming the execution exited. Without a remaining provider, the generation becomes lost. A changed host boot ID marks volatile descriptors lost. Catalog metadata preserves identity and layout across restart. The actual bytes must come from a live holder of the backing descriptors.

```sh
cargo test --locked -p smolvm-resourced
python3 crates/smolvm-resourced/tests/worker-resource.py target/debug/smolvm-resourced -v
```

The Platform's `tests/integration/worker_restart_kvm.py --case native-fork-restart` exercises this path on a private Linux x86-64 KVM worker with a measured Bundle and Debian system image. It checks the child's original sealed inodes and private mappings, reattaches the same lease after a broker restart, and forks again from the recovered child. The Worker socket tests cover authenticated recovery of committed historical transfers and rejection of the retired publisher wire methods.

## Managed blocks and writer grants

Import a raw base with `ImportImmutableBlock` under an active catalog operation. Supply `resource_id`, `capacity_bytes`, and the expected `content_sha256`, plus an `O_RDONLY` descriptor with the `block_import` role. The broker copies and verifies the bytes in a private object directory, publishes a durable immutable generation, then allows the staging file to be removed.

Call `CreateVolumeHead` with a unique `resource_id`, `volume_id` and `capacity_bytes`. Pass `backing_id` to create a thin qcow2 head over the exact immutable generation. A head without a backing is sparse raw. The committed closure is available through `QueryBlockClosure`. Qcow2 headers store backing resource IDs. The VMM matches those IDs and formats to supplied ancestor FDs.

Retry an interrupted object creation with the same operation and spec. Use `AbortBlockCreation` before finishing the operation if a staged import must be discarded. Once every writer has been fenced, `SealVolumeHeads` accepts an entire set of current heads and converts them to immutable generations in one catalog publication. The original resource IDs and inodes are retained. Pending seals pin the set and prevent new writer reservations until the same seal completes. The operation holds pins on the committed generations so new heads or durable references can be installed before release.

`AcquireResourceLease` with `access=ro` delivers an immutable block generation and its ancestor descriptors. Ack and release use the same lease protocol as RAM. Reconcile a read lease after restart by sending the exact read-only closure with the `block_ancestor` role. An attempt to lease a mutable head for reading returns a writer conflict. Immutable objects stay on disk until a collection transaction verifies that their references are gone.

1. The control process reserves a complete set of heads with `ReserveWriterSet`.
2. The registered VMM calls `AcquireWriterSet` under that operation with a new `grant_id` and the reservation's `expected_revision`. The broker records the offer before delivering the entire set. The `block_writer` entries carry the locked `O_RDWR` descriptions. The `block_ancestor` entries carry read-only immutable descriptions.
3. The VMM installs the full device set with `krun_attach_block_set_v1` and calls `AckWriterSetAttached` with the grant revision. This drops the broker's writer duplicates and allows the control operation to finish while the actual grant remains live. The supplied libkrun path uses the original open file descriptions and full synchronous block I/O.
4. A surviving VMM reestablishes its process identity after restart and calls `ReconcileWriterSet` with the unknown grant revision and every exact writable descriptor. The broker verifies the inode and existing exclusive OFD for each head. A failed or partial proof preserves the grant.
5. Finalizing a dead execution requires fresh exclusive OFD locks on all issued heads and a successful sync. An OFD inherited by another process prevents release even after the registered VMM exits.

The x86-64 KVM block probe boots two distinct registered executions. The first reads the shared immutable base from two qcow2 heads and writes and flushes distinct markers. Broker restart recovers the live writer, and a deliberately inherited duplicate prevents death fencing. Once that holder exits, the worker seals both heads and creates two new writable tips. The second execution obtains the new tips and reads both persisted markers through the captured generations. The immutable base stays byte-for-byte identical.

```sh
cc -O2 -Wall -Wextra -Werror -static \
  crates/smolvm-resourced/tests/kvm-block-guest.c -o "$GUEST_TEST_BIN"
LD_LIBRARY_PATH="$FIRMWARE_DIR" python3 -B crates/smolvm-resourced/tests/kvm-block.py \
  target/debug/smolvm-resourced "$LIBKRUN_SO" "$GUEST_TEST_BIN"
```

The current ABI attaches managed disk sets at cold boot. Captured multi-disk pivots, live detach, online expansion and exact-generation restore require the held capture and activation path.

### Held writer pivot

The `writer_pivot` operation transitions the registered execution's entire current writer set. Begin the operation after the native capture actor enters its held state. Supply its 128-bit hexadecimal `hold_token`, `previous_grant_id`, `previous_grant_revision`, and a fresh `next_grant_id` to `PrepareWriterPivot`. Each `heads` item names `volume_id`, the old `head_resource_id`, and the `next_resource_id` to create over that old head.

- `PrepareWriterPivot` journals the plan and returns all new locked writer FDs and their ancestor handles in one packet. The held execution receives an O_RDONLY FD for each old head strictly for its replacement device backend. The new tips stay outside published volume bindings.
- `CommitWriterPivot` records the irreversible intent. Echo the same hold token and the `expected_revision` from the prepare receipt. Send every original new writer FD in volume order with role `block_writer`. Keep the VMM held during this transition.
- Once the VMM has dropped every old writer and rollback handle, call `FinalizeWriterPivot` with the next revision, matching hold token, and exact new writer FDs. The broker proves every old OFD is gone, syncs and seals the old heads, then publishes old generations and the new live writer grant together. Drop the operation's old-generation pins after the StatePoint or another durable reference has been published.
- Before commit, restore the old device set and close every candidate writer FD. `AbortWriterPivot` uses the same hold token and revision and discards the staged candidates only after their OFDs are gone.
- On disconnect, query `QueryWriterPivot` under the same operation before retry. The broker retains the decision across restart. Proven execution death aborts uncommitted pivots or finishes the committed transition with the new writer authority released. Committed generations from a dead execution are pinned by `pivot_recovery` for reconciliation.

Provision `krun_configure_worker_block_pivot_v1` before starting the VMM. The native held actor uses the configured Worker address, verifies its peer UID, and exchanges descriptors from the registered VMM process. After `CAPTURE_PREPARE`, send `CAPTURE_BLOCK_PIVOT <session> <hold_token> <json>` on the local native control socket. The command JSON carries `operation_id`, `request_digest`, `previous_grant_revision`, `next_grant_id`, and a `destinations` map from volume ID to replacement resource ID. Retry the same command to resolve uncertain replies. Before the durable commit, `CAPTURE_BLOCK_PIVOT_ABORT` with the same arguments rolls back the whole device set and asks the broker to discard its candidates.

Run `kvm-block.py --live-pivot` with the same arguments as the cold probe and a kernel with native held capture enabled. The source runs a two-disk write loop, enters held capture, and offers a replacement set from its own VMM context. An intentionally retained old writer blocks both finalization and resume. The probe closes that handle, restarts the broker, and verifies that the VMM reconciles the actual replacement write descriptions and finishes the same pivot. The resumed workload writes to its new heads. A second KVM execution reads both prior markers through independent tips over the immutable capture, whose hashes stay unchanged.
### Private IPv4 reservations

The Worker administrator registers an RFC1918 CIDR and its isolated route
domain with `RegisterPrivateNetwork`. Each active `launch` or
`network_reservation` operation can call `ReserveNetworkAttachment` with its
attachment ID, network ID, stable device ID, and mode. `native` assigns the
private address to the Guest. `fixed_internal` keeps the requested
`guest_ipv4` and allocates a distinct private address in the route domain.

`QueryNetworkReservation` reads the original operation's reservation.
`ReleaseNetworkReservation` takes the attachment ID and expected revision,
and releases only an unissued reservation. Unknown reservations retain their
address and device pins. This API reserves identifiers and addresses, while
TAP delivery, traffic publication, and identity activation require their
own Worker admission.

### Prepared TAP handoff

`PrepareNetworkAttachment` creates the private router and port namespaces for
an active launch reservation. A privileged Linux Worker needs `ip`, `nft`,
`nsenter`, `sysctl` and `/dev/net/tun`. Pass the attachment ID and, for
`fixed_internal`, the Guest gateway and prefix as `guest_gateway_ipv4` and
`guest_prefix`. Preparation keeps the device link down and the packet gate
closed. `QueryNetworkAttachment` reads the operation's durable lease receipt.

After execution registration, the measured execution process calls
`AcquireNetworkAttachment` for the exact incarnation and epoch. The response
carries one `network_tap` fd and a scoped receipt. The VMM places it with the
TapFd ABI and calls `AckNetworkAttachment` with the attachment ID, lease ID
and offer revision. Attachment acknowledgement leaves the gate closed.

`FenceNetworkAttachment` removes the host router link before the address can
be released. Broker restart retains uncertain offers as `unknown`. The
Worker retains those addresses and requires reconciliation before reuse.

### Advanced guest memory settings on Linux

`SMOLVM_WORKER_HUGEPAGE_2MB` and `SMOLVM_WORKER_KSM_TRUSTED` default to
false. Both accept `0`, `false`, `1` and `true`. On the Worker admin socket,
send `GetMemoryOptions` with an empty object, or `SetMemoryOptions` with
optional boolean fields `hugepage_2mb` and `trusted_ksm`. Each supplied
boolean overrides its deployment setting across restarts. Omitted or null
fields retain their previous settings. Both calls return the effective settings,
THP, PMD CoW and KSM availability, and the current scanner status.

New Native launches use 2 MiB hints when requested. Kernel CoW sources
negotiate PMDs when requested and use their 4 KiB layout on a v1 kernel.
Their anchors and import targets inherit the source layout. On a dedicated
single-Serve host, trusted KSM automatically enrolls eligible Native launches
in that Serve. With both settings enabled, enrolled Native memory uses KSM
and Kernel CoW memory uses the requested hugepage policy. Disabling trusted
KSM pauses the Worker's scanner before replying. Existing VM mappings keep
their launch policy.

### Trusted guest RAM and KSM on Linux

A privileged operator may dedicate the host's entire KSM pool to one Serve.
For explicit domain selection, set `SMOLVM_WORKER_KSM_TRUSTED_SERVE` to the Serve's lowercase 32-hex ID. Automatic enrollment can discover the single local Serve from managed launches.
The Worker pins it in UID 0's host user keyring for this boot. Kernels built without the keys subsystem use the host init run directory.
All KSM-capable processes on this host must belong to that trust domain.
Keep the pin for the boot lifetime, including Worker restarts.

Set `trusted_memory_merge` to `true` in the Native managed launch machine
parameters to enroll that VM. With only the legacy trusted-Serve setting, omission defaults to false. Setting the separate operator policy `SMOLVM_WORKER_KSM_ENROLL_SERVE` to the same ID enrolls Native launches that omit the field. An explicit false opts out. The Worker checks
the instance binding again before issuing a launch permit. A Kernel CoW
machine cannot enroll. The Worker reports `ksm` in Health and worker budget
pressure, including the current scan batch size. Sustained utilization of 65%
for ten seconds starts a scan at 512 pages per 100 ms. A one-second sample at
or above 2% of one core halves the batch down to 64 pages. Five samples below
0.75% without throttling allow doubling up to 1,000 pages. While pages are merging, two or more
scheduler throttles per second also halve the batch. At the floor, a 4% reading pauses the
scanner. The Worker also installs a 1 ms fair-scheduler quota per 80 ms with
zero burst credit. It leaves scanning idle if it cannot bound the kernel thread.
With CPU below 2%, smaller batches can wake as often as every 25 ms.
At 2% or above they wait 100 ms. Utilization below 55% reduces the scan to
64 pages per second during the 15-second recovery dwell, then pauses it.
If pressure rebounds during the dwell, scanning picks up at the next sample.
The health response includes the current batch size and sleep interval. Acute pressure, missing
eligible guests, stale sampling, or excessive scan CPU stop the scanner.
Pausing retains shared pages. On hosts without usable KSM controls the VM
continues, and `ksm_status` records the reason.
