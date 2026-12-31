# Limit register on a Linux host

This page is the Linux host's half of the [limit register](../../architecture/limit_register.md):
the deliberate ceilings of the Linux platform, its host providers and its
target file, in the same form, under the same rules and checked by the same
`limit-register` phase as the project register. The profile labels a row may
name are the project register's.

## Deliberate caps

| Cap | Symbol | Source | Value | Reason |
|---|---|---|---|---|
| Linux instance tag | `TAG_MAX` | hosts/linux/net/src/instance.rs | 32 | Policy: the longest tag naming a node in the host registry. It rides whole in a link alias and in every rule-table name (`fx_<tag>_<inc>_<name>`, `fxr_<tag>_<inc>`), all far longer, and is a file name in `/run/fluxor/`; 32 leaves room for a readable operator name or a digest |
| Linux link-name stem | `STEM_MAX` | hosts/linux/net/src/instance.rs | 6 | Host fact: a link name has 15 characters (IFNAMSIZ less its NUL), and `fx` + stem + `w` + any owner slot (five digits at most) must fit. Two live tags may not share a stem (`BUSY` at go-live), so the stem is what keeps their link names apart |
| Linux instance rule priorities | `RULE_PRIORITY_MAIN` | hosts/linux/net/src/instance.rs | 32766 | Host fact: the host's `main` rule sits at 32766 and an instance's rule must come before it, so priorities are handed out from `RULE_PRIORITY_FIRST` (20000) up to it: 12766 live-or-uncollected instances on one host, then `NO_SPACE` |

## Tables, arenas and budgets

The Value column is the constant's first definition in its Source file, as a
bare integer; a row whose value cannot be evaluated from its own file reads
`—` and says why.

| Cap | Symbol | Source | Value | Reason |
|---|---|---|---|---|
| Host-process sandboxes | `sandbox_range` | targets/host/linux.toml | 4096 | The sandbox-index range (`MAX_SANDBOXES`, generated from the host's `[kernel] sandbox_range`, which the composer reads too): the most owners the kernel admits for host-process workloads at once (`workload::admission`, the `sandboxes` pool), whose derived part is the owner table's workload slots and whose reserve (by default 64, `DEFAULT_RESERVES`) takes by default only what this range leaves; an explicit `capacity: { sandboxes }` past the range is refused at boot, and the composer's boot plan names it. An admission past the ceiling is `NO_MEMORY`, counted against `sandboxes`. The workload provider seats as many as its policy's ids hold, one slice each |
| Wait-set sources | `wait_set_max` | targets/host/linux.toml | 62 | Policy: the descriptors a domain loop's one readiness wait holds beside the kernel's own (the wake doorbell, the plan watch and the timer), one per bound host lane, stated in the host's `[power]`. The composer admits a graph's host lanes against it, so no lane is left unwatched at run time; the platform's wait holds the same number |
| Workload slots | `SLOTS_MAX` | hosts/linux/workload/src/serve.rs | 4096 | The most sandbox slots a workload provider's handle names: a handle is its slot in the low 12 bits and the slot's generation above them, so one outliving its workload names nothing. The provider seats `min(SLOTS_MAX, ids / SLICE)` |
| Workload id slice | `SLICE` | hosts/linux/workload/src/plan.rs | 65536 | The ids one workload has: an isolated workload's identity domain maps its `0..65536` to its slot's slice of the policy's range; a uid, gid or group of 65536 or more is refused (`DENIED`) |
| Sessions held | `SESSIONS_MAX` | hosts/linux/workload/src/serve.rs | 256 | Policy: sessions (a command, a terminal, a workload's own output) open at once across a workload provider's lanes, each a process and descriptors pumped every pass; an open past it is refused `NO_MEMORY` |
| Workload user database read | `USER_DB_MAX` | hosts/linux/workload/src/plan.rs | 4194304 | Policy: the largest user or group database in a workload's root that the workload provider parses when it resolves an OCI user. A larger one is never read in part: resolution fails `TOO_BIG` with a `[host_process] … larger than 4194304 bytes` warning, for every user including `root`. A database that cannot be read to its end fails with the read's answer and a warning. The database is parsed as bytes, line by line: a line that is not UTF-8 is skipped, the count logged, and the rest of the database resolves |
| Workload `/dev` size | `DEV_SIZE` | hosts/linux/workload/src/plan.rs | 65536 | Policy: the bytes the memory filesystem at an isolated host-process workload's `/dev` may hold. It holds only mount points and links, which take no block, so this bounds what the workload writes there itself; a write past it is `NO_SPACE` in the workload |
| Workload `/dev` files | `DEV_INODES` | hosts/linux/workload/src/plan.rs | 1024 | Policy: the files and directories the memory filesystem at a workload's `/dev` may hold, the device nodes and links included, so a workload cannot spend kernel memory there one empty file at a time |
| Workload `/dev/shm` default | `DEV_SHM_DEFAULT` | hosts/linux/workload/src/plan.rs | 67108864 | Policy: the bytes a workload's `/dev/shm` may hold — the OCI default of 64 MiB, or the workload's memory quota when that is smaller. Pages written there are charged to the workload's own memory, so they count against the quota as well |
| Host-mount jobs | `MAX_JOBS` | hosts/linux/volume/src/mount.rs | 16 | Policy: mounts, unmounts, projections and tree walks running or answered and not yet collected, across every caller of the volume provider's `host_mount`. A request past it is answered `RETRY` while the jobs holding the room still run (back-pressure); a caller's own oldest finished answer is dropped to make room |
| Host-mount jobs per caller | `MAX_JOBS_PER_CALLER` | hosts/linux/volume/src/mount.rs | 4 | Policy: the share of `MAX_JOBS` one calling module (under one owner generation) may hold, so one caller's abandoned answers never cost another its room beyond their time to live |
| Host-mount device stack depth | `STACK_DEPTH` | hosts/linux/volume/src/mount.rs | 8 | Sanity bound: layers of stacked block devices followed beneath a mount source looking for a network block device. A stack deeper than it counts as network-backed, so its mount is refused rather than admitted unattributed |
| Memory projection default | `PROJECTION_MEMORY_DEFAULT` | hosts/linux/volume/src/mount.rs | 67108864 | Policy: the bytes a memory-backed `PROJECT` filesystem may hold when the request states no size (`P_SIZE`), or what its entries need when that is more. An orchestrator that bounds one by a workload's memory quota states the quota as the size |
| Memory projection ceiling | `PROJECTION_MEMORY_MAX` | hosts/linux/volume/src/mount.rs | 1073741824 | Sanity bound: the most a memory-backed projection's filesystem may hold, stated or needed; a larger one is `TOO_BIG`, never a memory filesystem as large as the host's memory |
| Datagram reply-from addresses | `DG_REPLY_FROM_MAX` | hosts/linux/net/src/sockets.rs | 64 | Policy: peers a Linux datagram endpoint remembers the local arrival address of, so a reply to that peer leaves from the address it asked at rather than the one the route prefers (which the asker, and connection tracking for a translated service, would not take for the answer). Past it the longest-unheard peer is replaced, and a forgotten peer is answered from the route's preferred source |
| Linux host open files | `MAX_OPEN_FILES` | src/platform/linux/providers.rs | 256 | Policy: files and directory streams the Linux `fs` provider holds open at once for the whole node, sized for a replicated-state consumer's three handles a group beside everything else a node opens. An `OPEN`, `OPEN_CREATE` or `OPENDIR` past it is refused `NO_MEMORY` and the descriptor it opened is closed. The provider serves the node's authority alone; workloads open through the workload layer, which holds them to its own `max_open_per_owner`. Each open file is a route in the `handles` pool, which the table's size counts toward |
| Linux host flush threads | `FLUSH_THREADS` | src/platform/linux/flush.rs | 32 | Policy: `fsync(2)` calls the Linux `fs` provider's `FSYNC_SUBMIT` has under way at once for the whole node, one thread each, started by the first submit and never more than one for any open file. A submit past it is accepted and waits its turn; the queue holds an open file once, so `MAX_OPEN_FILES` bounds it |
| Linux host path argument | `LINUX_FS_PATH_MAX` | src/platform/linux/providers.rs | 255 | Policy: the longest path the Linux `fs` provider accepts, one byte short of its 256-byte scratch so the path is passed to libc NUL-terminated. A longer path is refused `TOO_BIG` on a single-path op, host or workload, and a `LINK` or `RENAME` with either path longer is refused `INVALID`; a path is never truncated |
| Linux host child processes | `MAX_PROCS` | src/platform/linux/providers.rs | 8 | Policy: commands the node runs itself (`host_process::PROC_SPAWN`) at once across the node; a spawn past it is refused `NO_MEMORY` before anything is started |
| Linux net connection-table ceiling | `MAX_CONNS_CAP` | hosts/linux/net/src/sockets.rs | 65535 | Policy: the largest `max_conns` the Linux network provider's sockets take (`MAX_CONNS_DEFAULT`, 128, when the graph sets none), because `net_proto` carries the slot index as a `u16`; the smallest is 2 (`MAX_CONNS_MIN`). `fluxor build` refuses a value outside `[2, 65535]` from `linux_net`'s manifest `range`, numeric strings and values past `u32` included. A value outside it that reaches the provider is refused: the provider says `UNABLE` with `max_conns …`, the instance is refused with that reason, and nothing is adjusted. With every slot in use a listen or UDP bind is refused `NO_BUFFERS`, a dial `NO_MEMORY`, and an accepted connection is closed at once with a `[linux_net] connection table full` warning |
| Linux net command frame | `CMD_MAX` | hosts/linux/net/src/sockets.rs | 49152 | Policy: the largest command payload the Linux network provider's sockets act on (its command scratch; `linux_net`'s `net_in` declares `accepts_record` = 3 + this), and the headroom its write backlog keeps: no command of a lane is acted on while one of its connections' backlogs could not take one more frame of this size within `write_buf_kib`, and the send block of a connection granted `CREDIT` is `write_buf_kib` less this. A larger frame (a socket lane carries any `tlv16` record whole) is logged and answered `MESSAGE_TOO_LONG` in its requester's shape: `MSG_ERROR` on the dial of a `CMD_CONNECT_TO` (its last four bytes) or the tag of a `CMD_BIND` (its last two), `DG_MSG_ERROR` (endpoint 0xFF) on the tag of a datagram bind; `DG_MSG_ERROR` on the endpoint of a datagram send or close; `MSG_ERROR` on the connection of a `CMD_SEND` or `CMD_CLOSE`, and an oversized `CMD_SEND` then closes its connection (`MSG_CLOSED`), since the stream has lost bytes. A connection or endpoint the lane may not act on is left untouched and unnamed |
| Linux net send backlog | `WRITE_BUF_DEFAULT` | hosts/linux/net/src/sockets.rs | 262144 | Policy: unsent bytes one connection of the Linux network provider holds when the graph sets no `write_buf_kib`. A backlog holds its lane once it could not take one more of the largest commands (`CMD_MAX`): past 212992 bytes, so four such commands behind a peer that has stopped reading leave the lane's other connections running. The buffer grows from 64 KiB with the backlog and is released with the slot, so `max_conns` of them are a worst case, not a resident cost |
| Linux net released id unread | `CLOSED_UNREAD_MAX` | hosts/linux/net/src/sockets.rs | — | Policy (60 s, a duration): the longest a closed connection's id waits for its consumer to read the `MSG_CLOSED` that ended it before it is handed out again regardless. A consumer that has read nothing for a minute has stopped, and must not keep the connection table's slots from every other lane |
| Linux net queued control frames | `PENDING_CTRL_CAP` | hosts/linux/net/src/sockets.rs | 256 | Policy: control frames (`MSG_CONNECTED`, `MSG_CLOSED`, `MSG_ERROR`, `MSG_BOUND`, `MSG_ACCEPTED`, `MSG_PEER`, `MSG_BIND_REFUSED`, `DG_MSG_*` other than arrivals) held for one destination while its ring is full, flushed in order before each step. No queued frame is evicted. At the cap the destination's lanes pause: their commands stay on their lanes' rings and their listeners' connections in the host's accept queue until the consumer reads, so a wedged consumer back-pressures its producer. Past the cap a queue grows only by what the lane's existing slots still owe (at most a connect result, a peer report, a first send limit and a close each) and so stays within `PENDING_CTRL_CAP + 3 + 4 × max_conns`; a frame refused there is counted (`ctrl_refused`) and logged at error |
| Linux net queued control frame | `CTRL_FRAME_MAX` | hosts/linux/net/src/sockets.rs | — | Derived: the largest frame a control-queue slot holds, the peer report (`MSG_PEER`: the 3-byte header and `net_proto::PEER_LEN`). Every control frame is checked against it at compile time, so none is too large to build or queue. Data is never queued: a datagram arrival that its lane's ring cannot take, that would overtake a queued control frame, or that is larger than one frame carries (16373 bytes of data; a larger one is received cut and never delivered) is not delivered and is counted on its endpoint and per instance, with a warning at each power-of-two count |
| Linux net resolver cache | `DNS_CACHE_SLOTS` | hosts/linux/net/src/sockets.rs | 32 | Policy: names one Linux network provider keeps a resolved answer for, each for `DNS_CACHE_TTL` (60 s). A name past it evicts the entry soonest to expire, an expired one first, and the evicted name is resolved again on its next dial: past it a dial costs a lookup, never a failure |
| Linux net dial candidates | `MAX_DIAL_CANDIDATES` | hosts/linux/net/src/sockets.rs | 4 | Policy: addresses one name is dialled at. Every address `getaddrinfo` returns is taken, interleaved by family, then cut to four, so a host that answers several addresses of one family ahead of the other is dialled over both; the cache holds the same four. An address past them is never tried: when all four fail the dial ends in one `MSG_ERROR` carrying the last connect answer |
| Linux net accepts per step | `PER_TICK_ACCEPT_BUDGET` | hosts/linux/net/src/sockets.rs | 32 | Policy: connections accepted from one listener in one step, so a 32-client connect burst clears in one pass while no burst owns the step. A connection past it waits in the host's listen backlog and is accepted on a later step, the epoll set being level triggered |
| Linux net lanes | `MAX_LANES` | hosts/linux/net/src/sockets.rs | 256 | Format: lanes one provider serves at once — the node graph's, one per `to: linux_net.net_in` edge (one for every edge marked `edge_class: merge` together), and its workloads' — one per dynamic-lane key (a byte), each with its own events, pending control queue and commanding owner, drained in attach order; the runtime adds no more than the instance's `lanes` (the workloads' 32 by default plus the node graph's), and an add past either is refused `NO_SPACE`, which the runtime reports by closing the lane's events |
| Linux net datagram endpoint slots | `DG_ENDPOINT_SLOTS` | hosts/linux/net/src/sockets.rs | 255 | Format: the connection slots a datagram endpoint takes, below 255 because its id is a byte and `0xFF` is `datagram::NO_ENDPOINT`, a refused bind's; a datagram bind with every such slot in use is refused `NO_BUFFERS` |
| Linux net lane inbox | `INBOX_RECORDS` | hosts/linux/net/src/sockets.rs | 32 | Policy: command records one lane holds taken off its ring and not yet acted on (with `INBOX_BYTES`, 192 KiB); past it the provider takes no more from that ring, which backs up to the runtime and the producer |
| Linux host lane workload grants | `GRANTS_MAX` | src/platform/linux/host_lane.rs | 512 | Policy: grant bytes a host lane tells its provider for one workload lane's owner; an owner whose grants under the committed plan are longer is gated as granted nothing (every new bind of a gated endpoint refused `DENIED`) |
| Host lane port record | `PORT_RECORD_MAX` | src/platform/linux/host_lane.rs | 16777216 | Policy: the largest record a host-provider module's lane channel may declare (16 MiB); a `channels` entry declaring more is refused when the instance is built |
| Host lane calls out | `CALLS_IN_FLIGHT` | hosts/linux/lane/src/runtime.rs | 16 | Policy: calls of one contract a host lane holds unanswered or uncollected, over every module; a module has one a contract. A call past it is not started and is refused in the contract's own word for asking again (`RETRY` for `fs`, `BUSY` for the rest); the module keeps its place, and slots go to whoever has asked longest |
| Gamepad states waiting | `WAITING_MAX` | hosts/linux/evdev/src/gamepad.rs | 64 | Policy: states and records of one pad the Linux gamepad provider holds for a full lane before it reads no more of that pad's events. A newer state takes the place of one that waits unless a press or a release would be lost, so only taps add to it. Past it the kernel keeps the events, and after it has dropped some the pad is asked how it stands |
| Keyboard records waiting | `WAITING_MAX` | hosts/linux/evdev/src/keyboard.rs | 256 | Policy: key records the Linux keyboard provider holds for a full lane before it reads no more events. Past it the kernel keeps them, and after it has dropped some each keyboard is asked which keys it holds, so none stays down |
| Surface visibility changes waiting | `WAITING_MAX` | hosts/linux/evdev/src/surface.rs | 64 | Policy: changes of a window's visibility the Linux surface-traits provider holds for a full lane. Changes of extent join the one that waits. Past it the oldest goes, so a consumer that read nothing for that long still ends with what the window is |
| Host lane records per pass | `RECORD_BURST` | hosts/linux/lane/src/provider.rs | 64 | Policy: records a provider's serve loop takes off one port or lane ring in one pass before going round the others, so one busy ring cannot hold up the rest |
| Host lane sockets held | `HELD_MAX` | hosts/linux/lane/src/open_set.rs | 1024 | Policy: listening and datagram sockets the runtime holds a descriptor of for its providers at once, over every lane, and never more than half of what its `RLIMIT_NOFILE` allows, so the node keeps descriptors for itself. A service past them is served as any other but ends with its provider, its consumer told |
| Host lane open items | `ITEMS_MAX` | hosts/linux/lane/src/runtime.rs | 131072 | Sanity bound: items the open sets of one provider's lanes hold together, twice the connections the largest provider serves (`MAX_CONNS_CAP`). A provider that states more is not keeping its word, and its lane is closed |
| Host lane take-up tries | `TAKE_UP_TRIES` | src/platform/linux/host_lane.rs | 2 | Policy: providers that may end, one after another, while they take up what an earlier one left open. What they were handed may be what ends them, so the next starts without it and the lanes are told it is gone |
| Host lane unread events | `UNREAD_MAX` | src/platform/linux/host_lane.rs | 1048576 | Policy: bytes of events that may wait in the runtime for a dynamic lane's consumer when a provider ends and the consumer still has some of an earlier one's to read. Past it the lane is closed, its events ending in error; however much one provider's end leaves, a consumer that reads is not held to it |
| `net.policy` tables (Linux host provider) | `POLICY_TABLES` | hosts/linux/net/src/tables.rs | 8 | Policy: the tables the Linux host net provider's store holds; a controller owns one; a REPLACE past them is `NO_SPACE`. The enforcer bindings (ATTACH) are as many. On bare metal the store is `ip`'s, sized from its params (`policy_store`) |
| `net.route` segments (Linux host provider) | `SEGMENTS` | hosts/linux/net/src/tables.rs | 16 | Policy: one per node is the common shape. A SEGMENTS replace past it is `NO_SPACE`. On bare metal the store is `ip`'s, sized from its params |
| `net.route` peer routes (Linux host provider) | `PEERS` | hosts/linux/net/src/tables.rs | 256 | Policy: one per other node. A ROUTES replace past it is `NO_SPACE` |
| `net.route` held addresses (Linux host provider) | `HELD` | hosts/linux/net/src/tables.rs | 256 | Policy: service addresses. A HOLD replace past it is `NO_SPACE` |
| `net.policy` table rules (Linux host provider) | `POLICY_TABLE_BYTES` | hosts/linux/net/src/tables.rs | 8192 | Policy: ~500 filter rules, or ~40 fully loaded services' DNAT with their backends. A REPLACE of more is `NO_SPACE` |

## Machine-checked block

The rows above restated in the form the gate reads,
`NAME | source path | right-hand side | profile`, as in the project register.

```limit-register
TAG_MAX | hosts/linux/net/src/instance.rs | 32 | *
STEM_MAX | hosts/linux/net/src/instance.rs | 6 | *
RULE_PRIORITY_MAIN | hosts/linux/net/src/instance.rs | 32766 | *
POLICY_TABLES | hosts/linux/net/src/tables.rs | 8 | *
POLICY_TABLE_BYTES | hosts/linux/net/src/tables.rs | 8192 | *
SEGMENTS | hosts/linux/net/src/tables.rs | 16 | *
PEERS | hosts/linux/net/src/tables.rs | 256 | *
HELD | hosts/linux/net/src/tables.rs | 256 | *
DG_REPLY_FROM_MAX | hosts/linux/net/src/sockets.rs | 64 | *
MAX_OPEN_FILES | src/platform/linux/providers.rs | 256 | *
FLUSH_THREADS | src/platform/linux/flush.rs | 32 | *
LINUX_FS_PATH_MAX | src/platform/linux/providers.rs | 255 | *
MAX_PROCS | src/platform/linux/providers.rs | 8 | *
MAX_CONNS_CAP | hosts/linux/net/src/sockets.rs | 65535 | *
MAX_CONNS_MIN | hosts/linux/net/src/sockets.rs | 2 | *
MAX_CONNS_DEFAULT | hosts/linux/net/src/sockets.rs | 128 | *
CMD_MAX | hosts/linux/net/src/sockets.rs | 49152 | *
WRITE_BUF_DEFAULT | hosts/linux/net/src/sockets.rs | 256 * 1024 | *
CLOSED_UNREAD_MAX | hosts/linux/net/src/sockets.rs | std::time::Duration::from_secs(60) | *
PENDING_CTRL_CAP | hosts/linux/net/src/sockets.rs | 256 | *
CTRL_FRAME_MAX | hosts/linux/net/src/sockets.rs | 3 + fluxor_abi::contracts::net::net_proto::PEER_LEN | *
DNS_CACHE_SLOTS | hosts/linux/net/src/sockets.rs | 32 | *
MAX_DIAL_CANDIDATES | hosts/linux/net/src/sockets.rs | 4 | *
PER_TICK_ACCEPT_BUDGET | hosts/linux/net/src/sockets.rs | 32 | *
MAX_LANES | hosts/linux/net/src/sockets.rs | 256 | *
DG_ENDPOINT_SLOTS | hosts/linux/net/src/sockets.rs | 255 | *
INBOX_RECORDS | hosts/linux/net/src/sockets.rs | 32 | *
GRANTS_MAX | src/platform/linux/host_lane.rs | 512 | *
PORT_RECORD_MAX | src/platform/linux/host_lane.rs | 16 << 20 | *
WAITING_MAX | hosts/linux/evdev/src/gamepad.rs | 64 | *
WAITING_MAX | hosts/linux/evdev/src/keyboard.rs | 256 | *
WAITING_MAX | hosts/linux/evdev/src/surface.rs | 64 | *
RECORD_BURST | hosts/linux/lane/src/provider.rs | 64 | *
HELD_MAX | hosts/linux/lane/src/open_set.rs | 1024 | *
ITEMS_MAX | hosts/linux/lane/src/runtime.rs | 1 << 17 | *
TAKE_UP_TRIES | src/platform/linux/host_lane.rs | 2 | *
UNREAD_MAX | src/platform/linux/host_lane.rs | 1 << 20 | *
sandbox_range | targets/host/linux.toml | 4096 | *
wait_set_max | targets/host/linux.toml | 62 | *
USER_DB_MAX | hosts/linux/workload/src/plan.rs | 4 << 20 | *
DEV_SIZE | hosts/linux/workload/src/plan.rs | 64 << 10 | *
DEV_INODES | hosts/linux/workload/src/plan.rs | 1024 | *
DEV_SHM_DEFAULT | hosts/linux/workload/src/plan.rs | 64 << 20 | *
SLICE | hosts/linux/workload/src/plan.rs | 65536 | *
SLOTS_MAX | hosts/linux/workload/src/serve.rs | 1 << SLOT_BITS | *
SESSIONS_MAX | hosts/linux/workload/src/serve.rs | 256 | *
MAX_JOBS | hosts/linux/volume/src/mount.rs | 16 | *
MAX_JOBS_PER_CALLER | hosts/linux/volume/src/mount.rs | 4 | *
STACK_DEPTH | hosts/linux/volume/src/mount.rs | 8 | *
PROJECTION_MEMORY_DEFAULT | hosts/linux/volume/src/mount.rs | 64 << 20 | *
PROJECTION_MEMORY_MAX | hosts/linux/volume/src/mount.rs | 1 << 30 | *
```

Constants in these files shaped like ceilings that are not resource
decisions, each with the reason it is not a row:

```limit-register-exempt
OUT_MAX_RECORD | hosts/linux/net/src/sockets.rs | mirror of the linux_net manifest's `net_out` `max_record`: one MSS of `MSG_DATA`, an IPv4 `MSG_DG_RX_FROM` of 1472
IN_ACCEPTS_RECORD | hosts/linux/net/src/sockets.rs | derived: the command scratch `CMD_MAX` plus the frame header, the linux_net manifest's `net_in` `accepts_record`
MAX | hosts/linux/lane/src/runtime.rs | a time, not a ceiling: the longest wait between two starts of a provider that keeps ending (`Restart`)
SEND_BLOCK_MAX | hosts/linux/net/src/sockets.rs | bound of the net contract's `u32` stream limits, which read a limit 2^31 or more ahead as none: holds the send block below it whatever `write_buf_kib` says
BUTTONS | hosts/linux/evdev/src/gamepad.rs | format: the buttons a gamepad record has a bit for, `BTN_CENTRE` the last, not a capacity
```
