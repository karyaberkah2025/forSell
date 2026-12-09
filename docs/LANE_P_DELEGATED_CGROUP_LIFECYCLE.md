# Lane P delegated cgroup lifecycle

## Why StopUnit is not the complete termination operation

The run template uses `Delegate=yes` and `DelegateSubgroup=init`. Under systemd's delegation model, systemd manages the unit cgroup itself but does not manage the delegated descendant subtree. A successful `StopUnit` JobRemoved event and inactive/dead unit properties therefore do not, by themselves, prove that the worker subtree is empty.

## Enforced termination sequence

1. The TCB verifies the durable start-intent, enrollment signature, pinned Unit identity, cgroup root inode, and delegated-parent inode.
2. The TCB executes `StopUnit` and validates the correlated JobRemoved event.
3. While retaining the exact Unit reference, it validates the post-stop InvocationID, ControlGroup, ActiveState, SubState, Restart policy, and restart count.
4. The TCB checks the pinned cgroup root and parent identity. When the exact root still exists, it opens `cgroup.type` and `cgroup.kill` relative to the enrolled root directory FD, requires a domain cgroup, and writes `1\n` to `cgroup.kill`.
5. The TCB waits for independent reads from the pinned `cgroup.events`, `cgroup.procs`, `pids.current`, and `memory.events` descriptors. It accepts direct cleanup only when `populated=0`, `cgroup.procs` is empty, `pids.current=0`, and root/parent inode identities still match.
6. The anchored cleanup WAL and final observation must satisfy the existing attestation verifier. A missing permission, stale descriptor, changed inode, timeout, or unreadable process state remains BLOCKED.

If the exact cgroup root has already disappeared, the TCB does not recreate it and does not issue a path-based kill. Recovery is accepted only through the existing anchored StopUnit, post-stop, cleanup, and Unit-GC evidence.

## Authority boundary

The TCB remains a dedicated unprivileged service with `NoNewPrivileges=yes`, empty capability sets, and only the `frontier-backend` supplementary group. `ProtectControlGroups=no` removes the service's read-only cgroup mount; DAC permissions on systemd-delegated cgroups remain the write boundary. The controller writes only through the pinned directory FD associated with the signed enrollment. The backend and untrusted worker do not receive TCB StopUnit or cgroup-kill authority.

## Acceptance requirement

A source-pin pass or unit test is not runtime acceptance. Production acceptance still requires the disposable-host Lane P workflow to demonstrate a real worker execution, successful pinned `cgroup.kill`, `populated=0`, empty process enumeration, cgroup removal, valid TCB attestation, and cleanup of all probe-created resources.


## Delegated termination access

The run-unit `ExecStartPost` helper runs as `frontier-backend` and changes only
the group-write bit on that unit's own backend-owned `cgroup.kill` control file.
It verifies the exact unit cgroup membership, directory/control-file ownership,
device/inode identity, and `domain` cgroup type before changing permissions.
The unprivileged TCB has `frontier-backend` as a supplementary group, so it can
write the pinned termination file without capabilities. The worker runs with
cleared supplementary groups and is checked against every `cgroup.kill` DAC
entry as well as `cgroup.procs`; it must not gain this group-write permission.
