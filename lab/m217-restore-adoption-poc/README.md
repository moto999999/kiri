# M2.17 restore-adoption PoC lab

Disposable-VM proof/disproof of the standalone restore adoption
architecture with CRIU 4.3.1. Report:
`docs/native-cri/checkpoint-restore-adoption-poc-report.md`
(conclusion: CONDITIONAL GO under redesign conditions C1–C6).

Run (fresh disposable VM, all phases):

```bash
KIRI_LAB_APPROVED=1 M217_FRESH=1 ./lab/m217-restore-adoption-poc/run-m217.sh
```

Phases (`M217_PHASES`): `clone` (clone3 CLONE_PARENT|CLONE_PIDFD
semantics), `synth` (synthetic CRIU images: RPC restore, freeze,
fault matrix, helpers), `real` (fresh M2.15 capture restored by the
harness), `systemd` (KillMode=mixed supervisor→agent→guardian).

Contents:

- `run-m217.sh` — host orchestrator (VM only; CRIU never runs on host)
- `scripts/guest-01-criu-build.sh` — guest CRIU 4.3.1 build, protoc
  RPC generation from the built tree, launcher/fast-stop builds
- `scripts/guest-02-m217.sh` — guest driver (all phases + judges)
- `scripts/m217_harness.py` — agent-like parent + guardian +
  CRIU swrk RPC client + census/freeze/empty-proof + scenarios
- `scripts/fast_stop.c` — native-speed guardian sidecar: ctrl HUP →
  pidfd SIGSTOP/freeze/SIGKILL/cgroup.kill (wins the pre-resume
  agent-death race 5/5; the Python guardian loses by one tick)
- `scripts/clone_parent_poc.py` — standalone clone3 semantics tests
- `scripts/m217_launcher.c` — pre-exec launcher (rprivate, gate, log)
- `scripts/synth_dump.py`, `workload2.c`, `umount_helper.c`,
  `set_sid_exec.c` — synthetic dump setup
- `evidence/` — curated logs/summaries from the final fresh run
  (`RESULT_OK`); bulky per-run output stays in `logs/` (ignored)
