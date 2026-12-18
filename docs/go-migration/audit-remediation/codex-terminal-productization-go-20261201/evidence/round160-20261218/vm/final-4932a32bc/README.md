# Round160 VM re-run bound to product HEAD `4932a32bc`

This directory replaces the "post-evidence semantics are unit-tested only" note from the
previous round. The three semantics below were re-run inside a fresh QEMU VM, and every
raw command/output pair is in this directory.

## Environment

- Product binary: `idleleo`, `sha256=dc9e8c07849ccaf202f1c952380ca5f84da57465a76d6f3992aeb5b138a8fdfc`,
  built with `go build -trimpath` from `4932a32bc` (`vcs.modified=false`; rebuild log in
  `../build/rebuild-4932a32bc.log`). The VM run used exactly this binary.
- Xray: `26.11.9 676eaf6`, `sha256=e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d`.
- VM: Debian GNU/Linux 13 (trixie), `6.12.122+deb13-amd64`, systemd 257, QEMU TCG
  (no `/dev/kvm`). Full identities are in `00-environment.txt`.
- QEMU command line used on the host:

```
qemu-system-x86_64 -accel tcg,thread=multi -machine q35 -cpu max -m 2048 -smp 2 \
  -drive file=disk.raw,format=raw,if=virtio \
  -drive file=payload.iso,format=raw,if=virtio,readonly=on \
  -device virtio-rng-pci -nic user,hostfwd=tcp:127.0.0.1:2222-:22,model=virtio \
  -display none -serial unix:serial.sock,server,nowait -monitor none -no-reboot
```

The guest had no SSH server, so commands ran on the serial console; the binaries were
carried in a read-only ISO (`payload.iso`). `commands.txt` is the exact script the VM ran.

## Scenarios

1. **No-change edit on a legacy config** — `02-nochange.json`, `02-nochange-status.txt`:
   `freedomAllowRule="absent"`, `noChanges=true`, and the config SHA is identical before
   and after (`02-nochange-before-sha.txt` vs the after line in the status file).
2. **Real edit on the same legacy config** — `04-real-edit.json`, `04-warning.txt`,
   `04-backup-dirs.txt`, `04-backup-sha.txt`: the warning starts with
   `existing runtime config ... migrated`, names the backup directory, and ends with the
   `--no-freedom-allow-rule` opt-out. The backup `config.json` SHA equals the pre-edit
   config SHA, so the copy is byte-identical.
3. **`--keep-config` migration with an injected service start failure** —
   `03-rollback-install.err`, `03-rollback-status.txt`, `03-migrate-watch.log`,
   `03-systemctl-injected.log`: `systemctl restart xray` was made to fail by a wrapper at
   `/usr/local/sbin/systemctl` (first entry of the CLI's fixed PATH) that delegates every
   other verb to the real systemctl. The install exits 1, the config SHA is unchanged,
   and `find ... -name 'migrate-*'` is empty. The watchdog sampled the transient
   `migrate-20261218T143912` directory while it existed, proving rollback removed it.

`03-rollback-install.json` is intentionally empty: the install failed before it emitted a
JSON report; the failure text is in `03-rollback-install.err`.

## Verify

```sh
cd final-4932a32bc
sha256sum -c checksums.sha256
```
