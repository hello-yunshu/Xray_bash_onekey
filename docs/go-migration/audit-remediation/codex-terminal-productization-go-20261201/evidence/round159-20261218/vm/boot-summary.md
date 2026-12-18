# Round159 VM bootstrap (EMULATED_SYSTEMD_HOST)

- Date: 2026-12-18 (UTC evidence, Asia/Shanghai host)
- Host sandbox: Linux x86_64, no `/dev/kvm`, `CapBnd` without `CAP_SYS_ADMIN`, host PID 1 not systemd
- QEMU: `QEMU emulator version 10.0.13 (Debian 1:10.0.13+ds-0+deb13u1)` (apt `qemu-system-x86`, installed through the host HTTP proxy at `127.0.0.1:18080`)
- Image: `debian-13-genericcloud-amd64.qcow2`, 341,835,776 bytes
- Image SHA512 measured: `95353a3ba8480eb3560ccbb6cff82738d9d0fb066cc30fff9ce8d6978468f8cb82d5b935b8f150d3f481f33dba62be6b2236e7a79111e33569762269867a2e42`
- Official `SHA512SUMS` value: same → **MATCH=YES**
- Seed: NoCloud ISO (`xorriso`, volume `cidata`), user `qa`, key-only SSH, `NOPASSWD` sudo
- SSH key: `/tmp/r159/id_ed25519` (ephemeral, not archived)
- Boot command:

```
qemu-system-x86_64 -accel tcg,thread=multi -cpu max -m 2048 -smp 2 \
  -drive file=debian-13-genericcloud-amd64.qcow2,if=virtio,format=qcow2 \
  -drive file=seed.iso,media=cdrom,format=raw \
  -netdev user,id=n0,hostfwd=tcp:127.0.0.1:2222-:22 \
  -device virtio-net-pci,netdev=n0 -nographic -no-reboot
```

- Boot to SSH: **7 polling rounds × 5 s ≈ 35 s** (previous Round153 run: 40 s)
- Guest facts observed via SSH: `pid1=systemd`, `systemctl is-system-running` = `running`, `systemd-detect-virt` = `qemu`, `Debian GNU/Linux 13 (trixie)`, `6.12.122+deb13-cloud-amd64`, 2 vCPU, 1973 MiB RAM
- Guest network: direct `https://github.com` **times out**; with `http(s)_proxy=http://10.0.2.2:18082` both `cloud.debian.org` and `github.com` return **200**. The host runs a TCP forwarder `0.0.0.0:18082 → 127.0.0.1:18080` because QEMU slirp cannot reach the host loopback-only proxy.

Classification unchanged: **EMULATED_SYSTEMD_HOST** — real systemd on an emulated TCG machine, not a real VPS, no public CA, no public reachability.
