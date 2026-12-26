# arm64 QEMU TCG smoke verification

- Host path: `.87` Windows -> WSL2 Ubuntu-24.04 -> QEMU `virt` aarch64, TCG `-cpu max`, 4 vCPU / 3 GB RAM.
- Guest: Ubuntu 24.04.5 LTS, kernel `6.8.0-155-generic`, `aarch64`.
- Raw output: `smoke.txt` (SHA256 `db8ef7a2ad9813426d27f59ab51521b68582ec922b2a4ac3dfea9cb83cc2739e`).
- Binaries inside guest matched final closure SHA256:
  - `idleleo-linux-arm64`: `0a4e05fe0360e357afac53f28918642b4caa9346343ef60aa8857c7544f98bfa` (15,401,120 B)
  - `idleleo-recover-linux-arm64`: `5274d7837e10865ce9c7a5d8255f5511462f0a6109215dec3a38f2d53686f6ee` (5,767,328 B)
- Passed: `idleleo --version` rc=0 (`idleleo 0.3.0-rc.3-closure（Go）`), `idleleo --help` zh rc=0, `idleleo --lang en --help` rc=0, `idleleo-recover -h` rc=0.
- Not passed / not executed: deeper sandbox and recovery runs became unresponsive/timeouts under pure TCG; full F01–F28, install, and migration suites were not run on arm64. This is a native-binary smoke test only, not full arm64 functional qualification.
