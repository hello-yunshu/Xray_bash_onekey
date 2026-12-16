Round134 logrotate evidence

r134a: initial timer observation candidate and full gates passed. Its four PTY records are pre-review process evidence, not final UI copy.
r134b: independent-review fixes for partial failure reports, disable confirmation and text unknown state. Final PTY and gates are stored in this directory when complete.
Runtime facts: one disposable privileged Ubuntu 24.04 container with real systemd 255 and copied logrotate 3.22.0; no production VPS and no Xray traffic change in this container.
The high-frequency manual restart test hit systemd start-limit after six successful due rotations; reset-failed recovered it. This was induced by test frequency, not evidence of a product configuration failure.
