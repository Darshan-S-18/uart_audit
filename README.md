# UART Shell Linux Audit MCP

MCP server for IoT UART-shell auditing. Plug UART pins, connect USB adapter, run the server, and prompt your LLM client to execute repeatable audit tools.

## Features
- UART connect and command execution
- Filesystem inventory (bounded)
- Hardcoded credential scan
- Security misconfiguration checks with hypotheses and recommendations
- JSON report generation with timestamp
- Full one-shot audit tool (`full_audit`)

## Install
```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Run
```bash
python uart_audit_mcp.py
```

## Manual security test matrix (majority coverage)
Use these as prompt-driven/manual validations in addition to `full_audit`.

1. **Connection & shell stability**: reboot target, reconnect UART, validate shell prompt and command echo.
2. **Privilege model**: `id`, `whoami`, sudo availability, root shell restrictions.
3. **Credential exposure**: run `find_credentials` over `/etc`, `/home`, `/var` and spot-check false positives.
4. **Filesystem permission abuse**: write test file in every world-writable path and attempt symlink/hijack scenarios.
5. **Service exposure**: validate listeners map to expected services only; inspect init scripts for hidden daemons.
6. **Persistence vectors**: review `/etc/rc*`, cron entries, systemd units for malicious persistence.
7. **Boot security**: verify `/proc/cmdline` and bootloader config for debug/init bypass.
8. **Firmware secrets**: inspect keys/certs in `/etc/ssl`, `/data`, `/mnt` and check private key permissions.
9. **Log leakage**: inspect logs for tokens/passwords and PII (`/var/log`, app logs).
10. **Update mechanism**: check OTA scripts/binaries for signature verification enforcement.
11. **Kernel hardening**: collect `sysctl` posture (`kernel.kptr_restrict`, `dmesg_restrict`, ASLR).
12. **Container/chroot escapes** (if present): test namespace/cgroup boundaries.
13. **USB attack surface**: connect/disconnect malformed serial payload tests and monitor daemon behavior.
14. **DoS resilience**: send rapid command bursts and oversized input lines through UART.
15. **Evidence quality**: verify report completeness, UTC timestamp, and reproducibility metadata.

## Suggested MCP prompt
"Run `full_audit` on `/dev/ttyUSB0` and summarize critical/high findings with remediation ordered by exploitability."
