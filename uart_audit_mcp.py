import json
import re
import shlex
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import serial
from mcp import MCPServer

mcp = MCPServer("uart-audit")
ser: Optional[serial.Serial] = None


@dataclass
class CheckResult:
    check_id: str
    title: str
    severity: str
    hypothesis: str
    command: str
    rationale: str
    status: str
    evidence: str
    recommendation: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "check_id": self.check_id,
            "title": self.title,
            "severity": self.severity,
            "hypothesis": self.hypothesis,
            "command": self.command,
            "rationale": self.rationale,
            "status": self.status,
            "evidence": self.evidence,
            "recommendation": self.recommendation,
        }


SECURITY_CHECKS: List[Dict[str, str]] = [
    {
        "check_id": "AUTH-001",
        "title": "Root login shell presence",
        "severity": "medium",
        "hypothesis": "Direct root account access may be enabled.",
        "command": "grep '^root:' /etc/passwd",
        "rationale": "Root account configuration can indicate weak access control defaults.",
        "recommendation": "Use non-root administrative accounts and lock root interactive login where possible.",
    },
    {
        "check_id": "AUTH-002",
        "title": "Empty password hashes",
        "severity": "critical",
        "hypothesis": "Accounts may exist without proper password hashes.",
        "command": "awk -F: '($2==\"\" || $2==\"!\") {print $1}' /etc/shadow 2>/dev/null",
        "rationale": "Empty or disabled hash states can expose insecure authentication paths.",
        "recommendation": "Ensure all local accounts are locked or have strong hashed credentials.",
    },
    {
        "check_id": "FS-001",
        "title": "World-writable files",
        "severity": "high",
        "hypothesis": "World-writable files or directories may enable privilege escalation.",
        "command": "find / -xdev -perm -0002 2>/dev/null | head -n 200",
        "rationale": "Insecure filesystem permissions can allow unauthorized modification.",
        "recommendation": "Remove world-write bits unless strictly required and monitor writable paths.",
    },
    {
        "check_id": "SVC-001",
        "title": "Insecure management services",
        "severity": "high",
        "hypothesis": "Cleartext remote management services may be running.",
        "command": "ps w | grep -E 'telnetd|ftpd|rshd|tftp' | grep -v grep",
        "rationale": "Legacy protocols can expose credentials and command streams.",
        "recommendation": "Disable insecure services and use hardened SSH alternatives.",
    },
    {
        "check_id": "NET-001",
        "title": "Open listening sockets",
        "severity": "medium",
        "hypothesis": "Unexpected network listeners may expose attack surface.",
        "command": "(ss -lntup 2>/dev/null || netstat -lntup 2>/dev/null)",
        "rationale": "Unexpected listening services may indicate insecure defaults.",
        "recommendation": "Restrict listening services to required interfaces and ports only.",
    },
    {
        "check_id": "BOOT-001",
        "title": "Kernel command line insecure flags",
        "severity": "high",
        "hypothesis": "Boot args may disable protections or enable debug shells.",
        "command": "cat /proc/cmdline 2>/dev/null",
        "rationale": "Insecure boot parameters can bypass normal security controls.",
        "recommendation": "Remove debug/init escape flags from production images.",
    },
]


def _safe_decode(raw: bytes) -> str:
    return raw.decode(errors="ignore").replace("\r", "")


def _append_evidence(audit: Dict[str, Any], item: Dict[str, Any]) -> None:
    audit.setdefault("transcript", []).append(item)


@mcp.tool(name="uart_connect")
def uart_connect(port: str = "/dev/ttyUSB0", baud: int = 115200, timeout: int = 2) -> Dict[str, Any]:
    global ser
    ser = serial.Serial(port, baudrate=baud, timeout=timeout)
    time.sleep(2)
    return {"status": "connected", "port": port, "baud": baud, "timeout": timeout}


@mcp.tool(name="uart_exec")
def uart_exec(cmd: str, read_delay: float = 1.0) -> Dict[str, Any]:
    global ser
    if not ser:
        return {"error": "Not connected"}

    ser.reset_input_buffer()
    ser.write((cmd.strip() + "\n").encode())
    time.sleep(read_delay)
    output = _safe_decode(ser.read_all())
    return {"cmd": cmd, "output": output}


@mcp.tool(name="dump_filesystem")
def dump_filesystem(path: str = "/", max_entries: int = 5000) -> Dict[str, Any]:
    cmd = f"find {shlex.quote(path)} -xdev 2>/dev/null | head -n {int(max_entries)}"
    result = uart_exec(cmd)
    lines = [line for line in result.get("output", "").splitlines() if line.strip()]
    return {"path": path, "count": len(lines), "files": lines}


@mcp.tool(name="find_credentials")
def find_credentials(path: str = "/", max_hits: int = 500) -> Dict[str, Any]:
    pattern = r"password|passwd|secret|token|apikey|api_key|private_key|BEGIN [A-Z ]+PRIVATE KEY"
    cmd = (
        f"grep -R -I -n -i -E {shlex.quote(pattern)} {shlex.quote(path)} "
        f"2>/dev/null | head -n {int(max_hits)}"
    )
    result = uart_exec(cmd)
    matches = [line for line in result.get("output", "").splitlines() if line.strip()]
    return {"path": path, "matches": matches, "count": len(matches)}


@mcp.tool(name="misconfig_check")
def misconfig_check() -> Dict[str, Any]:
    findings: List[Dict[str, Any]] = []
    for check in SECURITY_CHECKS:
        out = uart_exec(check["command"]).get("output", "")
        status = "finding" if out.strip() else "no_finding"

        if check["check_id"] == "BOOT-001" and out.strip():
            insecure = re.findall(r"(init=/bin/sh|single|debug|selinux=0|enforcing=0)", out)
            status = "finding" if insecure else "no_finding"
            out = f"cmdline={out.strip()} insecure_flags={','.join(insecure) if insecure else 'none'}"

        findings.append(
            CheckResult(
                check_id=check["check_id"],
                title=check["title"],
                severity=check["severity"],
                hypothesis=check["hypothesis"],
                command=check["command"],
                rationale=check["rationale"],
                status=status,
                evidence=out.strip(),
                recommendation=check["recommendation"],
            ).to_dict()
        )
    return {"findings": findings}


@mcp.tool(name="generate_report")
def generate_report(data: Dict[str, Any], filename: str = "uart_audit_report.json") -> Dict[str, Any]:
    data.setdefault("generated_at", datetime.now(timezone.utc).isoformat())
    path = Path(filename)
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return {"report_saved": str(path), "bytes": path.stat().st_size}


@mcp.tool(name="full_audit")
def full_audit(port: str = "/dev/ttyUSB0", baud: int = 115200) -> Dict[str, Any]:
    session: Dict[str, Any] = {
        "meta": {
            "target_port": port,
            "baud": baud,
            "framework": "MCP UART Audit",
            "hypothesis": "Device may expose insecure services, credentials, and weak filesystem permissions over UART shell.",
        }
    }

    session["connection"] = uart_connect(port=port, baud=baud)
    session["filesystem"] = dump_filesystem("/")
    session["credentials_scan"] = find_credentials("/")
    session["misconfigurations"] = misconfig_check()
    session["summary"] = {
        "total_checks": len(session["misconfigurations"]["findings"]),
        "findings": sum(1 for x in session["misconfigurations"]["findings"] if x["status"] == "finding"),
    }
    session["report"] = generate_report(session)
    return session


if __name__ == "__main__":
    mcp.run()
