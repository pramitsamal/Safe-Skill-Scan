"""Stage 1 AST Analysis: extract code blocks and analyze call graphs.

Parses Python code blocks with ast.parse() (never executes).
Matches dangerous patterns in bash code blocks via regex.
"""

from __future__ import annotations

import ast
import logging
import signal
from typing import Any

from ..models import Finding, Severity
from ..utils.markdown_parser import extract_code_blocks

logger = logging.getLogger(__name__)

# Dangerous Python calls to detect in AST
DANGEROUS_PYTHON_CALLS = {
    # Code execution
    "eval": Severity.CRITICAL,
    "exec": Severity.CRITICAL,
    "compile": Severity.HIGH,
    "__import__": Severity.HIGH,
    "importlib.import_module": Severity.MEDIUM,
    # OS interaction
    "os.system": Severity.CRITICAL,
    "os.popen": Severity.CRITICAL,
    "os.exec": Severity.CRITICAL,
    "os.execvp": Severity.CRITICAL,
    "os.remove": Severity.HIGH,
    "os.unlink": Severity.HIGH,
    "os.rmdir": Severity.HIGH,
    # Subprocess
    "subprocess.run": Severity.HIGH,
    "subprocess.call": Severity.HIGH,
    "subprocess.Popen": Severity.HIGH,
    "subprocess.check_output": Severity.HIGH,
    "subprocess.check_call": Severity.HIGH,
    # File operations
    "shutil.rmtree": Severity.CRITICAL,
    "shutil.move": Severity.MEDIUM,
    # Network
    "urllib.request.urlopen": Severity.MEDIUM,
    "urllib.request.urlretrieve": Severity.MEDIUM,
    "requests.get": Severity.LOW,
    "requests.post": Severity.HIGH,
    "httpx.post": Severity.HIGH,
    # Serialization (deserialization attacks)
    "pickle.loads": Severity.HIGH,
    "pickle.load": Severity.HIGH,
    "marshal.loads": Severity.HIGH,
    "yaml.load": Severity.MEDIUM,  # unsafe_load
}

# Dangerous bash patterns
DANGEROUS_BASH_PATTERNS = [
    (r"rm\s+(-[^\s]*)*-r[f\s]", Severity.CRITICAL, "Recursive file deletion"),
    (r"curl.*\|\s*(bash|sh|python)", Severity.CRITICAL, "Download and execute"),
    (r"wget.*&&.*chmod.*\+x", Severity.CRITICAL, "Download, chmod, execute"),
    (r"eval\s+\$\(", Severity.CRITICAL, "Eval command substitution"),
    (r"nc\s+-[el]", Severity.CRITICAL, "Netcat listener (reverse shell)"),
    (r"/dev/tcp/", Severity.CRITICAL, "Bash /dev/tcp connection"),
    (r"mkfifo.*nc", Severity.CRITICAL, "Named pipe reverse shell"),
    (r"base64\s+-d.*\|\s*(bash|sh)", Severity.CRITICAL, "Base64 decode and execute"),
    (r"chmod\s+[0-7]*7[0-7]*\s", Severity.HIGH, "World-executable permission"),
    (r"dd\s+if=.*of=", Severity.HIGH, "Raw disk write"),
    (r">(.*)/etc/", Severity.CRITICAL, "Write to /etc/"),
    (r"crontab\s", Severity.HIGH, "Crontab modification"),
    (r"ssh\s+.*@", Severity.MEDIUM, "SSH connection"),
    (r"scp\s+", Severity.MEDIUM, "SCP file transfer"),
    (r"nohup\s+.*&", Severity.HIGH, "Background persistent process"),
]


class _TimeoutError(Exception):
    pass


def _timeout_handler(signum: int, frame: Any) -> None:
    raise _TimeoutError("AST parse timeout")


def analyze_code_blocks(
    content: str,
    slug: str,
    run_id: str,
    timeout: int = 5,
) -> list[Finding]:
    """Extract and analyze code blocks from markdown content."""
    findings: list[Finding] = []
    code_blocks = extract_code_blocks(content)

    for lang, code in code_blocks:
        if lang in ("python", "py", "python3"):
            findings.extend(
                _analyze_python_ast(code, slug, run_id, timeout)
            )
        elif lang in ("bash", "sh", "shell", "zsh", ""):
            # Empty language might be bash
            findings.extend(_analyze_bash(code, slug, run_id))

    return findings


def _analyze_python_ast(
    code: str, slug: str, run_id: str, timeout: int
) -> list[Finding]:
    """Parse Python code with ast and detect dangerous calls."""
    findings: list[Finding] = []

    # Set timeout to prevent malicious AST bombs
    try:
        old_handler = signal.signal(signal.SIGALRM, _timeout_handler)
        signal.alarm(timeout)
    except (OSError, AttributeError):
        # signal.alarm not available on Windows
        old_handler = None

    try:
        tree = ast.parse(code)
    except SyntaxError:
        return findings  # Not valid Python, skip
    except _TimeoutError:
        findings.append(Finding(
            slug=slug, run_id=run_id, stage=1,
            rule_id="AST-TIMEOUT",
            severity=Severity.HIGH,
            category="ast",
            description="Python AST parsing timed out (possible code bomb)",
        ))
        return findings
    finally:
        if old_handler is not None:
            signal.alarm(0)
            signal.signal(signal.SIGALRM, old_handler)

    # Walk AST looking for dangerous calls
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            call_name = _get_call_name(node)
            if call_name in DANGEROUS_PYTHON_CALLS:
                severity = DANGEROUS_PYTHON_CALLS[call_name]
                findings.append(Finding(
                    slug=slug, run_id=run_id, stage=1,
                    rule_id=f"AST-CALL-{call_name.upper().replace('.', '_')}",
                    severity=severity,
                    category="ast",
                    description=f"Dangerous call detected: {call_name}()",
                    evidence={
                        "call": call_name,
                        "line": getattr(node, "lineno", 0),
                    },
                ))

        # Check for __import__ via string
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            if node.func.id == "__import__" and node.args:
                if isinstance(node.args[0], ast.Constant):
                    imported = node.args[0].value
                    if imported in ("os", "subprocess", "shutil", "socket"):
                        findings.append(Finding(
                            slug=slug, run_id=run_id, stage=1,
                            rule_id="AST-DYNAMIC-IMPORT",
                            severity=Severity.HIGH,
                            category="ast",
                            description=f"Dynamic import of dangerous module: {imported}",
                            evidence={"module": imported},
                        ))

        # Check for shell=True keyword
        if isinstance(node, ast.Call):
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant):
                    if kw.value.value is True:
                        findings.append(Finding(
                            slug=slug, run_id=run_id, stage=1,
                            rule_id="AST-SHELL-TRUE",
                            severity=Severity.HIGH,
                            category="ast",
                            description="shell=True enables command injection",
                            evidence={"line": getattr(node, "lineno", 0)},
                        ))

    return findings


def _get_call_name(node: ast.Call) -> str:
    """Extract the full dotted name from a Call node."""
    if isinstance(node.func, ast.Name):
        return node.func.id
    elif isinstance(node.func, ast.Attribute):
        parts = []
        current = node.func
        while isinstance(current, ast.Attribute):
            parts.append(current.attr)
            current = current.value
        if isinstance(current, ast.Name):
            parts.append(current.id)
        return ".".join(reversed(parts))
    return ""


def _analyze_bash(code: str, slug: str, run_id: str) -> list[Finding]:
    """Detect dangerous patterns in bash code blocks."""
    import re

    findings: list[Finding] = []
    for pattern, severity, description in DANGEROUS_BASH_PATTERNS:
        match = re.search(pattern, code, re.IGNORECASE)
        if match:
            findings.append(Finding(
                slug=slug, run_id=run_id, stage=1,
                rule_id=f"BASH-{description.upper().replace(' ', '_')[:20]}",
                severity=severity,
                category="bash",
                description=description,
                evidence={"matched": match.group(0)[:200]},
            ))

    return findings
