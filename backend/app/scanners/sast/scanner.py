import ast
import json
import os
import re
import shutil
import subprocess
import time
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Tuple

from app.models.enums import Confidence, FindingSource, Severity, ValidationStatus
from app.scanners.interfaces.base import NormalizedFinding, ScannerExecutionResult, ScannerLimitation

DEFAULT_RULES_PATH = Path(__file__).resolve().parent / "rules" / "securescan_default.yaml"

SECRET_PATTERNS: List[Tuple[str, re.Pattern[str], Severity, str]] = [
    ("Hardcoded AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), Severity.CRITICAL, "CWE-798"),
    ("Hardcoded Private Key Material", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), Severity.CRITICAL, "CWE-798"),
    (
        "Hardcoded Generic Secret Assignment",
        re.compile(r"""(?i)\b(?:api_key|secret_key|jwt_secret|db_password|password)\s*=\s*["'][^"']{8,}["']"""),
        Severity.HIGH,
        "CWE-798",
    ),
]


def safe_extract_zip(zip_path: Path, dest_dir: Path, max_files: int = 5000, max_uncompressed_mb: int = 100) -> None:
    """Safely extract a ZIP archive preventing ZipSlip path traversal and zip bombs."""
    total_size = 0
    limit_bytes = max_uncompressed_mb * 1024 * 1024
    dest_resolved = dest_dir.resolve()
    with zipfile.ZipFile(zip_path, "r") as zf:
        infos = zf.infolist()
        if len(infos) > max_files:
            raise ValueError(f"Archive contains too many entries ({len(infos)} > {max_files})")
        for info in infos:
            if info.is_dir():
                continue
            total_size += info.file_size
            if total_size > limit_bytes:
                raise ValueError("Archive uncompressed size exceeds safety limit")
            target_path = (dest_resolved / info.filename).resolve()
            if not str(target_path).startswith(str(dest_resolved) + os.sep):
                raise ValueError(f"Blocked ZipSlip path traversal entry: {info.filename}")
            target_path.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as src, open(target_path, "wb") as dst:
                shutil.copyfileobj(src, dst)


def _count_source_files(source_dir: Path) -> int:
    count = 0
    for path in source_dir.rglob("*"):
        if not path.is_file():
            continue
        if any(part in (".git", "node_modules", ".venv", "__pycache__") for part in path.parts):
            continue
        count += 1
    return count


class SastScanner:
    """Runs Semgrep (when installed) plus deterministic Python AST & secret checks in an isolated directory."""

    def scan_directory(self, source_dir: Path, project_label: str) -> ScannerExecutionResult:
        semgrep_bin = shutil.which("semgrep") or str(Path(os.sys.executable).parent / "semgrep")
        if Path(semgrep_bin).exists() or shutil.which("semgrep"):
            resolved_bin = shutil.which("semgrep") or semgrep_bin
            return self._run_semgrep(resolved_bin, source_dir, project_label)

        res = self._run_builtin_ast_and_secret_scan(source_dir, project_label)
        res.limitations.append(
            ScannerLimitation(
                scanner="Semgrep",
                reason="Semgrep CLI binary is not installed in the worker environment",
                impact="Executed SecureScan built-in Python AST & secret static analyzer instead of Semgrep rulesets.",
            )
        )
        return res

    def _run_semgrep(self, semgrep_bin: str, source_dir: Path, project_label: str) -> ScannerExecutionResult:
        res = ScannerExecutionResult(scanner_name="Semgrep")
        t0 = time.monotonic()
        scan_errors: List[str] = []
        files_scanned = _count_source_files(source_dir)
        exit_status = -1

        try:
            ver_proc = subprocess.run([semgrep_bin, "--version"], capture_output=True, text=True, timeout=15)
            res.scanner_version = ver_proc.stdout.strip() or "unknown"

            config_arg = str(DEFAULT_RULES_PATH) if DEFAULT_RULES_PATH.exists() else "auto"
            proc = subprocess.run(
                [
                    semgrep_bin,
                    "scan",
                    "--config",
                    config_arg,
                    "--json",
                    "--no-git-ignore",
                    "--quiet",
                    str(source_dir),
                ],
                capture_output=True,
                text=True,
                timeout=300,
                env={**os.environ, "SEMGREP_SEND_METRICS": "off"},
            )
            exit_status = proc.returncode
            if proc.stderr.strip():
                scan_errors.append(proc.stderr.strip()[:500])

            data = json.loads(proc.stdout or "{}")
            scanned_paths = data.get("paths", {}).get("scanned")
            if isinstance(scanned_paths, list):
                files_scanned = len(scanned_paths)

            for err_item in data.get("errors", []):
                scan_errors.append(str(err_item.get("message") or err_item)[:300])

            sev_map = {"ERROR": Severity.HIGH, "WARNING": Severity.MEDIUM, "INFO": Severity.LOW}
            for item in data.get("results", []):
                extra = item.get("extra", {})
                rel_path = os.path.relpath(item.get("path", ""), source_dir)
                meta = extra.get("metadata", {}) or {}
                cwe_raw = meta.get("cwe")
                cwe_id = cwe_raw[0] if isinstance(cwe_raw, list) and cwe_raw else (cwe_raw if isinstance(cwe_raw, str) else None)
                owasp_raw = meta.get("owasp")
                owasp_cat = owasp_raw[0] if isinstance(owasp_raw, list) and owasp_raw else (owasp_raw if isinstance(owasp_raw, str) else None)
                res.findings.append(
                    NormalizedFinding(
                        title=f"SAST: {item.get('check_id', 'Security Rule Match')}",
                        category="Static Application Security Testing (SAST)",
                        source_type=FindingSource.SAST,
                        affected_url=f"source://{project_label}/{rel_path}",
                        severity=sev_map.get(str(extra.get("severity", "WARNING")).upper(), Severity.MEDIUM),
                        confidence=Confidence.HIGH if config_arg != "auto" else Confidence.MEDIUM,
                        cwe_id=cwe_id,
                        owasp_category=owasp_cat,
                        description=str(extra.get("message") or "Semgrep rule match"),
                        impact="Potential insecure code pattern detected via static analysis.",
                        remediation="Refactor the flagged code pattern following secure coding standards.",
                        scanner_name="Semgrep",
                        scanner_version=res.scanner_version,
                        file_path=rel_path,
                        line_number=item.get("start", {}).get("line"),
                        scanner_evidence=f"Rule {item.get('check_id')} matched at line {item.get('start', {}).get('line')}",
                        suggested_status=ValidationStatus.POTENTIAL,
                    )
                )

            # Also run secret pattern scan for generic secrets not covered by rule regex
            builtin = self._run_builtin_ast_and_secret_scan(source_dir, project_label, secrets_only=True)
            existing_locs = {(f.file_path, f.line_number, f.cwe_id) for f in res.findings}
            for bf in builtin.findings:
                if (bf.file_path, bf.line_number, bf.cwe_id) not in existing_locs:
                    res.findings.append(bf)
        except Exception as exc:
            scan_errors.append(str(exc))
            res.limitations.append(
                ScannerLimitation(
                    scanner="Semgrep",
                    reason=f"Semgrep execution failed: {exc}",
                    impact="SAST analysis via Semgrep did not complete.",
                )
            )

        duration_ms = int((time.monotonic() - t0) * 1000)
        res.metadata = {
            "tool": "semgrep",
            "tool_version": res.scanner_version,
            "exit_status": exit_status,
            "execution_duration_ms": duration_ms,
            "files_scanned": files_scanned,
            "findings_count": len(res.findings),
            "scan_errors": scan_errors,
        }
        return res

    def _run_builtin_ast_and_secret_scan(
        self, source_dir: Path, project_label: str, *, secrets_only: bool = False
    ) -> ScannerExecutionResult:
        t0 = time.monotonic()
        res = ScannerExecutionResult(
            scanner_name="SecureScan Built-in SAST (Python AST & Secrets)",
            scanner_version="1.1.0",
        )
        files_scanned = 0
        for path in source_dir.rglob("*"):
            if not path.is_file() or path.stat().st_size > 2 * 1024 * 1024:
                continue
            if any(part in (".git", "node_modules", ".venv", "__pycache__") for part in path.parts):
                continue
            files_scanned += 1
            rel = os.path.relpath(path, source_dir)
            try:
                content = path.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue

            for line_no, line in enumerate(content.splitlines(), start=1):
                for title, rx, sev, cwe in SECRET_PATTERNS:
                    if rx.search(line):
                        res.findings.append(
                            NormalizedFinding(
                                title=f"SAST: {title}",
                                category="Hardcoded Secrets",
                                source_type=FindingSource.SAST,
                                affected_url=f"source://{project_label}/{rel}",
                                severity=sev,
                                confidence=Confidence.MEDIUM,
                                cwe_id=cwe,
                                owasp_category="A07:2021 - Identification and Authentication Failures",
                                description=f"Potential hardcoded credential or secret detected in `{rel}` at line {line_no}.",
                                impact="Credentials stored in source code can be compromised by anyone with repository access.",
                                remediation="Remove hardcoded secrets from source code, rotate exposed credentials, and load secrets from environment variables or a secret manager.",
                                scanner_name=res.scanner_name,
                                scanner_version=res.scanner_version,
                                file_path=rel,
                                line_number=line_no,
                                scanner_evidence=f"Pattern '{title}' matched on line {line_no} (value redacted)",
                                suggested_status=ValidationStatus.NEEDS_MANUAL_REVIEW,
                            )
                        )

            if not secrets_only and path.suffix == ".py":
                self._scan_python_ast(content, rel, project_label, res)

        res.metadata = {
            "tool": "securescan-builtin-sast",
            "tool_version": res.scanner_version,
            "exit_status": 0,
            "execution_duration_ms": int((time.monotonic() - t0) * 1000),
            "files_scanned": files_scanned,
            "findings_count": len(res.findings),
            "scan_errors": [],
        }
        return res

    def _scan_python_ast(self, code: str, rel_path: str, project_label: str, res: ScannerExecutionResult) -> None:
        try:
            tree = ast.parse(code)
        except SyntaxError:
            return

        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                func_name = ""
                if isinstance(node.func, ast.Name):
                    func_name = node.func.id
                elif isinstance(node.func, ast.Attribute):
                    if isinstance(node.func.value, ast.Name):
                        func_name = f"{node.func.value.id}.{node.func.attr}"
                    else:
                        func_name = node.func.attr

                if func_name in ("eval", "exec"):
                    res.findings.append(
                        NormalizedFinding(
                            title=f"SAST: Dynamic Code Execution via `{func_name}()`",
                            category="Code Injection Risk",
                            source_type=FindingSource.SAST,
                            affected_url=f"source://{project_label}/{rel_path}",
                            severity=Severity.HIGH,
                            confidence=Confidence.MEDIUM,
                            cwe_id="CWE-95",
                            owasp_category="A03:2021 - Injection",
                            description=f"`{func_name}()` executes arbitrary Python code strings and is dangerous if any input is user-influenced.",
                            impact="Arbitrary code execution if untrusted input reaches this sink.",
                            remediation="Replace dynamic code execution with safe structured parsing (e.g., `ast.literal_eval` or explicit dispatch maps).",
                            scanner_name=res.scanner_name,
                            scanner_version=res.scanner_version,
                            file_path=rel_path,
                            line_number=node.lineno,
                            scanner_evidence=f"AST Call `{func_name}` at line {node.lineno}",
                            suggested_status=ValidationStatus.NEEDS_MANUAL_REVIEW,
                        )
                    )
                elif func_name in ("pickle.loads", "pickle.load"):
                    res.findings.append(
                        NormalizedFinding(
                            title=f"SAST: Unsafe Deserialization via `{func_name}()`",
                            category="Insecure Deserialization",
                            source_type=FindingSource.SAST,
                            affected_url=f"source://{project_label}/{rel_path}",
                            severity=Severity.HIGH,
                            confidence=Confidence.HIGH,
                            cwe_id="CWE-502",
                            owasp_category="A08:2021 - Software and Data Integrity Failures",
                            description="`pickle` deserialization can execute arbitrary code when processing untrusted data.",
                            impact="Remote code execution if attacker-controlled bytes are deserialized.",
                            remediation="Use safe serialization formats such as JSON or validated Pydantic models.",
                            scanner_name=res.scanner_name,
                            scanner_version=res.scanner_version,
                            file_path=rel_path,
                            line_number=node.lineno,
                            scanner_evidence=f"AST Call `{func_name}` at line {node.lineno}",
                            suggested_status=ValidationStatus.CONFIRMED,
                        )
                    )
                elif func_name.startswith("subprocess.") and any(
                    kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                    for kw in node.keywords
                ):
                    res.findings.append(
                        NormalizedFinding(
                            title=f"SAST: Subprocess Invocation with `shell=True` ({func_name})",
                            category="Command Injection Risk",
                            source_type=FindingSource.SAST,
                            affected_url=f"source://{project_label}/{rel_path}",
                            severity=Severity.HIGH,
                            confidence=Confidence.HIGH,
                            cwe_id="CWE-78",
                            owasp_category="A03:2021 - Injection",
                            description=f"`{func_name}(..., shell=True)` invokes the OS shell, risking command injection if arguments include user input.",
                            impact="Arbitrary OS command execution if untrusted data enters the command string.",
                            remediation="Pass an explicit argument list with `shell=False`.",
                            scanner_name=res.scanner_name,
                            scanner_version=res.scanner_version,
                            file_path=rel_path,
                            line_number=node.lineno,
                            scanner_evidence=f"AST Call `{func_name}(..., shell=True)` at line {node.lineno}",
                            suggested_status=ValidationStatus.CONFIRMED,
                        )
                    )
                elif func_name == "yaml.load" and not any(kw.arg == "Loader" for kw in node.keywords):
                    res.findings.append(
                        NormalizedFinding(
                            title="SAST: Unsafe `yaml.load()` Without SafeLoader",
                            category="Insecure Deserialization",
                            source_type=FindingSource.SAST,
                            affected_url=f"source://{project_label}/{rel_path}",
                            severity=Severity.HIGH,
                            confidence=Confidence.HIGH,
                            cwe_id="CWE-502",
                            description="Calling `yaml.load()` without `SafeLoader` can instantiate arbitrary Python objects.",
                            impact="Arbitrary code execution when parsing untrusted YAML.",
                            remediation="Use `yaml.safe_load()` instead of `yaml.load()`.",
                            scanner_name=res.scanner_name,
                            scanner_version=res.scanner_version,
                            file_path=rel_path,
                            line_number=node.lineno,
                            scanner_evidence=f"AST Call `yaml.load` without Loader at line {node.lineno}",
                            suggested_status=ValidationStatus.CONFIRMED,
                        )
                    )
