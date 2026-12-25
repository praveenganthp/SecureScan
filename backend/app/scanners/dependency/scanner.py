import json
import os
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any, Dict, List

from app.models.enums import Confidence, FindingSource, Severity, ValidationStatus
from app.scanners.interfaces.base import NormalizedFinding, ScannerExecutionResult, ScannerLimitation


class DependencyScanner:
    """Runs pip-audit and npm audit on isolated source directories without executing project code."""

    def scan_directory(self, source_dir: Path, project_label: str) -> ScannerExecutionResult:
        t0 = time.monotonic()
        res = ScannerExecutionResult(scanner_name="SCA Dependency Scanner (pip-audit / npm audit)")
        telemetry: Dict[str, Any] = {
            "tools": [],
            "packages_analyzed": 0,
            "execution_duration_ms": 0,
            "scan_errors": [],
        }
        found_manifest = False

        req_files = list(source_dir.rglob("requirements*.txt"))
        if req_files:
            found_manifest = True
            self._run_pip_audit(req_files, source_dir, project_label, res, telemetry)

        pkg_locks = list(source_dir.rglob("package-lock.json"))
        if pkg_locks:
            found_manifest = True
            self._run_npm_audit(pkg_locks, source_dir, project_label, res, telemetry)

        if not found_manifest:
            res.limitations.append(
                ScannerLimitation(
                    scanner="SCA Dependency Scanner",
                    reason="No requirements*.txt or package-lock.json manifests found in uploaded/cloned source",
                    impact="Software Composition Analysis (SCA) found no supported lockfiles to audit.",
                )
            )

        telemetry["execution_duration_ms"] = int((time.monotonic() - t0) * 1000)
        telemetry["findings_count"] = len(res.findings)
        res.metadata = telemetry
        return res

    def _run_pip_audit(
        self,
        req_files: List[Path],
        source_dir: Path,
        project_label: str,
        res: ScannerExecutionResult,
        telemetry: Dict[str, Any],
    ) -> None:
        pip_audit_bin = shutil.which("pip-audit") or str(Path(os.sys.executable).parent / "pip-audit")
        if not Path(pip_audit_bin).exists() and not shutil.which("pip-audit"):
            msg = "pip-audit executable is not installed"
            telemetry["scan_errors"].append(msg)
            res.limitations.append(
                ScannerLimitation(
                    scanner="pip-audit",
                    reason=msg,
                    impact="Python dependency vulnerability audit could not run.",
                )
            )
            return

        tool_version = "unknown"
        try:
            ver = subprocess.run([pip_audit_bin, "--version"], capture_output=True, text=True, timeout=10)
            tool_version = ver.stdout.strip() or "unknown"
        except Exception:
            pass

        for req in req_files[:5]:
            rel = os.path.relpath(req, source_dir)
            t_req = time.monotonic()
            try:
                proc = subprocess.run(
                    [pip_audit_bin, "-r", str(req), "--format", "json", "--progress-spinner", "off"],
                    capture_output=True,
                    text=True,
                    timeout=120,
                )
                pkgs_count = 0
                if proc.stdout.strip():
                    data = json.loads(proc.stdout)
                    deps = data.get("dependencies", []) if isinstance(data, dict) else data
                    pkgs_count = len(deps)
                    telemetry["packages_analyzed"] += pkgs_count
                    for dep in deps:
                        vulns = dep.get("vulns") or []
                        for v in vulns:
                            vuln_id = v.get("id") or "Unknown"
                            fix_vers = ", ".join(v.get("fix_versions") or [])
                            res.findings.append(
                                NormalizedFinding(
                                    title=f"Vulnerable Python Dependency: {dep.get('name')}=={dep.get('version')} ({vuln_id})",
                                    category="Vulnerable and Outdated Components",
                                    source_type=FindingSource.SCA,
                                    affected_url=f"sca://{project_label}/{rel}",
                                    severity=Severity.HIGH,
                                    confidence=Confidence.HIGH,
                                    cve_id=vuln_id if str(vuln_id).startswith("CVE-") else None,
                                    owasp_category="A06:2021 - Vulnerable and Outdated Components",
                                    description=str(v.get("description") or f"Known vulnerability {vuln_id} affecting {dep.get('name')} {dep.get('version')}."),
                                    impact="Known flaws in third-party dependencies can expose the application depending on usage context.",
                                    remediation=f"Upgrade `{dep.get('name')}` to fixed version(s): {fix_vers or 'latest patched release'}.",
                                    scanner_name="pip-audit",
                                    scanner_version=tool_version,
                                    file_path=rel,
                                    references=[f"https://osv.dev/vulnerability/{vuln_id}"],
                                    scanner_evidence=f"Package={dep.get('name')}=={dep.get('version')}, Advisory={vuln_id}",
                                    suggested_status=ValidationStatus.CONFIRMED,
                                )
                            )
                elif proc.stderr:
                    err_msg = f"pip-audit could not resolve {rel}: {proc.stderr.strip()[:300]}"
                    telemetry["scan_errors"].append(err_msg)
                    res.limitations.append(
                        ScannerLimitation(
                            scanner="pip-audit",
                            reason=err_msg,
                            impact="Python packages in this manifest were not audited.",
                        )
                    )

                telemetry["tools"].append(
                    {
                        "tool": "pip-audit",
                        "version": tool_version,
                        "manifest": rel,
                        "exit_status": proc.returncode,
                        "duration_ms": int((time.monotonic() - t_req) * 1000),
                        "packages_analyzed": pkgs_count,
                    }
                )
            except Exception as exc:
                err_msg = f"pip-audit failed on {rel}: {exc}"
                telemetry["scan_errors"].append(err_msg)
                res.limitations.append(
                    ScannerLimitation(
                        scanner="pip-audit",
                        reason=err_msg,
                        impact="Python dependency audit incomplete.",
                    )
                )

    def _run_npm_audit(
        self,
        pkg_locks: List[Path],
        source_dir: Path,
        project_label: str,
        res: ScannerExecutionResult,
        telemetry: Dict[str, Any],
    ) -> None:
        npm_bin = shutil.which("npm")
        if not npm_bin:
            msg = "npm CLI is not available"
            telemetry["scan_errors"].append(msg)
            res.limitations.append(
                ScannerLimitation(
                    scanner="npm audit",
                    reason=msg,
                    impact="JavaScript dependency audit could not execute.",
                )
            )
            return

        npm_version = "unknown"
        try:
            ver = subprocess.run([npm_bin, "--version"], capture_output=True, text=True, timeout=10)
            npm_version = ver.stdout.strip() or "unknown"
        except Exception:
            pass

        sev_map = {
            "critical": Severity.CRITICAL,
            "high": Severity.HIGH,
            "moderate": Severity.MEDIUM,
            "low": Severity.LOW,
            "info": Severity.INFO,
        }

        for lock in pkg_locks[:5]:
            rel = os.path.relpath(lock, source_dir)
            t_npm = time.monotonic()
            try:
                proc = subprocess.run(
                    [npm_bin, "audit", "--json", "--package-lock-only"],
                    cwd=str(lock.parent),
                    capture_output=True,
                    text=True,
                    timeout=90,
                )
                pkgs_count = 0
                if proc.stdout.strip():
                    data = json.loads(proc.stdout)
                    meta_deps = data.get("metadata", {}).get("dependencies", {})
                    pkgs_count = int(meta_deps.get("total", 0)) if isinstance(meta_deps, dict) else 0
                    telemetry["packages_analyzed"] += pkgs_count
                    vulns = data.get("vulnerabilities", {})
                    for pkg_name, info in vulns.items():
                        sev = sev_map.get(str(info.get("severity", "moderate")).lower(), Severity.MEDIUM)
                        via = info.get("via") or []
                        advisory_title = pkg_name
                        cwe_id = None
                        ref_urls: List[str] = []
                        for item in via:
                            if isinstance(item, dict):
                                advisory_title = item.get("title") or advisory_title
                                if item.get("url"):
                                    ref_urls.append(str(item["url"]))
                                cwes = item.get("cwe") or []
                                if cwes:
                                    cwe_id = str(cwes[0])
                        res.findings.append(
                            NormalizedFinding(
                                title=f"Vulnerable NPM Package: {pkg_name} — {advisory_title}",
                                category="Vulnerable and Outdated Components",
                                source_type=FindingSource.SCA,
                                affected_url=f"sca://{project_label}/{rel}",
                                severity=sev,
                                confidence=Confidence.HIGH,
                                cwe_id=cwe_id,
                                owasp_category="A06:2021 - Vulnerable and Outdated Components",
                                description=f"npm audit flagged `{pkg_name}` ({info.get('range', 'installed range')}) as vulnerable.",
                                impact="Known vulnerability in JavaScript dependency tree.",
                                remediation="Update the affected package and regenerate package-lock.json (`npm audit fix` or targeted upgrade).",
                                scanner_name="npm audit",
                                scanner_version=npm_version,
                                file_path=rel,
                                references=ref_urls,
                                scanner_evidence=f"npm audit severity={info.get('severity')}, range={info.get('range')}",
                                suggested_status=ValidationStatus.CONFIRMED,
                            )
                        )
                telemetry["tools"].append(
                    {
                        "tool": "npm audit",
                        "version": npm_version,
                        "manifest": rel,
                        "exit_status": proc.returncode,
                        "duration_ms": int((time.monotonic() - t_npm) * 1000),
                        "packages_analyzed": pkgs_count,
                    }
                )
            except Exception as exc:
                err_msg = f"npm audit failed on {rel}: {exc}"
                telemetry["scan_errors"].append(err_msg)
                res.limitations.append(
                    ScannerLimitation(
                        scanner="npm audit",
                        reason=err_msg,
                        impact="JavaScript dependency audit incomplete.",
                    )
                )
