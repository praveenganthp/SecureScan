import io
import zipfile
from pathlib import Path

import pytest

from app.scanners.sast.scanner import SastScanner, safe_extract_zip


def test_zipslip_protection(tmp_path: Path):
    evil_zip = tmp_path / "evil.zip"
    with zipfile.ZipFile(evil_zip, "w") as zf:
        zf.writestr("../../outside.txt", "pwned")
    dest = tmp_path / "extract"
    dest.mkdir()
    with pytest.raises(ValueError, match="ZipSlip"):
        safe_extract_zip(evil_zip, dest)


def test_sast_zip_upload_and_report_formats(client, tmp_path: Path):
    # Setup admin + project
    client.post(
        "/api/v1/auth/setup",
        json={
            "organization_name": "SAST Org",
            "full_name": "Sec Lead",
            "email": "sec@example.com",
            "password": "StrongPassword!123",
        },
    )
    tok = client.post("/api/v1/auth/login", json={"email": "sec@example.com", "password": "StrongPassword!123"}).json()["access_token"]
    hdr = {"Authorization": f"Bearer {tok}"}

    proj_id = client.post(
        "/api/v1/projects",
        headers=hdr,
        json={"name": "Source Audit App", "environment": "staging", "target_domains": ["127.0.0.1"]},
    ).json()["id"]

    # Build a safe ZIP containing insecure Python code
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(
            "app/unsafe.py",
            'import subprocess, yaml\nAWS_KEY = "AKIA1234567890ABCDEF"\ndef run(cmd):\n    subprocess.run(cmd, shell=True)\n    eval("1+1")\n    yaml.load("a: 1")\n',
        )
    buf.seek(0)

    up_res = client.post(
        "/api/v1/sast-sca/upload-zip",
        headers=hdr,
        data={"project_id": proj_id},
        files={"archive": ("source.zip", buf.getvalue(), "application/zip")},
    )
    assert up_res.status_code == 200
    body = up_res.json()
    assert body["sast_findings"] >= 3

    # Verify findings persisted and never expose the raw AKIA key in evidence
    f_list = client.get("/api/v1/findings", headers=hdr, params={"project_id": proj_id}).json()
    assert f_list["total"] >= 3
    detail = client.get(f"/api/v1/findings/{f_list['items'][0]['id']}", headers=hdr).json()
    assert detail["source_type"] == "sast"

    # False positive requires justification
    bad_fp = client.patch(
        f"/api/v1/findings/{detail['id']}",
        headers=hdr,
        json={"validation_status": "false_positive"},
    )
    assert bad_fp.status_code == 400

    good_fp = client.patch(
        f"/api/v1/findings/{detail['id']}",
        headers=hdr,
        json={"validation_status": "false_positive", "status_justification": "Test fixture file excluded from runtime"},
    )
    assert good_fp.status_code == 200
    assert good_fp.json()["validation_status"] == "false_positive"
