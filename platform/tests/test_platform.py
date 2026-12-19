"""End-to-end verification tests for Virus detection system."""

from __future__ import annotations

import hashlib
import sys
import unittest
from pathlib import Path

import pymupdf as fitz
from fastapi.testclient import TestClient

PLATFORM_DIR = Path(__file__).resolve().parent.parent
if str(PLATFORM_DIR) not in sys.path:
    sys.path.insert(0, str(PLATFORM_DIR))

from app.main import app  # noqa: E402


def make_sample_pdf_bytes() -> bytes:
    doc = fitz.open()
    page = doc.new_page()
    page.insert_text((72, 72), "Virus detection system test document.")
    pdf_bytes = doc.tobytes()
    doc.close()
    return pdf_bytes


class PlatformTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.client_cm = TestClient(app)
        cls.client = cls.client_cm.__enter__()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.client_cm.__exit__(None, None, None)

    def test_01_landing_page_and_auth_guard(self) -> None:
        html = self.client.get("/")
        self.assertEqual(html.status_code, 200)
        self.assertIn("Virus detection system", html.text)
        self.assertIn("Log In", html.text)
        self.assertIn("Sign Up", html.text)
        self.assertIn("Profile", html.text)
        self.assertIn("Analysis Details", html.text)
        self.assertIn("Reports", html.text)
        self.assertIn("Platform User Accounts", html.text)
        self.assertIn("Change Password", html.text)
        self.assertNotIn("AI-Powered", html.text)
        self.assertNotIn("Trained AI Pipeline Benchmarks", html.text)
        self.assertNotIn("Admin@123", html.text)

        unauth = self.client.get("/api/dashboard")
        self.assertEqual(unauth.status_code, 401)

    def test_02_signup_profile_and_user_rbac(self) -> None:
        reg = self.client.post(
            "/api/auth/register",
            json={
                "username": "testuser1",
                "email": "testuser1@example.com",
                "password": "Password123",
            },
        )
        self.assertEqual(reg.status_code, 200, reg.text)
        body = reg.json()
        self.assertEqual(body["role"], "user")
        self.assertEqual(body["email"], "testuser1@example.com")

        # Profile endpoint
        me = self.client.get("/api/auth/me")
        self.assertEqual(me.status_code, 200)
        self.assertEqual(me.json()["username"], "testuser1")
        self.assertEqual(me.json()["email"], "testuser1@example.com")

        # Login via email
        self.client.post("/api/auth/logout")
        login_email = self.client.post(
            "/api/auth/login",
            json={"username": "testuser1@example.com", "password": "Password123"},
        )
        self.assertEqual(login_email.status_code, 200)
        self.assertEqual(login_email.json()["role"], "user")

        # User cannot access admin routes
        for admin_route in (
            "/api/incidents",
            "/api/quarantine",
            "/api/blocklist",
            "/api/audit",
            "/api/admin/users",
            "/api/ai-metrics",
        ):
            r = self.client.get(admin_route)
            self.assertEqual(r.status_code, 403, f"Expected 403 on {admin_route}, got {r.status_code}")

    def test_03_user_scan_hides_ai_and_escalates_to_admin(self) -> None:
        self.client.post(
            "/api/auth/login",
            json={"username": "testuser1", "password": "Password123"},
        )
        pdf_bytes = make_sample_pdf_bytes()
        r = self.client.post(
            "/api/scans/upload",
            files={"file": ("suspicious_check.pdf", pdf_bytes, "application/pdf")},
        )
        self.assertEqual(r.status_code, 200, r.text)
        scan = r.json()
        self.assertEqual(scan["detected_family"], "pdf")
        self.assertIn("user_findings", scan)
        self.assertGreater(len(scan["user_findings"]["reasons"]), 0)
        self.assertGreater(len(scan["user_findings"]["recommended_actions"]), 0)
        # User must NOT receive raw AI scores or SHAP breakdown
        self.assertNotIn("model_scores", scan)
        self.assertNotIn("shap_explanation", scan)
        self.assertNotIn("risk_score", scan)

        rep = self.client.get(f"/api/reports/{scan['id']}/pdf")
        self.assertEqual(rep.status_code, 200)
        self.assertTrue(rep.content.startswith(b"%PDF-"))

        # Admin logs in, sees user + dashboard total_users, and classifies incident as Safe
        self.client.post("/api/auth/login", json={"username": "admin", "password": "Admin@123"})
        dash = self.client.get("/api/dashboard")
        self.assertEqual(dash.status_code, 200)
        self.assertGreaterEqual(dash.json()["totals"]["total_users"], 3)

        users = self.client.get("/api/admin/users")
        self.assertEqual(users.status_code, 200)
        self.assertTrue(any(u["email"] == "testuser1@example.com" for u in users.json()))

        incs = self.client.get("/api/incidents").json()
        target = next((i for i in incs if i["scan_id"] == scan["id"]), None)
        self.assertIsNotNone(target)
        dec = self.client.post(
            f"/api/incidents/{target['id']}/review",
            json={"status": "MarkSafe", "notes": "Verified clean by admin"},
        )
        self.assertEqual(dec.status_code, 200)
        self.assertEqual(dec.json()["verdict"], "Benign")

        # User now sees Admin's Safe verdict
        self.client.post("/api/auth/login", json={"username": "testuser1", "password": "Password123"})
        updated = self.client.get(f"/api/scans/{scan['id']}").json()
        self.assertEqual(updated["verdict"], "Benign")

    def test_04_admin_blocklist_and_invalid_reject(self) -> None:
        self.client.post("/api/auth/login", json={"username": "admin", "password": "Admin@123"})
        bad = self.client.post(
            "/api/scans/upload",
            files={"file": ("not_pe.exe", b"plain text", "application/octet-stream")},
        )
        self.assertEqual(bad.status_code, 400)

        pdf_bytes = make_sample_pdf_bytes()
        sha = hashlib.sha256(pdf_bytes).hexdigest()
        bl = self.client.post("/api/blocklist", json={"sha256": sha, "reason": "Test block"})
        self.assertEqual(bl.status_code, 200)

        res = self.client.post(
            "/api/scans/upload",
            files={"file": ("blocked.pdf", pdf_bytes, "application/pdf")},
        )
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json()["verdict"], "Malicious")
        self.assertIn("internal_blocklist_hit", res.json()["static_indicators"])

        dash = self.client.get("/api/dashboard").json()
        self.assertIn("users", dash)
        self.assertIn("recent_incidents", dash)

    def test_05_change_password_for_user_and_admin(self) -> None:
        # Regular user changes password and logs in with new password
        self.client.post(
            "/api/auth/login",
            json={"username": "testuser1", "password": "Password123"},
        )
        bad_cp = self.client.post(
            "/api/auth/change-password",
            json={"current_password": "WrongPassword", "new_password": "NewPass123"},
        )
        self.assertEqual(bad_cp.status_code, 400)

        ok_cp = self.client.post(
            "/api/auth/change-password",
            json={"current_password": "Password123", "new_password": "NewPass123"},
        )
        self.assertEqual(ok_cp.status_code, 200)
        self.client.post("/api/auth/logout")
        relogin = self.client.post(
            "/api/auth/login",
            json={"username": "testuser1", "password": "NewPass123"},
        )
        self.assertEqual(relogin.status_code, 200)

        # Admin changes password and logs in with new password
        self.client.post("/api/auth/login", json={"username": "admin", "password": "Admin@123"})
        adm_cp = self.client.post(
            "/api/auth/change-password",
            json={"current_password": "Admin@123", "new_password": "AdminNew@123"},
        )
        self.assertEqual(adm_cp.status_code, 200)
        self.client.post("/api/auth/logout")
        adm_login = self.client.post(
            "/api/auth/login",
            json={"username": "admin", "password": "AdminNew@123"},
        )
        self.assertEqual(adm_login.status_code, 200)
        self.assertEqual(adm_login.json()["role"], "admin")


if __name__ == "__main__":
    unittest.main(verbosity=2)
