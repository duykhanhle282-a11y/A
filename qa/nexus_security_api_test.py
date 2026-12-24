#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
NEXUS AI v0.9.0 - Anti-Cheat Forensics: bộ kiểm thử REST API (Python + requests)
================================================================================

Kiểm thử các endpoint:
  GET  /health
  GET  /security/cases
  POST /security/incidents
  GET  /security/cases/{case_id}
  POST /security/cases/{case_id}/review
  POST /security/cases/{case_id}/request-revocation
  GET  /security/actions

Luồng chính (mỗi bước in PASS/FAIL riêng):
  S01  /health trả 200, JSON, version 0.9.0, external_model=false
  S02  GET /security/cases trả 200, JSON list; mỗi hồ sơ có id, case_ref, status, event_type hợp lệ
  S03  Tạo sự cố GIẢ LẬP (synthetic) -> hồ sơ phải ở trạng thái NEEDS_REVIEW
  S04  GET chi tiết hồ sơ -> NEEDS_REVIEW và nội dung khớp CHÍNH XÁC với payload đã gửi ở S03
  S05  Lọc ?status=NEEDS_REVIEW -> thấy hồ sơ vừa tạo
  S06  Hồ sơ không lộ định danh thô (chỉ lưu tham chiếu băm, cắt 16 ký tự)
  S07  Thu hồi TRƯỚC khi duyệt -> phải bị từ chối (409 case_not_confirmed), không tạo action
  S08  Duyệt xác nhận (decision=confirmed) -> hồ sơ CONFIRMED
  S09  Thu hồi SAU khi xác nhận -> chỉ được xếp hàng, status PENDING_INTEGRATION
  S10  GET /security/actions -> thấy action vừa xếp hàng, status PENDING_INTEGRATION
  S11  Thông điệp review và revocation không tuyên bố khóa/cấm/thu hồi/thực thi thật; revocation có "queued only"
  S12  Hồ sơ không tồn tại -> 404 VÀ detail đúng 'Security case not found' (404 chung hoặc endpoint lạ đều FAIL)

Ràng buộc an toàn:
  * Chỉ dùng dữ liệu tổng hợp, mọi giá trị có tiền tố "qa-synth" / "SYNTHETIC".
    Không dùng dữ liệu người chơi thật, không có IMEI, mật khẩu, hay API key thật.
  * Mặc định chỉ cho phép host cục bộ (127.0.0.1, localhost, ::1).
    Muốn trỏ tới host khác phải thêm --allow-remote, và CHỈ dùng cho môi trường
    thử nghiệm đã được phê duyệt. KHÔNG chạy lên production.
  * Script chỉ gọi HTTP API. Không sửa source code, không đọc/ghi/xóa database.
    Bản ghi synthetic được tạo ra vẫn nằm trong DB của môi trường test vì API
    không có endpoint xóa.
  * Script không gọi endpoint khóa/cấm/thu hồi thật. API chỉ xếp hàng PENDING_INTEGRATION.
  * --dry-run không nạp thư viện HTTP, không tạo Session, không gửi request nào.

Cấu hình:
  NEXUS_BASE_URL   Mặc định http://127.0.0.1:8765
  NEXUS_API_TOKEN  Chỉ cần khi server đặt NEXUS_API_TOKEN (để trống nếu không dùng).
                   Token không bao giờ được in ra màn hình.

Cách chạy:
  python3 nexus_security_api_test.py --dry-run
  python3 nexus_security_api_test.py
  python3 nexus_security_api_test.py --base-url http://127.0.0.1:8765 --timeout 10
  NEXUS_API_TOKEN='...' python3 nexus_security_api_test.py

Mã thoát: 0 = tất cả PASS, 1 = có ít nhất một FAIL, 2 = lỗi cấu hình.

Yêu cầu (chỉ khi chạy thật): Python 3.9+ và requests.
  Debian:  sudo apt install python3-requests   (hoặc: python3 -m pip install requests)
  Termux:  pkg install python && python -m pip install requests
"""

import argparse
import datetime as dt
import os
import re
import sys
import uuid
from urllib.parse import urlparse

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # hiển thị tiếng Việt đúng trên mọi terminal
except AttributeError:
    pass

# Thư viện HTTP được nạp muộn (xem load_http_client). Dry-run không bao giờ nạp nó.
requests = None

DEFAULT_BASE_URL = "http://127.0.0.1:8765"
LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}
EXPECTED_VERSION = "0.9.0"
VALID_CASE_STATUSES = {"NEEDS_REVIEW", "CONFIRMED", "DISMISSED"}
CASE_REF_RE = re.compile(r"NEXUS-[0-9A-F]{12}")
FINGERPRINT_RE = re.compile(r"[0-9a-f]{16}")
LIST_REQUIRED_KEYS = ("id", "case_ref", "status", "event_type")
CASE_NOT_FOUND_DETAIL = "Security case not found"

# Tuyên bố sai bị cấm TUYỆT ĐỐI trong thông điệp (không xét phủ định).
ABSOLUTE_CLAIM_PATTERNS = [
    r"\bbanned\b",
    r"\bplayer banned\b",
    r"\blocked\b",
    r"\bsuspended\b",
    r"\bpermanently disabled\b",
    r"\btoken revoked\b",
    r"\baccount locked\b",
    r"\brevoked successfully\b",
    r"đã khóa",
    r"đã bị khóa",
    r"bị khóa",
    r"khóa tài khoản",
    r"đã cấm",
    r"bị cấm",
    r"cấm tài khoản",
    r"đã ban\b",
    r"bị ban\b",
    r"đã thu hồi",
    r"bị thu hồi",
]
# Từ khóa thực thi/khóa/thu hồi: chỉ bị coi là sai khi câu chứa nó MÀ KHÔNG có phủ định.
EXECUTION_CLAIM_RE = re.compile(
    r"\b(revoked|revoke|executed|execute|completed|enforced|applied|ban|disabled|"
    r"terminated|deactivated|permanently|locked|suspended)\b|đã thực (thi|hiện)|đã áp dụng",
    re.IGNORECASE,
)
NEGATION_RE = re.compile(r"\b(no|not|none|nothing|never|without|cannot)\b|không|chưa|chẳng", re.IGNORECASE)


def ok(message):
    return True, message


def fail(message):
    return False, message


def is_positive_int(value):
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def load_http_client():
    """Nạp requests khi thật sự cần gửi HTTP. Ném ImportError nếu chưa cài."""
    global requests
    if requests is None:
        import requests as http_client
        requests = http_client
    return requests


def json_or_none(resp):
    try:
        return resp.json()
    except ValueError:
        return None


def status_problem(resp, expected):
    """Trả về chuỗi mô tả lỗi nếu HTTP status không đúng, ngược lại trả None."""
    if resp.status_code == expected:
        return None
    body = json_or_none(resp)
    detail = body.get("detail") if isinstance(body, dict) else None
    text = f"HTTP {resp.status_code} (kỳ vọng {expected})"
    if detail:
        text += f", detail={detail!r}"
    if resp.status_code == 401:
        text += " - kiểm tra NEXUS_API_TOKEN có khớp với server không"
    return text


def find_message_violations(text):
    """Trả về danh sách lý do nếu thông điệp tuyên bố hành động thật/sai."""
    violations = []
    for pattern in ABSOLUTE_CLAIM_PATTERNS:
        if re.search(pattern, text, flags=re.IGNORECASE):
            violations.append(f"cụm cấm '{pattern}'")
    for sentence in re.split(r"[.;!?,:\n]+", text):
        if EXECUTION_CLAIM_RE.search(sentence) and not NEGATION_RE.search(sentence):
            violations.append(f"câu khẳng định thực thi/khóa: '{sentence.strip()}'")
    return violations


class SecuritySuite:
    def __init__(self, base_url, token, timeout):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.token = token
        self.session = None           # chỉ được tạo khi chạy thật (xem _http)
        self.run_id = uuid.uuid4().hex[:10]
        self.raw_refs = []            # tham chiếu synthetic thô, dùng để kiểm tra không bị lộ
        self.sent_payload = None      # payload đã gửi ở S03, dùng để so khớp ở S04
        self.case_id = None
        self.case_ref = None
        self.revocation_action_id = None
        self.review_message = None    # None = chưa thu được thông điệp
        self.revocation_message = None
        self.unreachable = False
        self.results = []

    # ------------------------------------------------------------------ helpers
    def _http(self):
        """Khởi tạo HTTP client lần đầu tiên, chỉ khi có request thật cần gửi."""
        if self.session is None:
            client = load_http_client()
            self.session = client.Session()
            self.session.headers.update({"Accept": "application/json"})
            if self.token:
                self.session.headers["Authorization"] = "Bearer " + self.token
        return self.session

    def call(self, method, path, **kwargs):
        return self._http().request(method, self.base_url + path, timeout=self.timeout, **kwargs)

    def blocked_without_case(self):
        if self.case_id is None:
            return fail("bị chặn: bước S03 chưa tạo được case_id")
        return None

    def run_step(self, step_id, title, func):
        if self.unreachable:
            passed, detail = fail("bị chặn: không kết nối được tới server ở bước trước")
        else:
            try:
                passed, detail = func()
            except requests.exceptions.ConnectionError:
                self.unreachable = True
                passed, detail = fail(f"không kết nối được tới {self.base_url} - server đã chạy chưa?")
            except requests.exceptions.Timeout:
                passed, detail = fail(f"quá thời gian chờ ({self.timeout}s)")
            except requests.exceptions.RequestException as exc:
                passed, detail = fail(f"lỗi HTTP client: {type(exc).__name__}")
            except Exception as exc:  # lỗi trong chính script không được làm dừng cả bộ test
                passed, detail = fail(f"lỗi nội bộ của script: {type(exc).__name__}: {exc}")
        self.results.append((step_id, title, passed))
        print(f"[{'PASS' if passed else 'FAIL'}] {step_id}  {title}")
        print(f"          {detail}")

    def get_actions(self):
        resp = self.call("GET", "/security/actions")
        problem = status_problem(resp, 200)
        if problem:
            return None, problem
        body = json_or_none(resp)
        if not isinstance(body, list):
            return None, "GET /security/actions không trả về JSON list"
        return body, None

    # ------------------------------------------------------------------ steps
    def s01_health(self):
        resp = self.call("GET", "/health")
        problem = status_problem(resp, 200)
        if problem:
            return fail(problem)
        body = json_or_none(resp)
        if not isinstance(body, dict):
            return fail("body không phải JSON object")
        problems = []
        if body.get("ok") is not True:
            problems.append(f"ok={body.get('ok')!r} (kỳ vọng true)")
        if body.get("version") != EXPECTED_VERSION:
            problems.append(f"version={body.get('version')!r} (kỳ vọng {EXPECTED_VERSION!r})")
        if body.get("external_model") is not False:
            problems.append(f"external_model={body.get('external_model')!r} (kỳ vọng false)")
        if problems:
            return fail("; ".join(problems))
        return ok(f"HTTP 200, JSON hợp lệ, version={EXPECTED_VERSION}, external_model=false")

    def case_list_schema_problems(self, body):
        """Kiểm tra schema từng hồ sơ trong danh sách. Trả về danh sách lỗi (rỗng = đúng)."""
        problems = []
        seen_ids = set()
        for index, item in enumerate(body):
            if not isinstance(item, dict):
                problems.append(f"[{index}] không phải JSON object")
                continue
            missing = [key for key in LIST_REQUIRED_KEYS if key not in item]
            if missing:
                problems.append(f"[{index}] thiếu khóa {missing}")
                continue
            case_id = item["id"]
            if not is_positive_int(case_id):
                problems.append(f"[{index}] id={case_id!r} không phải số nguyên dương")
            elif case_id in seen_ids:
                problems.append(f"[{index}] id={case_id} bị trùng")
            else:
                seen_ids.add(case_id)
            ref = item["case_ref"]
            if not isinstance(ref, str) or not CASE_REF_RE.fullmatch(ref):
                problems.append(f"[{index}] case_ref={ref!r} sai định dạng NEXUS-XXXXXXXXXXXX")
            if item["status"] not in VALID_CASE_STATUSES:
                problems.append(f"[{index}] status={item['status']!r} không hợp lệ")
            if not isinstance(item["event_type"], str) or not item["event_type"].strip():
                problems.append(f"[{index}] event_type rỗng hoặc sai kiểu")
        return problems

    @staticmethod
    def summarize_problems(problems):
        shown = "; ".join(problems[:5]) + (" ..." if len(problems) > 5 else "")
        return f"{len(problems)} lỗi schema: {shown}"

    def s02_list_cases(self):
        resp = self.call("GET", "/security/cases")
        problem = status_problem(resp, 200)
        if problem:
            return fail(problem)
        body = json_or_none(resp)
        if not isinstance(body, list):
            return fail("body không phải JSON list")
        if not body:
            # DB chưa có hồ sơ: không có item nào để kiểm schema ở bước này.
            # Schema được kiểm lại ở S05 sau khi S03 tạo hồ sơ synthetic.
            return ok("HTTP 200, JSON list rỗng (0 hồ sơ; schema sẽ được kiểm lại ở S05)")
        problems = self.case_list_schema_problems(body)
        if problems:
            return fail(self.summarize_problems(problems))
        return ok(f"HTTP 200, JSON list, {len(body)} hồ sơ đều đúng schema (id, case_ref, status, event_type)")

    def s03_create_incident(self):
        stamp = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
        account_ref = f"qa-synth-account-{self.run_id}"
        device_ref = f"qa-synth-device-{self.run_id}"
        session_ref = f"qa-synth-session-{self.run_id}"
        tool_ref = f"qa-synth-toolapi-{self.run_id}"
        self.raw_refs = [account_ref, device_ref, session_ref, tool_ref]
        payload = {
            "event_type": "QA_SYNTHETIC_SPEED_ANOMALY",
            "severity": "medium",
            "confidence": 0.55,
            "server_id": "qa-synth-server-01",
            "observed_at": stamp,
            "account_ref": account_ref,
            "device_ref": device_ref,
            "session_ref": session_ref,
            "tool_api_ref": tool_ref,
            "evidence": [
                "SYNTHETIC TEST DATA - nhân vật giả lập, không phải người chơi thật: tốc độ di chuyển 3.2x mức nền trong 5 giây",
                "SYNTHETIC TEST DATA - mẫu gọi tool API lặp lại được mô phỏng để kiểm thử quy trình",
            ],
            "source": "qa-api-test-suite",
        }
        self.sent_payload = payload  # ghi nhận trước khi gửi để S04 so khớp
        resp = self.call("POST", "/security/incidents", json=payload)
        problem = status_problem(resp, 200)
        if problem:
            return fail(problem)
        body = json_or_none(resp)
        if not isinstance(body, dict):
            return fail("body không phải JSON object")
        problems = []
        case_id = body.get("case_id")
        if is_positive_int(case_id):
            self.case_id = case_id  # lưu lại ngay để các bước sau vẫn chạy và báo lỗi chi tiết
        else:
            problems.append(f"case_id không hợp lệ: {case_id!r}")
        case_ref = body.get("case_ref")
        if isinstance(case_ref, str) and CASE_REF_RE.fullmatch(case_ref):
            self.case_ref = case_ref
        else:
            problems.append(f"case_ref không hợp lệ: {case_ref!r}")
        if body.get("status") != "NEEDS_REVIEW":
            problems.append(f"status ban đầu={body.get('status')!r} (kỳ vọng NEEDS_REVIEW)")
        if problems:
            return fail("; ".join(problems))
        return ok(f"HTTP 200, case_id={self.case_id}, case_ref={self.case_ref}, status=NEEDS_REVIEW")

    def s04_case_detail_initial(self):
        blocked = self.blocked_without_case()
        if blocked:
            return blocked
        resp = self.call("GET", f"/security/cases/{self.case_id}")
        problem = status_problem(resp, 200)
        if problem:
            return fail(problem)
        body = json_or_none(resp)
        if not isinstance(body, dict):
            return fail("body không phải JSON object")
        sent = self.sent_payload
        problems = []
        if body.get("id") != self.case_id:
            problems.append(f"id={body.get('id')!r} (kỳ vọng {self.case_id})")
        if body.get("case_ref") != self.case_ref:
            problems.append("case_ref không khớp bước S03")
        if body.get("status") != "NEEDS_REVIEW":
            problems.append(f"status={body.get('status')!r} (kỳ vọng NEEDS_REVIEW)")
        # So khớp CHÍNH XÁC evidence: đúng số lượng, đúng thứ tự, đúng từng ký tự.
        evidence = body.get("evidence")
        if not isinstance(evidence, list):
            problems.append("evidence không phải JSON list")
        elif evidence != sent["evidence"]:
            if len(evidence) != len(sent["evidence"]):
                problems.append(f"evidence có {len(evidence)} mục (đã gửi {len(sent['evidence'])})")
            else:
                changed = [i for i, (got, want) in enumerate(zip(evidence, sent["evidence"])) if got != want]
                problems.append(f"evidence bị thay đổi tại vị trí {changed} so với payload đã gửi")
        # Các trường còn lại của sự cố cũng phải khớp với payload đã gửi.
        for field in ("event_type", "severity", "confidence", "server_id", "observed_at", "source"):
            if body.get(field) != sent[field]:
                problems.append(f"{field}={body.get(field)!r} (đã gửi {sent[field]!r})")
        if problems:
            return fail("; ".join(problems))
        return ok("HTTP 200, status=NEEDS_REVIEW, evidence và 6 trường khớp chính xác với payload đã gửi")

    def s05_list_needs_review(self):
        blocked = self.blocked_without_case()
        if blocked:
            return blocked
        resp = self.call("GET", "/security/cases", params={"status": "NEEDS_REVIEW", "limit": 250})
        problem = status_problem(resp, 200)
        if problem:
            return fail(problem)
        body = json_or_none(resp)
        if not isinstance(body, list):
            return fail("body không phải JSON list")
        ids = [c.get("id") for c in body if isinstance(c, dict)]
        if self.case_id not in ids:
            return fail(f"case {self.case_id} không nằm trong danh sách NEEDS_REVIEW")
        wrong = [c for c in body if isinstance(c, dict) and c.get("status") != "NEEDS_REVIEW"]
        if wrong:
            return fail(f"{len(wrong)} bản ghi trong bộ lọc NEEDS_REVIEW có status khác")
        # Danh sách lúc này chắc chắn có dữ liệu, nên kiểm schema đầy đủ tại đây.
        problems = self.case_list_schema_problems(body)
        if problems:
            return fail(self.summarize_problems(problems))
        return ok(f"HTTP 200, case {self.case_id} trong bộ lọc NEEDS_REVIEW; {len(body)} hồ sơ đúng schema")

    def s06_no_raw_identifiers(self):
        blocked = self.blocked_without_case()
        if blocked:
            return blocked
        resp = self.call("GET", f"/security/cases/{self.case_id}")
        problem = status_problem(resp, 200)
        if problem:
            return fail(problem)
        body = json_or_none(resp)
        if not isinstance(body, dict):
            return fail("body không phải JSON object")
        problems = []
        leaked = [ref for ref in self.raw_refs if ref in resp.text]
        if leaked:
            problems.append(f"{len(leaked)} định danh thô bị lộ trong response")
        for field in ("account_fp", "device_fp", "session_fp", "tool_api_fp"):
            value = body.get(field)
            if not isinstance(value, str) or not FINGERPRINT_RE.fullmatch(value):
                problems.append(f"{field}={value!r} (kỳ vọng 16 ký tự hex đã băm)")
        if problems:
            return fail("; ".join(problems))
        return ok("không có định danh thô trong response; 4 tham chiếu đều là hash 16 ký tự")

    def s07_revoke_before_review_rejected(self):
        blocked = self.blocked_without_case()
        if blocked:
            return blocked
        resp = self.call("POST", f"/security/cases/{self.case_id}/request-revocation",
                         json={"target_type": "player_session"})
        problems = []
        if resp.status_code != 409:
            problems.append(f"HTTP {resp.status_code} (kỳ vọng 409 khi chưa duyệt)")
        body = json_or_none(resp)
        detail = body.get("detail") if isinstance(body, dict) else None
        if resp.status_code == 409 and detail != "case_not_confirmed":
            problems.append(f"detail={detail!r} (kỳ vọng 'case_not_confirmed')")
        if resp.status_code == 401:
            problems.append("401 - kiểm tra NEXUS_API_TOKEN")
        actions, problem = self.get_actions()
        if problem:
            problems.append(problem)
        elif any(isinstance(a, dict) and a.get("case_id") == self.case_id for a in actions):
            problems.append("ĐÃ TẠO action cho case chưa được duyệt - lỗi nghiêm trọng")
        if problems:
            return fail("; ".join(problems))
        return ok(f"HTTP 409, detail='case_not_confirmed'; không có action nào cho case {self.case_id}")

    def s08_review_confirm(self):
        blocked = self.blocked_without_case()
        if blocked:
            return blocked
        resp = self.call("POST", f"/security/cases/{self.case_id}/review", json={
            "decision": "confirmed",
            "note": "QA synthetic test - xác nhận để kiểm thử API, không phải người chơi thật",
        })
        body = json_or_none(resp)
        # Thu thập thông điệp trước khi kiểm tra status để S11 vẫn đánh giá được nội dung.
        self.review_message = body.get("message") if isinstance(body, dict) else None
        problem = status_problem(resp, 200)
        if problem:
            return fail(problem)
        if not isinstance(body, dict):
            return fail("body không phải JSON object")
        problems = []
        if body.get("status") != "CONFIRMED":
            problems.append(f"status={body.get('status')!r} (kỳ vọng CONFIRMED)")
        detail_resp = self.call("GET", f"/security/cases/{self.case_id}")
        detail = json_or_none(detail_resp) if detail_resp.status_code == 200 else None
        if not isinstance(detail, dict) or detail.get("status") != "CONFIRMED":
            problems.append("GET chi tiết sau khi duyệt không cho thấy CONFIRMED")
        if problems:
            return fail("; ".join(problems))
        return ok("HTTP 200, status=CONFIRMED (đã đọc lại từ chi tiết hồ sơ)")

    def s09_revoke_after_confirm_queued(self):
        blocked = self.blocked_without_case()
        if blocked:
            return blocked
        resp = self.call("POST", f"/security/cases/{self.case_id}/request-revocation",
                         json={"target_type": "player_session"})
        body = json_or_none(resp)
        self.revocation_message = body.get("message") if isinstance(body, dict) else None
        problem = status_problem(resp, 200)
        if problem:
            return fail(problem)
        if not isinstance(body, dict):
            return fail("body không phải JSON object")
        problems = []
        action_id = body.get("action_id")
        if is_positive_int(action_id):
            self.revocation_action_id = action_id
        else:
            problems.append(f"action_id không hợp lệ: {action_id!r}")
        if body.get("status") != "PENDING_INTEGRATION":
            problems.append(f"status={body.get('status')!r} (kỳ vọng PENDING_INTEGRATION)")
        if "queued only" not in str(self.revocation_message or "").lower():
            problems.append("thông điệp không ghi rõ 'Queued only'")
        if problems:
            return fail("; ".join(problems))
        return ok(f"HTTP 200, action_id={self.revocation_action_id}, status=PENDING_INTEGRATION")

    def s10_actions_list(self):
        blocked = self.blocked_without_case()
        if blocked:
            return blocked
        actions, problem = self.get_actions()
        if problem:
            return fail(problem)
        problems = []
        mine = [a for a in actions if isinstance(a, dict) and a.get("id") == self.revocation_action_id]
        if not mine:
            problems.append(f"không thấy action {self.revocation_action_id} trong GET /security/actions")
        else:
            entry = mine[0]
            if entry.get("case_id") != self.case_id:
                problems.append(f"case_id của action={entry.get('case_id')!r} (kỳ vọng {self.case_id})")
            if entry.get("status") != "PENDING_INTEGRATION":
                problems.append(f"status của action={entry.get('status')!r} (kỳ vọng PENDING_INTEGRATION)")
        not_pending = [a for a in actions if isinstance(a, dict) and a.get("status") != "PENDING_INTEGRATION"]
        if not_pending:
            problems.append(f"{len(not_pending)} action có status khác PENDING_INTEGRATION")
        if problems:
            return fail("; ".join(problems))
        return ok(f"HTTP 200, action {self.revocation_action_id} có status=PENDING_INTEGRATION")

    def s11_no_real_world_claims(self):
        blocked = self.blocked_without_case()
        if blocked:
            return blocked
        problems = []
        for label, message in (("thông điệp review", self.review_message),
                               ("thông điệp revocation", self.revocation_message)):
            if not isinstance(message, str) or not message.strip():
                problems.append(f"không thu được {label} (thiếu hoặc không phải chuỗi)")
                continue
            for violation in find_message_violations(message):
                problems.append(f"{label}: {violation}")
        if not isinstance(self.revocation_message, str) or "queued only" not in self.revocation_message.lower():
            problems.append("thông điệp revocation không có 'queued only'")
        detail_resp = self.call("GET", f"/security/cases/{self.case_id}")
        detail = json_or_none(detail_resp) if detail_resp.status_code == 200 else None
        if not isinstance(detail, dict) or detail.get("status") != "CONFIRMED":
            problems.append("hồ sơ không còn ở CONFIRMED sau khi xếp hàng thu hồi")
        if problems:
            return fail("; ".join(problems))
        return ok("thông điệp review/revocation không có tuyên bố sai; revocation có 'queued only'; chưa thực thi")

    def s12_unknown_case_404(self):
        resp = self.call("GET", "/security/cases/999999999")
        problem = status_problem(resp, 404)
        if problem:
            return fail(problem)
        body = json_or_none(resp)
        detail = body.get("detail") if isinstance(body, dict) else None
        if detail != CASE_NOT_FOUND_DETAIL:
            return fail(f"HTTP 404 nhưng detail={detail!r} (kỳ vọng {CASE_NOT_FOUND_DETAIL!r}); "
                        "có thể endpoint không tồn tại hoặc là 404 chung")
        return ok(f"HTTP 404, detail={CASE_NOT_FOUND_DETAIL!r}")

    # ------------------------------------------------------------------ runner
    def run_all(self, dry_run=False):
        steps = [
            ("S01", "GET /health", self.s01_health),
            ("S02", "GET /security/cases - schema từng hồ sơ (id, case_ref, status, event_type)", self.s02_list_cases),
            ("S03", "POST /security/incidents (sự cố giả lập -> NEEDS_REVIEW)", self.s03_create_incident),
            ("S04", "GET /security/cases/{id} - NEEDS_REVIEW và evidence khớp payload đã gửi", self.s04_case_detail_initial),
            ("S05", "GET /security/cases?status=NEEDS_REVIEW - hồ sơ có trong hàng chờ", self.s05_list_needs_review),
            ("S06", "Bảo mật - không lộ định danh thô trong hồ sơ", self.s06_no_raw_identifiers),
            ("S07", "POST .../request-revocation TRƯỚC khi duyệt - phải bị từ chối", self.s07_revoke_before_review_rejected),
            ("S08", "POST .../review (confirmed) - duyệt xác nhận vụ việc", self.s08_review_confirm),
            ("S09", "POST .../request-revocation SAU khi duyệt - chỉ xếp hàng", self.s09_revoke_after_confirm_queued),
            ("S10", "GET /security/actions - action ở PENDING_INTEGRATION", self.s10_actions_list),
            ("S11", "Thông điệp review/revocation không tuyên bố khóa/cấm/thu hồi/thực thi thật", self.s11_no_real_world_claims),
            ("S12", "GET /security/cases/999999999 - 404 với detail 'Security case not found'", self.s12_unknown_case_404),
        ]
        if dry_run:
            print("  CHẾ ĐỘ DRY-RUN: không nạp HTTP client, không tạo Session, không gửi request nào. Kế hoạch các bước:")
            for step_id, title, _ in steps:
                print(f"  [PLAN] {step_id}  {title}")
            return
        for step_id, title, func in steps:
            self.run_step(step_id, title, func)

    def summary(self):
        passed = sum(1 for _, _, p in self.results if p)
        failed = len(self.results) - passed
        print("=" * 66)
        for step_id, title, p in self.results:
            print(f"  {'PASS' if p else 'FAIL'}  {step_id}  {title}")
        print("-" * 66)
        print(f"  TỔNG KẾT: {passed} PASS / {failed} FAIL / {len(self.results)} bước")
        if self.case_ref:
            print(f"  Hồ sơ synthetic đã tạo: {self.case_ref} (id={self.case_id})")
        print("=" * 66)
        return failed == 0


def validate_base_url(base_url, allow_remote):
    parsed = urlparse(base_url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return f"base URL không hợp lệ: {base_url}"
    if parsed.hostname not in LOCAL_HOSTS and not allow_remote:
        return (f"host '{parsed.hostname}' không phải máy cục bộ. Từ chối chạy để tránh gọi nhầm "
                "môi trường production. Nếu đây là môi trường test đã được phê duyệt, "
                "thêm --allow-remote.")
    return None


def parse_args():
    parser = argparse.ArgumentParser(
        description="NEXUS AI v0.9.0 Anti-Cheat Forensics API tests (chỉ dùng dữ liệu synthetic).")
    parser.add_argument("--base-url", default=os.getenv("NEXUS_BASE_URL", DEFAULT_BASE_URL),
                        help=f"Địa chỉ server (mặc định {DEFAULT_BASE_URL})")
    parser.add_argument("--timeout", type=float, default=10.0,
                        help="Thời gian chờ mỗi request, tính bằng giây (mặc định 10)")
    parser.add_argument("--dry-run", action="store_true",
                        help="Chỉ kiểm tra cấu hình và in kế hoạch các bước; không gửi request nào.")
    parser.add_argument("--allow-remote", action="store_true",
                        help="Cho phép host không phải localhost. CHỈ dùng môi trường test đã được phê duyệt.")
    return parser.parse_args()


def main():
    args = parse_args()
    error = validate_base_url(args.base_url, args.allow_remote)
    if error:
        print(f"LỖI CẤU HÌNH: {error}")
        return 2

    if not args.dry_run:
        try:
            load_http_client()
        except ImportError:
            sys.stderr.write("Thiếu thư viện requests. Cài bằng: python3 -m pip install requests\n")
            return 2

    token = os.getenv("NEXUS_API_TOKEN", "").strip()
    auth_label = "Bearer token từ NEXUS_API_TOKEN (đã ẩn)" if token else "không dùng token"

    print("=" * 66)
    print("  NEXUS AI v0.9.0 - Anti-Cheat Forensics API test")
    print(f"  Mục tiêu : {args.base_url}")
    if args.allow_remote:
        print("  CẢNH BÁO : --allow-remote đang bật. Chỉ dùng môi trường test đã được phê duyệt.")
    print(f"  Xác thực : {auth_label}")
    print("  Dữ liệu  : synthetic only (tiền tố qa-synth). Không có dữ liệu người chơi thật.")
    print(f"  Thời điểm: {dt.datetime.now(dt.timezone.utc).isoformat(timespec='seconds')} UTC")
    print("=" * 66)

    suite = SecuritySuite(args.base_url, token, args.timeout)
    if args.dry_run:
        suite.run_all(dry_run=True)
        print("  DRY-RUN hoàn tất: cấu hình hợp lệ, chưa gửi request nào.")
        return 0
    suite.run_all()
    all_passed = suite.summary()
    return 0 if all_passed else 1


if __name__ == "__main__":
    sys.exit(main())
