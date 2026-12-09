# University Records System (URS)

Hệ thống quản lý hồ sơ đại học được xây dựng với cơ chế kiểm soát truy cập theo vai trò kết hợp kiểm tra ngữ cảnh bản ghi (**Constrained RBAC + record-level ABAC**), bảo mật cơ sở dữ liệu theo nguyên tắc đặc quyền tối thiểu (**Least Privilege**), xác thực **Argon2id**, phiên phía máy chủ (**CSPRNG**), chống **CSRF/SQLi/XSS/IDOR**, và nhật ký kiểm toán **append-only** có chuỗi băm SHA-256.

---

## 1. Yêu cầu hệ thống

- **Python:** `3.12` trở lên (`3.12.16` đã kiểm chứng) kèm **`uv`** (hoặc `pip`).
- **Docker & Docker Compose:** Docker Desktop đang chạy (dùng để khởi tạo PostgreSQL 16 `postgres:16-alpine` và/hoặc chạy toàn bộ stack `db + app`).
- **Tùy chọn quét bảo mật:** `gitleaks` (`8.30.1`), `bandit` (`1.9.4`), `pip-audit` (`2.10.1`).

---

## 2. Cấu hình môi trường & Bí mật (`.env`)

Sao chép tệp mẫu và thay toàn bộ giá trị `CHANGE_ME_*` bằng mật khẩu mạnh và khóa bí mật ngẫu nhiên (không bao giờ commit `.env` lên Git):

```powershell
Copy-Item .env.example .env
python -c "import secrets; print('SESSION_SECRET=' + secrets.token_hex(32)); print('CSRF_SECRET=' + secrets.token_hex(32))"
notepad .env
```

---

## 3. Khởi chạy hệ thống & Khởi tạo CSDL

### Cách A: Chạy trọn bộ bằng Docker Compose (`db` + `app`)

```powershell
docker compose up -d --build
```

- Lần đầu khởi tạo volume trống `urs_pgdata`, PostgreSQL tự động chạy:
  1. [database/init/00-roles.sh](database/init/00-roles.sh) — tạo 3 tài khoản DB tách quyền (`migration_user`, `app_user`, `auditor_ro`) với cờ `NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS`.
  2. [database/init/01-apply-schema-seed.sh](database/init/01-apply-schema-seed.sh) — dùng `migration_user` áp dụng [database/schema.sql](database/schema.sql) và [database/seed-data.sql](database/seed-data.sql).
- Ứng dụng web truy cập tại: `http://127.0.0.1:8000/login`

### Cách B: Chỉ chạy PostgreSQL 16 trong Docker + Chạy FastAPI local bằng `uv`

```powershell
docker compose up -d db
uv sync --python 3.12
uv run --python 3.12 uvicorn app.main:get_app --factory --app-dir source --host 127.0.0.1 --port 8000
```

### Cập nhật mật khẩu demo cục bộ (tùy chọn cho quay video / thao tác UI)

File `database/seed-data.sql` chỉ lưu 11 mã băm Argon2id thật (không chứa mật khẩu văn bản thuần). Để gán mật khẩu demo do bạn tự chọn trong `.env` (`SEED_DEMO_PASSWORD`, tối thiểu 12 ký tự) cho 11 tài khoản mẫu:

```powershell
uv run --python 3.12 python database/apply_seed_passwords.py
```

---

## 4. Danh sách tài khoản Demo đã seed

| Username | Vai trò (`roles`) | Trạng thái | Mục đích kiểm thử / Demo |
| :--- | :--- | :--- | :--- |
| `admin1` | `system_admin` | Active | Quản lý user, gán/thu hồi role; mặc định bị chặn xem điểm (`T17`) |
| `admin2` | `system_admin` | Active | Cấp quyền tạm thời `grades:read_all` cho `admin1` (`EC-4`); tránh khóa Admin cuối |
| `auditor1` | `security_auditor` | Active | Chỉ-đọc `audit_logs` & `access-control-config` (`T14`), bị chặn sửa hồ sơ (`T15`) |
| `registrar1` | `registrar` | Active | Quản lý hồ sơ SV, môn học, phân công, ghi danh (`T12`), xem điểm; bị chặn sửa điểm (`T13`) |
| `lecturer1` | `lecturer` | Active | Phụ trách `CS101`, `SEC201` (`T09`, `T10`); bị chặn sửa điểm `DB301` (`T11`) |
| `lecturer2` | `lecturer` | Active | Phụ trách `DB301`; kiểm thử điểm `FINALIZED` & SV đã `DROPPED` |
| `student1` | `student` | Active | Xem hồ sơ/điểm bản thân (`T06`), sửa liên hệ; bị chặn IDOR (`T07`) & sửa điểm (`T08`) |
| `student2` | `student` | Active | Đối tượng IDOR của `student1`; có 1 môn `DROPPED` (`DB301`) |
| `student3` | `student` | Active | Học `DB301` và `SEC201` |
| `ta_multi` | `lecturer`, `student` | Active | Tài khoản đa vai trò: dạy `SEC201`, học `CS101`; kiểm thử DSD cấm tự chấm điểm (`T25`) |
| `disabled_user` | `student` | **Disabled** | Kiểm thử chặn tài khoản bị vô hiệu hóa (`T03`) |

> **Lưu ý bảo mật:** Mật khẩu không được lưu ở bất kỳ file nào trong repository; sử dụng giá trị `SEED_DEMO_PASSWORD` trong `.env` cục bộ của bạn sau khi chạy `database/apply_seed_passwords.py`.

---

## 5. Cách chạy kiểm thử (1 lệnh) & Tái lập bằng chứng

1. **Chạy trọn bộ 36 test bảo mật (`T01`–`T36`) và tự động sinh báo cáo 8 cột:**
   ```powershell
   uv run --python 3.12 pytest -v tests/test_security_suite.py
   ```
   Báo cáo được xuất tự động tại:
   - `evidence/security_test_report.md`
   - `evidence/security_test_report.csv`
   *(Nếu Docker PostgreSQL 16 đang chạy với `.env` hợp lệ, `T35` và `T36` sẽ chạy trực tiếp trên PostgreSQL thật; nếu Docker chưa bật, `T35`–`T36` sẽ tự động ghi nhận `SKIPPED` một cách trung thực).*

2. **Chạy toàn bộ tất cả các test (Stage 4 + Stage 5 + Stage 6 = 52 test):**
   ```powershell
   uv run --python 3.12 pytest -v
   ```

3. **Chạy kiểm tra bảo mật DB trực tiếp:**
   ```powershell
   uv run --python 3.12 python database/verify_db_security.py
   docker exec -i urs_postgres16 psql -U postgres -d university_records -v ON_ERROR_STOP=1 < database/verify_db_security.sql
   ```

4. **Chạy quét tĩnh, kiểm tra lỗ hổng thư viện & dò bí mật:**
   ```powershell
   uv run --python 3.12 ruff check source tests
   uv run --python 3.12 --with bandit bandit -r source/app
   uv run --python 3.12 --with pip-audit pip-audit
   gitleaks dir source --no-banner
   gitleaks dir database --no-banner
   gitleaks dir tests --no-banner
   ```
