# Secure Backup System (LabCLI)

Chương trình backup an toàn với tính năng chống gian lận (anti-tamper), xác thực toàn vẹn dữ liệu (integrity check) và kiểm soát truy cập (RBAC).

## 1. Cài đặt và Hướng dẫn sử dụng

### Yêu cầu
- **OS**: Linux (Khuyên dùng Ubuntu/Debian để hỗ trợ đầy đủ `chattr` và `SUDO_USER`).
- **Python**: 3.8+
- **Thư viện**: PyYAML (`pip install pyyaml`)

### Cài đặt
```bash
# Cài đặt thư viện
pip3 install pyyaml
```

### Cách chạy chương trình
Chương trình được chạy thông qua `cli.py`:
```bash
# Cú pháp
python3 cli.py # Xem hướng dẫn sử dụng của từng lệnh

python3 cli.py <COMMAND> [ARGS...]

# Commands: init, backup, list (hoặc list-snapshots), 
#           verify, restore, audit (hoặc audit-verify)

# Ví dụ
python3 cli.py init           # Khởi tạo hệ thống (tạo thư mục store/)
python3 cli.py backup src_dir # Backup thư mục
python3 cli.py list           # Xem danh sách snapshots
python3 cli.py verify <ID>    # Kiểm tra toàn vẹn snapshot
python3 cli.py restore <ID> <DEST> # Khôi phục snapshot
python3 cli.py audit          # Xem audit log và verify hash chain
```

---

## 2. Kiến trúc Storage & Merkle Tree

### Chunk Size & Deduplication
- **Fixed-size Chunking**: File được chia thành các khối **1 MiB** (1024*1024 bytes).
- **CAS (Content-Addressable Storage)**: Tên file chunk là mã băm **SHA-256** của nội dung chunk đó.
- **Dedup**: Các chunk trùng nhau (cùng hash) chỉ được lưu một lần vật lý.

### Canonical Manifest
Để đảm bảo tính nhất quán (deterministic), manifest được chuẩn hóa:
1. **Sắp xếp**: Danh sách files luôn được sort theo `path` (alphabetical order).
2. **Path**: Chuẩn hóa dùng dấu `/`, loại bỏ ký tự lạ.

### Cách tính Merkle Root
Merkle Tree được xây dựng để verify toàn vẹn của snapshot:

1. **Sắp xếp files**: Danh sách files trong manifest được sort theo `path` (alphabetical).

2. **Leaf Nodes**: Tạo hash cho từng file entry.
   ```python
   # Tạo JSON deterministic từ file info
   file_str = json.dumps({
       "path": file_info["path"],
       "chunks": file_info["chunks"],  # List các SHA-256 của chunks
       "size": file_info["size"]
   }, sort_keys=True, separators=(',', ':'))
   
   leaf_hash = SHA256(file_str.encode('utf-8'))
   ```

3. **Tree Construction** (Bottom-up):
   - Gom nhóm từng cặp node liên tiếp $(H_L, H_R)$.
   - $H_{parent} = \text{SHA256}(H_L + H_R)$ (concatenate 2 hex strings rồi hash).
   - Nếu số lượng node lẻ, node cuối được duplicate: $H_{parent} = \text{SHA256}(H_{last} + H_{last})$.
   - Lặp lại cho đến khi chỉ còn 1 node.

4. **Root**: Node duy nhất còn lại là Merkle Root (64 ký tự hex).

---

## 3. Cơ chế chống Rollback

### Nguyên lý
- Hệ thống duy trì file `store/roots.log` chứa lịch sử tuyến tính của các snapshot.
- Mỗi dòng log: `TIMESTAMP SNAPSHOT_ID MERKLE_ROOT`.
- **Append-Only**: Sử dụng thuộc tính `chattr +a` (trên Linux) để ngăn chặn việc sửa hoặc xóa lịch sử cũ.
- Khi tạo snapshot mới, hệ thống kiểm tra snapshot cũ nhất trong `roots.log` để đảm bảo chuỗi không bị quay lui giả mạo.

### Cách Reproduce Test Rollback
Để mô phỏng cuộc tấn công rollback (xóa snapshot mới để quay về trạng thái cũ):

1. Tạo 2 snapshots: A (cũ) và B (mới).
2. Mở file `store/roots.log`, xóa dòng log của B.
3. Chạy lệnh verify hoặc tạo snapshot mới C.
   ```bash
   python3 cli.py verify <ID_B>
   ```
   **Kết quả**: Hệ thống sẽ báo lỗi hoặc phát hiện sự không nhất quán giữa manifest thực tế và `roots.log`.

---

## 4. Journal (WAL) & Crash Recovery

### Write-Ahead Logging (WAL)
Hệ thống sử dụng `store/journal.log` để đảm bảo tính nguyên tử (atomicity):
- **BEGIN <ID>**: Ghi trước khi bắt đầu tạo manifest.
- **COMMIT <ID>**: Ghi sau khi manifest đã được sync xuống đĩa an toàn.

### Cách Reproduce Crash Test
Mô phỏng việc chương trình bị crash/kill khi đang ghi snapshot:

1. **Gây lỗi (Simulate Crash)**:
   Thêm thủ công một dòng BEGIN vào journal nhưng không có COMMIT:
   ```bash
   echo "BEGIN crash_test_01 2024-01-01T12:00:00" >> store/journal.log
   ```
2. **Chạy chương trình**:
   Chạy lệnh bất kỳ (ví dụ `list`):
   ```bash
   python3 cli.py list
   ```
3. **Kết quả**: 
   Chương trình sẽ tự động phát hiện transaction chưa hoàn thành ("BEGIN" without "COMMIT") và thực hiện **Cleanup** (xóa các file rác liên quan đến `crash_test_01`).

---

## 5. Chính sách truy cập (Policy)

File `policy.yaml` định nghĩa quyền truy cập dựa trên OS User (Linux username).

### Schema & Ví dụ
```yaml
# Mapping User -> Role
users:
  alice: admin      # User linux 'alice' là admin
  quangqv: admin    # User hiện tại
  bob: operator
  setsuna: auditor

# Mapping Role -> Commands
roles:
  admin:    [init, backup, restore, list-snapshots, verify, audit-verify]  # Full quyền
  operator: [backup, restore, list-snapshots, verify, audit-verify]        # Không được init
  auditor:  [list-snapshots, verify, audit-verify]                         # Chỉ xem
```

---

## 6. Audit Log & Integrity

### Định dạng Log (Hash Chain)
Mỗi hành động được ghi vào `store/audit.log` với format multi-line, bao gồm cả dạng rút gọn (để đọc) và full hash (để verify):
```text
ENTRY_NO:    #123
ENTRY_HASH:  abc123...xy        # Rút gọn để hiển thị
PREV_HASH:   def456...zw        # Hash của entry trước (tạo chain)
TIMESTAMP:   1704614400000      # Unix timestamp (milliseconds)
USER:        quangqv             # OS username
COMMAND:     backup              # Tên lệnh
ARGS_SHA256: 789abc...ef        # Rút gọn
STATUS:      OK                 # OK/DENY/FAIL
FULL_ENTRY:  <full 64-char SHA256>  # Hash đầy đủ để verify
FULL_PREV:   <full 64-char SHA256>  # Prev hash đầy đủ
FULL_ARGS:   <full 64-char SHA256>  # Args hash đầy đủ
----------------------------------------------------------------------
```

**Cách tính Entry Hash:**
$$ H_n = \text{SHA256}(\text{PREV\_HASH} + \text{TIMESTAMP} + \text{USER} + \text{COMMAND} + \text{ARGS\_SHA256} + \text{STATUS}) $$

**Cơ chế bảo vệ:**
- **Hash Chain**: Mỗi entry link với entry trước qua `PREV_HASH` (không thể sửa entry cũ mà không phá chain).
- **Entry Number**: `ENTRY_NO` tăng dần, verify không có entry bị xóa giữa chain.
- **Counter File**: `.audit_counter` lưu `<số_entry> <hash_toàn_bộ_log>` để phát hiện việc xóa entry ở cuối file.

### Cách Audit Verify
Lệnh: `python3 cli.py audit` hoặc `python3 cli.py audit-verify`

Khi chạy lệnh này, hệ thống tự động:
1. Đọc lại toàn bộ log file từ đầu đến cuối.
2. Tính lại hash của từng entry dựa trên dữ liệu và `PREV_HASH`.
3. So sánh hash tính toán với `ENTRY_HASH` đã lưu.
4. Kiểm tra `ENTRY_NO` và entry cuối cùng có khớp với `.audit_counter` không (chống xóa log đuôi).
5. Hiển thị danh sách tất cả các hành động đã ghi log.

---

## 7. Xác định User (Identity)

Chương trình tự động xác định danh tính người dùng đang chạy lệnh để ghi log và check quyền.

**Cơ chế ưu tiên:**
1. **`SUDO_USER`**: Nếu chạy bằng `sudo`, lấy user gốc gọi lệnh (quan trọng để tránh việc ai cũng thành 'root').
2. `getpass.getuser()`: User đăng nhập hiện tại.
3. `os.getuid()`: Fallback userID nếu không lấy được tên.

Ví dụ: Nếu user `quangqv` chạy `sudo python3 cli.py backup`, hệ thống sẽ ghi nhận user thực hiện là `quangqv` (thay vì `root`).
