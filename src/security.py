"""
Module 3: Security & Integrity
Xử lý Merkle Tree để verify integrity và Audit Log dạng hash chain.
"""

import hashlib
import json
import os
import time
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Any, Optional, Tuple

from storage_engine import STORE_PATH

# Cấu hình
AUDIT_LOG_PATH = STORE_PATH / "audit.log"
AUDIT_COUNTER_PATH = STORE_PATH / ".audit_counter"  # Lưu số entry và hash


def compute_merkle_root(manifest: Dict[str, Any]) -> str:
    files = manifest.get("files", [])
    
    if not files:
        # Trường hợp đặc biệt: không có file nào
        return hashlib.sha256(b"empty").hexdigest()
    
    # Bước 1: Tạo danh sách leaf hashes (hash của mỗi file info)
    # Đảm bảo files đã được sắp xếp theo path (canonical order)
    sorted_files = sorted(files, key=lambda x: x["path"])
    
    leaf_hashes = []
    for file_info in sorted_files:
        # Hash của leaf = SHA256(path + chunks concatenated)
        # Tạo chuỗi deterministic từ file info
        file_str = json.dumps({
            "path": file_info["path"],
            "chunks": file_info["chunks"],
            "size": file_info["size"]
        }, sort_keys=True, separators=(',', ':'))
        
        leaf_hash = hashlib.sha256(file_str.encode('utf-8')).hexdigest()
        leaf_hashes.append(leaf_hash)
    
    # Bước 2: Xây dựng Merkle Tree từ bottom-up
    current_level = leaf_hashes
    
    while len(current_level) > 1:
        next_level = []
        
        # Xử lý từng cặp nodes
        for i in range(0, len(current_level), 2):
            left = current_level[i]
            
            # Nếu số lượng lẻ, duplicate node cuối cùng
            if i + 1 < len(current_level):
                right = current_level[i + 1]
            else:
                right = current_level[i]  # Duplicate
            
            # Parent hash = SHA256(left + right)
            combined = left + right
            parent_hash = hashlib.sha256(combined.encode('utf-8')).hexdigest()
            next_level.append(parent_hash)
        
        current_level = next_level
    
    # Root là node duy nhất còn lại
    merkle_root = current_level[0]
    
    return merkle_root


def get_current_user() -> str:
    import platform
    import getpass
    
    # Kiểm tra SUDO_USER trước (Linux/macOS với sudo)
    sudo_user = os.environ.get('SUDO_USER')
    if sudo_user:
        return sudo_user
    
    # Thử getpass.getuser() (cross-platform)
    try:
        username = getpass.getuser()
        if username:
            # Windows: Thêm domain nếu có
            if platform.system() == 'Windows':
                domain = os.environ.get('USERDOMAIN')
                if domain and domain != username:
                    return f"{domain}\\{username}"
            return username
    except Exception:
        pass
    
    # Platform-specific fallbacks
    system = platform.system()
    
    if system in ['Linux', 'Darwin']:
        try:
            import pwd
            uid = os.getuid()
            user_info = pwd.getpwuid(uid)
            return user_info.pw_name
        except (ImportError, KeyError):
            try:
                return str(os.getuid())
            except:
                pass
    
    elif system == 'Windows':
        username = os.environ.get('USERNAME')
        if username:
            domain = os.environ.get('USERDOMAIN')
            if domain:
                return f"{domain}\\{username}"
            return username
    
    # Fallback: unknown
    raise RuntimeError("Cannot determine user identity")


def get_last_audit_entry_num() -> int:
    if not AUDIT_COUNTER_PATH.exists():
        return 0
    
    try:
        with open(AUDIT_COUNTER_PATH, 'r') as f:
            line = f.read().strip()
            if line:
                parts = line.split()
                if len(parts) >= 1:
                    return int(parts[0])
        return 0
    except Exception:
        return 0


def save_audit_counter(entry_num: int, audit_hash: str) -> None:
    try:
        # Tạo file nếu chưa có với permission 0666
        is_new_file = not AUDIT_COUNTER_PATH.exists()
        
        with open(AUDIT_COUNTER_PATH, 'w') as f:
            f.write(f"{entry_num} {audit_hash}\n")
            f.flush()
            os.fsync(f.fileno())
        
        # Set permission cho multi-user access
        if is_new_file:
            os.chmod(AUDIT_COUNTER_PATH, 0o666)
            
    except PermissionError as e:
        print(f"⚠ Cannot save audit counter (Permission denied): {e}")
        print(f"   File: {AUDIT_COUNTER_PATH}")
        print(f"   Hint: Run 'sudo chmod 666 {AUDIT_COUNTER_PATH}' to fix")
    except Exception as e:
        print(f"⚠ Cannot save audit counter: {e}")


def get_audit_hash() -> str:
    if not AUDIT_LOG_PATH.exists():
        return "0" * 64
    
    try:
        with open(AUDIT_LOG_PATH, 'rb') as f:
            return hashlib.sha256(f.read()).hexdigest()
    except Exception:
        return "0" * 64


def get_last_audit_hash() -> str:
    if not AUDIT_LOG_PATH.exists():
        # Log chưa tồn tại, trả về genesis hash
        return "0" * 64
    
    try:
        with open(AUDIT_LOG_PATH, 'r', encoding='utf-8') as f:
            content = f.read()
            
            if not content.strip():
                return "0" * 64
            
            # Parse format mới: tìm FULL_ENTRY trong entry cuối cùng
            lines = content.strip().split('\n')
            
            # Tìm ngược từ cuối lên để lấy FULL_ENTRY của entry cuối
            for line in reversed(lines):
                if line.startswith('FULL_ENTRY:'):
                    return line.split('FULL_ENTRY:')[1].strip()
            
            return "0" * 64
            
    except Exception as e:
        print(f"⚠ Lỗi khi đọc audit log: {e}")
        return "0" * 64


def log_audit(command: str, user: Optional[str] = None, 
               args: Optional[str] = None, status: str = "OK") -> str:
    # Kiểm tra thư mục store đã tồn tại chưa
    if not STORE_PATH.exists():
        # Nếu chưa init, không ghi audit log (tránh tự động tạo thư mục)
        return "0" * 64
    
    # Lấy thông tin cần thiết
    if user is None:
        user = get_current_user()
    
    # Unix timestamp (milliseconds)
    unix_ms = str(int(time.time() * 1000))
    
    # Hash của arguments
    if args is None:
        args = ""
    args_sha256 = hashlib.sha256(args.encode('utf-8')).hexdigest()
    
    # Lấy hash của entry trước đó
    prev_hash = get_last_audit_hash()
    
    # Lấy số thứ tự entry
    entry_num = get_last_audit_entry_num() + 1
    
    # Tính ENTRY_HASH
    # ENTRY_HASH = SHA256(PREV_HASH + UNIX_MS + USER + COMMAND + ARGS_SHA256 + STATUS)
    entry_data = f"{prev_hash}{unix_ms}{user}{command}{args_sha256}{status}"
    entry_hash = hashlib.sha256(entry_data.encode('utf-8')).hexdigest()
    
    # Tạo dòng log với format dễ đọc
    # Truncate hashes để dễ nhìn (6 ký tự đầu + ... + 2 ký tự cuối)
    entry_short = f"{entry_hash[:6]}...{entry_hash[-2:]}"
    prev_short = f"{prev_hash[:6]}...{prev_hash[-2:]}" if prev_hash != "0" * 64 else "0" * 64
    args_short = f"{args_sha256[:6]}...{args_sha256[-2:]}"
    
    log_line = (
        f"ENTRY_NO:   #{entry_num}\n"
        f"ENTRY_HASH: {entry_short}\n"
        f"PREV_HASH:  {prev_short}\n"
        f"TIMESTAMP:  {unix_ms}\n"
        f"USER:       {user}\n"
        f"COMMAND:    {command}\n"
        f"ARGS_SHA256: {args_short}\n"
        f"STATUS:     {status}\n"
        f"FULL_ENTRY: {entry_hash}\n"
        f"FULL_PREV:  {prev_hash}\n"
        f"FULL_ARGS:  {args_sha256}\n"
        f"{'-' * 70}\n"
    )
    
    # Ghi vào file
    try:
        # Tạo file nếu chưa có với permission 0666
        is_new_file = not AUDIT_LOG_PATH.exists()
        if is_new_file:
            AUDIT_LOG_PATH.touch()
            os.chmod(AUDIT_LOG_PATH, 0o666)
        
        with open(AUDIT_LOG_PATH, 'a', encoding='utf-8') as f:
            f.write(log_line)
            f.flush()
            os.fsync(f.fileno())
        
        # Lưu counter và hash
        audit_hash = get_audit_hash()
        save_audit_counter(entry_num, audit_hash)
        
        # Set append-only protection cho file mới
        if is_new_file:
            from snapshot_manager import set_append_only
            set_append_only(AUDIT_LOG_PATH)
            
    except (IOError, PermissionError) as e:
        # Nếu không ghi được, in warning nhưng không raise
        print(f"⚠ Không thể ghi audit log: {e}")
        # Không raise để tránh crash chương trình
    
    return entry_hash


def verify_audit_chain() -> Tuple[bool, List[str]]:
    if not AUDIT_LOG_PATH.exists():
        return True, []  # Log chưa tồn tại, coi như valid
    
    errors = []
    prev_entry_hash = "0" * 64  # Genesis hash
    actual_entry_count = 0  # Đếm số entry thực tế
    last_displayed_entry_no = None  # ENTRY_NO của entry cuối
    
    try:
        with open(AUDIT_LOG_PATH, 'r', encoding='utf-8') as f:
            content = f.read()
            
            # Split theo dấu gạch ngang để lấy từng entry
            entries = content.split('-' * 70)
            
            for entry_num, entry_text in enumerate(entries, 1):
                entry_text = entry_text.strip()
                if not entry_text:
                    continue
                
                actual_entry_count += 1
                
                # Parse entry
                entry_data = {}
                for line in entry_text.split('\n'):
                    line = line.strip()
                    if ':' in line:
                        key, value = line.split(':', 1)
                        entry_data[key.strip()] = value.strip()
                
                # Kiểm tra có đủ fields không
                required_fields = ['FULL_ENTRY', 'FULL_PREV', 'TIMESTAMP', 'USER', 'COMMAND', 'FULL_ARGS', 'STATUS']
                if not all(field in entry_data for field in required_fields):
                    errors.append(f"Entry {entry_num}: Missing required fields")
                    continue
                
                entry_hash = entry_data['FULL_ENTRY']
                prev_hash = entry_data['FULL_PREV']
                unix_ms = entry_data['TIMESTAMP']
                user = entry_data['USER']
                command = entry_data['COMMAND']
                args_sha256 = entry_data['FULL_ARGS']
                status = entry_data['STATUS']
                
                # Verify -1: ENTRY_NO phải khớp với số thứ tự thực tế
                if 'ENTRY_NO' in entry_data:
                    displayed_entry_no = entry_data['ENTRY_NO'].strip()
                    # Format: #123 hoặc # 123
                    if displayed_entry_no.startswith('#'):
                        try:
                            displayed_num = int(displayed_entry_no.replace('#', '').strip())
                            last_displayed_entry_no = displayed_num  # Lưu lại để check cuối
                            if displayed_num != actual_entry_count:
                                errors.append(
                                    f"Entry {actual_entry_count}: ENTRY_NO không khớp! "
                                    f"Expected=#{actual_entry_count}, got=#{displayed_num}"
                                )
                        except ValueError:
                            errors.append(f"Entry {actual_entry_count}: ENTRY_NO format không hợp lệ: {displayed_entry_no}")
                
                # Verify 0: Short display phải khớp với full data
                # Tránh trường hợp sửa phần hiển thị nhưng không sửa phần full
                if 'ENTRY_HASH' in entry_data:
                    displayed_entry = entry_data['ENTRY_HASH']
                    # Check format: abc123...xy
                    if '...' in displayed_entry:
                        expected_short = f"{entry_hash[:6]}...{entry_hash[-2:]}"
                        if displayed_entry != expected_short:
                            errors.append(
                                f"Entry {entry_num}: Displayed ENTRY_HASH không khớp! "
                                f"Expected={expected_short}, got={displayed_entry}"
                            )
                
                if 'PREV_HASH' in entry_data:
                    displayed_prev = entry_data['PREV_HASH']
                    if '...' in displayed_prev and prev_hash != "0" * 64:
                        expected_short = f"{prev_hash[:6]}...{prev_hash[-2:]}"
                        if displayed_prev != expected_short:
                            errors.append(
                                f"Entry {entry_num}: Displayed PREV_HASH không khớp! "
                                f"Expected={expected_short}, got={displayed_prev}"
                            )
                
                if 'ARGS_SHA256' in entry_data:
                    displayed_args = entry_data['ARGS_SHA256']
                    if '...' in displayed_args:
                        expected_short = f"{args_sha256[:6]}...{args_sha256[-2:]}"
                        if displayed_args != expected_short:
                            errors.append(
                                f"Entry {entry_num}: Displayed ARGS_SHA256 không khớp! "
                                f"Expected={expected_short}, got={displayed_args}"
                            )
                
                # Verify 1: PREV_HASH phải khớp với ENTRY_HASH của entry trước
                if prev_hash != prev_entry_hash:
                    errors.append(
                        f"Entry {entry_num}: Hash chain broken! "
                        f"Expected prev_hash={prev_entry_hash[:16]}..., got={prev_hash[:16]}..."
                    )
                
                # Verify 2: ENTRY_HASH phải đúng
                expected_entry_data = f"{prev_hash}{unix_ms}{user}{command}{args_sha256}{status}"
                expected_entry_hash = hashlib.sha256(expected_entry_data.encode('utf-8')).hexdigest()
                
                if entry_hash != expected_entry_hash:
                    errors.append(
                        f"Entry {entry_num}: Invalid entry hash! "
                        f"Expected={expected_entry_hash[:16]}..., got={entry_hash[:16]}..."
                    )
                
                # Update prev_entry_hash cho entry tiếp theo
                prev_entry_hash = entry_hash
        
        # Verify 3: Kiểm tra entry cuối có ENTRY_NO khớp với tổng số entries không
        # Phát hiện xóa entries ở cuối (chỉ check nếu có ENTRY_NO)
        if last_displayed_entry_no is not None:
            if last_displayed_entry_no != actual_entry_count:
                errors.append(
                    f"Entry count mismatch! Last ENTRY_NO is #{last_displayed_entry_no} "
                    f"but found {actual_entry_count} entries. "
                    f"Possible deletion of entries at the end!"
                )
        
        # Verify 4: Kiểm tra với audit counter file
        # Đây là verification quan trọng nhất để phát hiện xóa entries cuối
        if AUDIT_COUNTER_PATH.exists():
            try:
                with open(AUDIT_COUNTER_PATH, 'r', encoding='utf-8') as f:
                    counter_line = f.read().strip()
                    parts = counter_line.split()
                    if len(parts) == 2:
                        expected_count = int(parts[0])
                        expected_hash = parts[1]
                        
                        # Check 4a: So sánh số lượng entries
                        if actual_entry_count != expected_count:
                            errors.append(
                                f"CRITICAL: Audit counter mismatch! "
                                f"Counter file says {expected_count} entries, "
                                f"but found only {actual_entry_count} entries. "
                                f"Audit log has been tampered (entries deleted)!"
                            )
                        
                        # Check 4b: So sánh hash của toàn bộ audit log
                        current_hash = get_audit_hash()
                        if current_hash != expected_hash:
                            errors.append(
                                f"CRITICAL: Audit log hash mismatch! "
                                f"Expected={expected_hash[:16]}..., "
                                f"got={current_hash[:16]}... "
                                f"Audit log has been modified!"
                            )
            except (ValueError, IOError) as e:
                errors.append(f"Error reading audit counter: {e}")
        
        is_valid = len(errors) == 0
        return is_valid, errors
        
    except Exception as e:
        errors.append(f"Error reading audit log: {e}")
        return False, errors


def read_audit_log(limit: Optional[int] = None) -> List[Dict[str, str]]:
    if not AUDIT_LOG_PATH.exists():
        return []
    
    entries = []
    
    try:
        with open(AUDIT_LOG_PATH, 'r', encoding='utf-8') as f:
            content = f.read()
            
            # Split theo dấu gạch ngang
            entry_texts = content.split('-' * 70)
            
            # Lấy từ cuối nếu có limit
            if limit:
                entry_texts = entry_texts[-limit:]
            
            for entry_text in entry_texts:
                entry_text = entry_text.strip()
                if not entry_text:
                    continue
                
                # Parse entry
                entry_data = {}
                for line in entry_text.split('\n'):
                    line = line.strip()
                    if ':' in line:
                        key, value = line.split(':', 1)
                        entry_data[key.strip()] = value.strip()
                
                # Tạo entry dict
                if 'FULL_ENTRY' in entry_data and 'TIMESTAMP' in entry_data:
                    try:
                        timestamp = int(entry_data['TIMESTAMP'])
                        entry = {
                            "entry_hash": entry_data.get('FULL_ENTRY', ''),
                            "prev_hash": entry_data.get('FULL_PREV', ''),
                            "timestamp": timestamp,
                            "timestamp_str": datetime.fromtimestamp(timestamp / 1000).isoformat(),
                            "user": entry_data.get('USER', ''),
                            "command": entry_data.get('COMMAND', ''),
                            "args_sha256": entry_data.get('FULL_ARGS', ''),
                            "status": entry_data.get('STATUS', '')
                        }
                        entries.append(entry)
                    except (ValueError, KeyError):
                        continue
    
    except Exception as e:
        print(f"⚠ Lỗi khi đọc audit log: {e}")
    
    return entries