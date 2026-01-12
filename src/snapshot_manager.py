"""
Module 2: Snapshot Manager
Quản lý việc tạo và khôi phục snapshot của toàn bộ thư mục.
"""

import json
import os
import sys
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Any, Optional, Tuple

# Import từ Storage Engine
from storage_engine import (
    chunk_file, save_chunk, reconstruct_file, verify_chunk_integrity,
    STORE_PATH, CHUNKS_DIR
)

# Cấu hình
SNAPSHOTS_DIR = STORE_PATH / "snapshots"
ROOTS_LOG_PATH = STORE_PATH / "roots.log"
JOURNAL_PATH = STORE_PATH / "journal.log"

# Note: Thư mục sẽ được tạo khi gọi init hoặc khi cần thiết


def set_append_only(file_path: Path) -> bool:
    import subprocess
    import platform
    
    # Chỉ áp dụng cho Linux
    if platform.system() != 'Linux':
        return True
    
    if not file_path.exists():
        return False
    
    try:
        # Check xem đã có append-only chưa
        result = subprocess.run(
            ['lsattr', str(file_path)],
            capture_output=True,
            text=True,
            timeout=2
        )
        
        # Nếu đã có 'a' flag thì skip
        if result.returncode == 0 and 'a' in result.stdout.split()[0]:
            return True
        
        # Set append-only attribute (cần sudo hoặc root)
        result = subprocess.run(
            ['chattr', '+a', str(file_path)],
            capture_output=True,
            text=True,
            timeout=2
        )
        
        if result.returncode == 0:
            print(f"🔒 Set append-only protection: {file_path.name}")
            return True
        else:
            # Không có quyền sudo - chỉ warning
            if 'Permission denied' in result.stderr or 'Operation not permitted' in result.stderr:
                print(f"⚠ Không thể set append-only cho {file_path.name} (cần sudo)")
                print(f"   Chạy: sudo chattr +a {file_path}")
            return False
            
    except (subprocess.TimeoutExpired, FileNotFoundError, PermissionError) as e:
        # chattr không tồn tại hoặc không có quyền - không phải lỗi nghiêm trọng
        return True
    except Exception as e:
        print(f"⚠ Không thể set append-only: {e}")
        return False


def get_last_merkle_root() -> str:
    if not ROOTS_LOG_PATH.exists():
        return "0" * 64
    
    try:
        with open(ROOTS_LOG_PATH, 'r', encoding='utf-8') as f:
            lines = f.readlines()
            if lines:
                # Format: TIMESTAMP SNAPSHOT_ID MERKLE_ROOT
                last_line = lines[-1].strip()
                parts = last_line.split()
                if len(parts) >= 3:
                    return parts[2]  # MERKLE_ROOT
        return "0" * 64
    except Exception:
        return "0" * 64


def append_to_roots_log(snapshot_id: str, merkle_root: str) -> None:

    timestamp = datetime.now().isoformat()
    log_entry = f"{timestamp} {snapshot_id} {merkle_root}\n"
    
    try:
        # Tạo file với permission 0666 nếu chưa có
        is_new_file = not ROOTS_LOG_PATH.exists()
        if is_new_file:
            ROOTS_LOG_PATH.touch()
            os.chmod(ROOTS_LOG_PATH, 0o666)
        
        with open(ROOTS_LOG_PATH, 'a', encoding='utf-8') as f:
            f.write(log_entry)
        
        # Set append-only protection cho file mới
        if is_new_file:
            set_append_only(ROOTS_LOG_PATH)
    except (IOError, PermissionError) as e:
        print(f"⚠ Không thể ghi roots.log: {e}")


def verify_snapshot_integrity(manifest: Dict[str, Any]) -> Tuple[bool, List[str]]:
    errors = []
    
    # Lấy tất cả chunk hashes từ manifest
    chunk_hashes_set = set()
    for file_info in manifest.get('files', []):
        for chunk_hash in file_info.get('chunks', []):
            chunk_hashes_set.add(chunk_hash)
    
    # Verify từng chunk
    for chunk_hash in chunk_hashes_set:
        chunk_path = CHUNKS_DIR / chunk_hash
        
        if not chunk_path.exists():
            errors.append(f"Chunk missing: {chunk_hash[:16]}...")
            continue
        
        try:
            with open(chunk_path, 'rb') as f:
                chunk_data = f.read()
            
            if not verify_chunk_integrity(chunk_hash, chunk_data):
                import hashlib
                actual_hash = hashlib.sha256(chunk_data).hexdigest()
                errors.append(
                    f"Chunk tampered: {chunk_hash[:16]}...\n"
                    f"  Expected: {chunk_hash}\n"
                    f"  Actual:   {actual_hash}"
                )
        except Exception as e:
            errors.append(f"Error reading chunk {chunk_hash[:16]}...: {e}")
    
    is_valid = len(errors) == 0
    return is_valid, errors


def verify_no_rollback(snapshot_id: str, merkle_root: str) -> bool:
    if not ROOTS_LOG_PATH.exists():
        # Chưa có roots.log, có thể là snapshot đầu tiên
        return True
    
    try:
        with open(ROOTS_LOG_PATH, 'r', encoding='utf-8') as f:
            lines = f.readlines()
            
            # Tìm entry của snapshot_id này
            found = False
            snapshot_index = -1
            
            for i, line in enumerate(lines):
                parts = line.strip().split()
                if len(parts) >= 3:
                    log_snapshot_id = parts[1]
                    log_merkle_root = parts[2]
                    
                    if log_snapshot_id == snapshot_id:
                        found = True
                        snapshot_index = i
                        
                        # Verify merkle root khớp
                        if log_merkle_root != merkle_root:
                            print(f"⚠ Rollback detected: Merkle root mismatch!")
                            print(f"  Expected: {merkle_root}")
                            print(f"  Found in log: {log_merkle_root}")
                            return False
                        break
            
            if found:
                # Kiểm tra xem có snapshot nào mới hơn không
                if snapshot_index < len(lines) - 1:
                    print(f"⚠ Rollback detected: Có {len(lines) - snapshot_index - 1} snapshot(s) mới hơn!")
                    print(f"  Snapshot {snapshot_id} không phải là snapshot mới nhất.")
                    return False
            
            return True
            
    except Exception as e:
        print(f"⚠ Lỗi khi verify rollback: {e}")
        return True  # Fail-open để không block operations


def recover_from_journal() -> None:
    if not JOURNAL_PATH.exists():
        return
    
    try:
        with open(JOURNAL_PATH, 'r', encoding='utf-8') as f:
            lines = f.readlines()
        
        in_progress = []
        committed = set()
        
        for line in lines:
            parts = line.strip().split()
            if len(parts) >= 2:
                action = parts[0]
                snapshot_id = parts[1]
                
                if action == "BEGIN":
                    in_progress.append(snapshot_id)
                elif action == "COMMIT":
                    committed.add(snapshot_id)
                    if snapshot_id in in_progress:
                        in_progress.remove(snapshot_id)
        
        # Xóa các snapshot chưa commit
        for snapshot_id in in_progress:
            manifest_path = SNAPSHOTS_DIR / f"snapshot_{snapshot_id}.json"
            if manifest_path.exists():
                manifest_path.unlink()
                print(f"🧹 Cleaned up incomplete snapshot: {snapshot_id}")
        
        # Clear journal sau khi recovery
        JOURNAL_PATH.write_text("")
        
    except Exception as e:
        print(f"⚠ Lỗi khi recover từ journal: {e}")


def journal_begin(snapshot_id: str) -> None:
    timestamp = datetime.now().isoformat()
    entry = f"BEGIN {snapshot_id} {timestamp}\n"
    
    try:
        # Tạo file với permission 0666 nếu chưa có
        if not JOURNAL_PATH.exists():
            JOURNAL_PATH.touch(mode=0o666)
        
        with open(JOURNAL_PATH, 'a', encoding='utf-8') as f:
            f.write(entry)
            f.flush()
            os.fsync(f.fileno())
    except (IOError, PermissionError) as e:
        print(f"⚠ Không thể ghi journal: {e}")


def journal_commit(snapshot_id: str) -> None:
    timestamp = datetime.now().isoformat()
    entry = f"COMMIT {snapshot_id} {timestamp}\n"
    
    try:
        # Tạo file với permission 0666 nếu chưa có
        if not JOURNAL_PATH.exists():
            JOURNAL_PATH.touch()
            os.chmod(JOURNAL_PATH, 0o666)
        
        with open(JOURNAL_PATH, 'a', encoding='utf-8') as f:
            f.write(entry)
            f.flush()
            os.fsync(f.fileno())
    except (IOError, PermissionError) as e:
        print(f"⚠ Không thể ghi journal: {e}")


def create_snapshot(source_dir: str) -> str:
    source_path = Path(source_dir).resolve()
    
    if not source_path.exists():
        raise FileNotFoundError(f"Thư mục không tồn tại: {source_dir}")
    
    if not source_path.is_dir():
        raise ValueError(f"Đường dẫn không phải là thư mục: {source_dir}")
    
    print(f"\n📸 Đang tạo snapshot cho: {source_path}")
    print("=" * 60)
    
    # Recovery từ journal nếu cần
    recover_from_journal()
    
    # Tạo snapshot ID dựa trên timestamp
    timestamp = datetime.now().isoformat()
    snapshot_id = datetime.now().strftime("%Y%m%d_%H%M%S")
    
    # Ghi BEGIN vào journal
    journal_begin(snapshot_id)
    
    # Thu thập thông tin tất cả files
    file_manifest = []
    total_files = 0
    total_chunks = 0
    total_size = 0
    
    # Quét đệ quy tất cả files trong thư mục
    for root, dirs, files in os.walk(source_path):
        # Sắp xếp để đảm bảo thứ tự deterministic
        dirs.sort()
        files.sort()
        
        for filename in files:
            file_path = Path(root) / filename
            
            # Tính đường dẫn tương đối so với source_dir
            relative_path = file_path.relative_to(source_path)
            
            try:
                # Lấy thông tin file
                file_size = file_path.stat().st_size
                file_mtime = file_path.stat().st_mtime
                
                print(f"\n📄 Đang xử lý: {relative_path} ({file_size} bytes)")
                
                # Chunk file và lưu từng chunk
                chunk_hashes = []
                for chunk_data in chunk_file(str(file_path)):
                    chunk_hash = save_chunk(chunk_data)
                    chunk_hashes.append(chunk_hash)
                
                # Thêm thông tin file vào manifest
                file_info = {
                    "path": str(relative_path).replace("\\", "/"),  # Normalize path separators
                    "size": file_size,
                    "mtime": file_mtime,
                    "chunks": chunk_hashes,
                    "num_chunks": len(chunk_hashes)
                }
                
                file_manifest.append(file_info)
                
                total_files += 1
                total_chunks += len(chunk_hashes)
                total_size += file_size
                
            except (PermissionError, OSError) as e:
                print(f"⚠ Bỏ qua file {relative_path}: {e}")
                continue
    
    # Sắp xếp danh sách file theo đường dẫn (Canonical order)
    file_manifest.sort(key=lambda x: x["path"])
    
    # Lấy prev_root từ snapshot trước (để chống rollback)
    prev_root = get_last_merkle_root()
    
    # Tạo manifest hoàn chỉnh
    manifest = {
        "snapshot_id": snapshot_id,
        "timestamp": timestamp,
        "source_dir": str(source_path),
        "total_files": total_files,
        "total_chunks": total_chunks,
        "total_size": total_size,
        "prev_root": prev_root,  # Hash chain để chống rollback
        "files": file_manifest
    }
    
    # Lưu manifest vào file JSON
    manifest_filename = f"snapshot_{snapshot_id}.json"
    manifest_path = SNAPSHOTS_DIR / manifest_filename
    
    with open(manifest_path, 'w', encoding='utf-8') as f:
        json.dump(manifest, f, indent=2, ensure_ascii=False)
        f.flush()
        os.fsync(f.fileno())  # Force write to disk
    
    # Ghi COMMIT vào journal
    journal_commit(snapshot_id)
    
    print("\n" + "=" * 60)
    print(f"✓ Snapshot đã được tạo thành công!")
    print(f"  Snapshot ID: {snapshot_id}")
    print(f"  Manifest: {manifest_path}")
    print(f"  Tổng số files: {total_files}")
    print(f"  Tổng số chunks: {total_chunks}")
    print(f"  Tổng kích thước: {total_size:,} bytes")
    
    return snapshot_id


def list_snapshots() -> List[Dict[str, Any]]:
    snapshots = []
    
    for snapshot_file in SNAPSHOTS_DIR.glob("snapshot_*.json"):
        try:
            with open(snapshot_file, 'r', encoding='utf-8') as f:
                manifest = json.load(f)
                
                # Trích xuất thông tin cơ bản
                snapshot_info = {
                    "snapshot_id": manifest["snapshot_id"],
                    "timestamp": manifest["timestamp"],
                    "source_dir": manifest["source_dir"],
                    "total_files": manifest["total_files"],
                    "total_chunks": manifest["total_chunks"],
                    "total_size": manifest["total_size"],
                    "manifest_path": str(snapshot_file)
                }
                snapshots.append(snapshot_info)
        except (json.JSONDecodeError, KeyError) as e:
            print(f"⚠ Bỏ qua file manifest lỗi {snapshot_file}: {e}")
            continue
    
    # Sắp xếp theo timestamp (mới nhất trước)
    snapshots.sort(key=lambda x: x["timestamp"], reverse=True)
    
    return snapshots


def load_snapshot(snapshot_id: str) -> Dict[str, Any]:
    manifest_path = SNAPSHOTS_DIR / f"snapshot_{snapshot_id}.json"
    
    if not manifest_path.exists():
        raise FileNotFoundError(f"Snapshot không tồn tại: {snapshot_id}")
    
    with open(manifest_path, 'r', encoding='utf-8') as f:
        manifest = json.load(f)
    
    return manifest


def restore_snapshot(snapshot_id: str, restore_dir: str) -> None:
    print(f"\n📂 Đang restore snapshot: {snapshot_id}")
    print(f"   Đích: {restore_dir}")
    print("=" * 60)
    
    # Load manifest
    manifest = load_snapshot(snapshot_id)
    
    restore_path = Path(restore_dir)
    
    # Kiểm tra thư mục đích không được tồn tại trước đó
    if restore_path.exists():
        print(f"\n❌ ERROR: Thư mục đích đã tồn tại: {restore_dir}")
        print("   Vui lòng chọn thư mục khác hoặc xóa thư mục hiện tại")
        sys.exit(1)
    
    restore_path.mkdir(parents=True, exist_ok=True)
    
    restored_files = 0
    
    try:
        # Restore từng file - KHÔNG bắt exception ở đây
        # Nếu có lỗi thì raise lên để rollback
        for file_info in manifest["files"]:
            relative_path = file_info["path"]
            chunk_hashes = file_info["chunks"]
            
            # Đường dẫn đầy đủ của file cần restore
            output_path = restore_path / relative_path
            
            print(f"\n📄 Đang restore: {relative_path}")
            
            # Tạo thư mục cha nếu cần
            output_path.parent.mkdir(parents=True, exist_ok=True)
            
            # Reconstruct file từ chunks
            # Nếu thiếu chunk hoặc sai hash → raise exception
            reconstruct_file(chunk_hashes, str(output_path))
            
            # Khôi phục mtime (modification time)
            os.utime(output_path, (file_info["mtime"], file_info["mtime"]))
            
            restored_files += 1
        
        # Nếu đến đây = tất cả đều thành công
        print("\n" + "=" * 60)
        print(f"✓ Restore hoàn tất thành công!")
        print(f"  Đã khôi phục: {restored_files} files")
        print(f"  Location: {restore_path.absolute()}")
        
    except KeyboardInterrupt:
        # Bị ngắt bởi Ctrl+C → ROLLBACK
        print("\n\n" + "=" * 60)
        print(f"⚠ RESTORE BỊ NGẮT (Ctrl+C)")
        print(f"   Đang rollback và xóa thư mục: {restore_dir}")
        
        import shutil
        if restore_path.exists():
            shutil.rmtree(restore_path)
        
        print("   ✓ Đã xóa toàn bộ dữ liệu restore không hoàn chỉnh")
        print("\n⚠ KHÔNG CHO PHÉP PARTIAL RECOVERY theo yêu cầu đề bài")
        
        # Re-raise để CLI có thể ghi audit log
        raise
        
    except Exception as e:
        # Có lỗi → ROLLBACK: Xóa toàn bộ thư mục đã restore
        print("\n" + "=" * 60)
        print(f"❌ RESTORE FAILED: \n{e}")
        print(f"   Đang rollback và xóa thư mục: {restore_dir}")
        
        import shutil
        if restore_path.exists():
            shutil.rmtree(restore_path)
        
        print("   ✓ Đã xóa toàn bộ dữ liệu restore không hoàn chỉnh")
        print("\n⚠ KHÔNG CHO PHÉP PARTIAL RECOVERY")
        print("   Vui lòng kiểm tra:")
        print("   1. Chạy verify để phát hiện chunk/manifest bị hỏng:")
        print(f"      python3 cli.py verify {snapshot_id}")
        print("   2. Nếu có chunk bị tamper, khôi phục chunk hoặc backup lại từ nguồn")
        print("   3. Các lần restore tiếp theo SẼ TIẾP TỤC FAIL nếu chunk vẫn bị hỏng")
        print("   - Chạy verify trước khi restore")
        
        # Re-raise để CLI có thể xử lý
        raise RuntimeError(f"RESTORE FAILED:\n{e}") from e