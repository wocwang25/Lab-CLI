#!/usr/bin/env python3
"""
Master Test Script - Tự động test tất cả 7 yêu cầu đề bài
Chạy tất cả test cases và báo cáo kết quả chi tiết
Sử dụng data có sẵn từ thư mục resources/
"""

import sys
import subprocess
import shutil
from pathlib import Path
from datetime import datetime

LAB_DIR = Path(__file__).parent.parent
STORE_DIR = LAB_DIR / "store"
RESOURCES_DIR = LAB_DIR / "resources"

def run_command(cmd, verbose=True):
    """Run command and return result"""
    print(f"    $ {cmd}")
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True, cwd=LAB_DIR)
    if verbose and result.stdout:
        print(result.stdout)
    if verbose and result.stderr:
        print(f"STDERR: {result.stderr}")
    return result.returncode, result.stdout, result.stderr

def print_header(title, requirement_num):
    """Print test header"""
    print("\n" + "=" * 70)
    print(f"YÊU CẦU #{requirement_num}: {title}")
    print("=" * 70)

def print_result(passed, message):
    """Print test result"""
    status = "✓ PASSED" if passed else "❌ FAILED"
    print(f"\n{status}: {message}\n")
    return passed

def cleanup():
    """Cleanup test data - chỉ xóa store, giữ lại test directories"""
    import os
    import stat
    
    def handle_remove_readonly(func, path, exc):
        os.chmod(path, stat.S_IWRITE | stat.S_IREAD | stat.S_IEXEC)
        func(path)
    
    # Chỉ xóa store directory, giữ lại test directories để xem kết quả
    if STORE_DIR.exists():
        shutil.rmtree(STORE_DIR, onerror=handle_remove_readonly)
    
    # Không xóa test directories - để user xem kết quả
    # for path in LAB_DIR.glob("test_*"):
    #     if path.is_dir():
    #         shutil.rmtree(path, onerror=handle_remove_readonly)

def test_1_restore_compare():
    print_header("Restore và So sánh Cấu trúc + Nội dung", 1)
    
    try:
        # Init
        print("[1.1] Khởi tạo hệ thống...")
        run_command("python3 cli.py init")
        
        # Copy resources to test directory
        print("[1.2] Copy data từ resources...")
        test_data = LAB_DIR / "test_data_1"
        if test_data.exists():
            shutil.rmtree(test_data)
        shutil.copytree(RESOURCES_DIR, test_data)
        
        # Get original file list from RESOURCES_DIR (not from test_data which will be modified)
        original_files = list(RESOURCES_DIR.rglob('*'))
        original_files = [f for f in original_files if f.is_file()]
        print(f"    Có {len(original_files)} files trong test data")
        
        # Backup
        print("[1.3] Backup...")
        rc, out, err = run_command(f"python3 cli.py backup {test_data}")
        if rc != 0:
            return print_result(False, "Backup failed")
        
        # Extract snapshot ID
        snapshot_id = None
        for line in out.split('\n'):
            if 'Snapshot ID:' in line:
                snapshot_id = line.split(':')[1].strip()
                break
        
        if not snapshot_id:
            return print_result(False, "Cannot find snapshot ID")
        
        print(f"    Snapshot: {snapshot_id}")
        
        # Delete some files
        print("[1.4] Xóa một số files từ source...")
        files_to_delete = list(test_data.glob('*.jpg'))[:2]  # Delete 2 jpg files
        for f in files_to_delete:
            f.unlink()
        print(f"    Đã xóa {len(files_to_delete)} files")
        
        # Restore
        print("[1.5] Restore snapshot...")
        restore_dir = LAB_DIR / "test_restored_1"
        rc, out, err = run_command(f"python3 cli.py restore {snapshot_id} {restore_dir}")
        if rc != 0:
            return print_result(False, "Restore failed")
        
        # Compare
        print("[1.6] So sánh cấu trúc và nội dung...")
        
        # Check all original files are restored
        restored_files = list(restore_dir.rglob('*'))
        restored_files = [f for f in restored_files if f.is_file()]
        
        if len(restored_files) != len(original_files):
            return print_result(False, f"Số lượng files không khớp: {len(restored_files)} vs {len(original_files)}")
        
        # Compare content of all files with RESOURCES_DIR
        for orig_file in original_files:
            rel_path = orig_file.relative_to(RESOURCES_DIR)
            restored_file = restore_dir / rel_path
            
            if not restored_file.exists():
                return print_result(False, f"{rel_path} không được restore")
            
            # Compare content byte by byte
            if orig_file.read_bytes() != restored_file.read_bytes():
                return print_result(False, f"Nội dung {rel_path} không khớp")
        
        print(f"    ✓ Đã verify {len(original_files)} files - tất cả đều khớp!")
        
        # Không cleanup - giữ lại để kiểm tra
        print(f"    Kết quả lưu tại: {test_data} và {restore_dir}")
        
        return print_result(True, "Restore khôi phục đúng cấu trúc và nội dung!")
        
    except Exception as e:
        return print_result(False, f"Exception: {e}")

def test_2_tamper_chunk():
    print_header("Tamper Chunk Detection", 2)
    
    try:
        # Cleanup to avoid rollback detection from previous tests
        print("[2.0] Cleanup store...")
        if STORE_DIR.exists():
            shutil.rmtree(STORE_DIR)
        run_command("python3 cli.py init")
        
        # Copy resources
        print("[2.1] Copy data từ resources (PDF file)...")
        test_data = LAB_DIR / "test_data_2"
        if test_data.exists():
            shutil.rmtree(test_data)
        test_data.mkdir()
        
        # Copy PDF file (large file to ensure chunks)
        pdf_file = RESOURCES_DIR / "PDF203mb.pdf"
        if pdf_file.exists():
            shutil.copy(pdf_file, test_data / "test.pdf")
            print(f"    Copied {pdf_file.name} ({pdf_file.stat().st_size / 1024 / 1024:.1f} MB)")
        else:
            # Fallback to any file
            for f in RESOURCES_DIR.glob('*'):
                if f.is_file():
                    shutil.copy(f, test_data / f.name)
                    break
        
        # Backup
        print("[2.2] Backup...")
        rc, out, err = run_command(f"python3 cli.py backup {test_data}")
        if rc != 0:
            return print_result(False, f"Backup failed: {err}")
        
        snapshot_id = None
        for line in out.split('\n'):
            if 'Snapshot ID:' in line:
                snapshot_id = line.split(':')[1].strip()
                break
        
        if not snapshot_id:
            return print_result(False, "Cannot find snapshot ID")
        print(f"    Snapshot: {snapshot_id}")
        
        # Verify (should pass)
        print("[2.3] Verify ban đầu...")
        rc, out, err = run_command(f"python3 cli.py verify {snapshot_id}")
        if rc != 0:
            return print_result(False, "Initial verify failed")
        
        # Tamper chunk
        print("[2.4] Tamper 1 byte trong chunk...")
        chunks = list(Path("store/chunks").glob("*"))
        if not chunks:
            return print_result(False, "No chunks found")
        
        chunk = chunks[0]
        orig = chunk.read_bytes()
        tampered = bytearray(orig)
        tampered[0] = (tampered[0] + 1) % 256
        chunk.write_bytes(bytes(tampered))
        print(f"    Tampered: {chunk.name[:16]}...")
        
        # Verify (should fail)
        print("[2.5] Verify sau khi tamper...")
        rc, out, err = run_command(f"python3 cli.py verify {snapshot_id}")
        
        # Restore chunk
        chunk.write_bytes(orig)
        
        # Không cleanup - giữ lại để kiểm tra
        print(f"    Kết quả lưu tại: {test_data}")
        
        if rc != 0 and ("CHUNK INTEGRITY FAILED" in out or "tampered" in out.lower()):
            return print_result(True, "Verify detect được chunk bị sửa!")
        else:
            return print_result(False, "Verify KHÔNG detect được chunk bị sửa")
        
    except Exception as e:
        return print_result(False, f"Exception: {e}")

def test_3_tamper_manifest():
    print_header("Tamper Manifest Detection", 3)
    
    try:
        # Cleanup to avoid rollback detection from previous tests
        print("[3.0] Cleanup store...")
        if STORE_DIR.exists():
            shutil.rmtree(STORE_DIR)
        run_command("python3 cli.py init")
        
        # Copy resources
        print("[3.1] Copy data từ resources (images)...")
        test_data = LAB_DIR / "test_data_3"
        if test_data.exists():
            shutil.rmtree(test_data)
        test_data.mkdir()
        
        # Copy image files
        for img_file in RESOURCES_DIR.glob('*.jpg'):
            shutil.copy(img_file, test_data / img_file.name)
        
        file_count = len(list(test_data.glob('*')))
        print(f"    Copied {file_count} image files")
        
        # Backup
        print("[3.2] Backup...")
        rc, out, err = run_command(f"python3 cli.py backup {test_data}")
        
        snapshot_id = None
        for line in out.split('\n'):
            if 'Snapshot ID:' in line:
                snapshot_id = line.split(':')[1].strip()
                break
        
        # Verify (should pass)
        print("[3.3] Verify ban đầu...")
        rc, out, err = run_command(f"python3 cli.py verify {snapshot_id}")
        if rc != 0:
            return print_result(False, "Initial verify failed")
        
        # Tamper manifest
        print("[3.4] Sửa manifest (chunk hash)...")
        manifest_path = Path(f"store/snapshots/snapshot_{snapshot_id}.json")
        
        import json
        with open(manifest_path, 'r') as f:
            manifest = json.load(f)
        
        # Change a chunk hash (this will affect Merkle Root)
        original_chunks = manifest['files'][0]['chunks'].copy()
        if original_chunks:
            old_hash = original_chunks[0]
            new_hash = 'X' * 64  # Invalid hash
            manifest['files'][0]['chunks'][0] = new_hash
            
            with open(manifest_path, 'w') as f:
                json.dump(manifest, f, indent=2)
            
            print(f"    Changed chunk hash: {old_hash[:16]}... -> {new_hash[:16]}...")
        else:
            return print_result(False, "No chunks to tamper")
        
        # Verify (should fail)
        print("[3.5] Verify sau khi sửa manifest...")
        rc, out, err = run_command(f"python3 cli.py verify {snapshot_id}")
        
        # Restore manifest
        manifest['files'][0]['chunks'][0] = original_chunks[0]
        with open(manifest_path, 'w') as f:
            json.dump(manifest, f, indent=2)
        
        # Không cleanup - giữ lại để kiểm tra
        print(f"    Kết quả lưu tại: {test_data}")
        
        if rc != 0 and ("VERIFY FAILED" in out or "không khớp" in out):
            return print_result(True, "Verify detect được manifest bị sửa!")
        else:
            return print_result(False, "Verify KHÔNG detect được manifest bị sửa")
        
    except Exception as e:
        return print_result(False, f"Exception: {e}")

def test_4_rollback():
    print_header("Rollback Detection", 4)
    
    try:
        # Create test data
        print("[4.1] Tạo snapshot cũ (1 file)...")
        test_data = LAB_DIR / "test_data_4"
        if test_data.exists():
            shutil.rmtree(test_data)
        test_data.mkdir()
        
        # Copy 1 file for old snapshot
        first_file = list(RESOURCES_DIR.glob('*.jpg'))[0]
        shutil.copy(first_file, test_data / first_file.name)
        
        rc, out, err = run_command(f"python3 cli.py backup {test_data}")
        old_snapshot_id = None
        for line in out.split('\n'):
            if 'Snapshot ID:' in line:
                old_snapshot_id = line.split(':')[1].strip()
                break
        
        print(f"    Old snapshot: {old_snapshot_id}")
        
        # Create newer snapshot
        print("[4.2] Tạo snapshot mới (thêm files)...")
        # Add more files
        for img_file in list(RESOURCES_DIR.glob('*.jpg'))[1:3]:
            shutil.copy(img_file, test_data / img_file.name)
        
        import time
        time.sleep(2)  # Đảm bảo timestamp khác
        
        rc, out, err = run_command(f"python3 cli.py backup {test_data}")
        new_snapshot_id = None
        for line in out.split('\n'):
            if 'Snapshot ID:' in line:
                new_snapshot_id = line.split(':')[1].strip()
                break
        
        print(f"    New snapshot: {new_snapshot_id}")
        
        # Verify new snapshot (should pass)
        print("[4.3] Verify snapshot mới...")
        rc, out, err = run_command(f"python3 cli.py verify {new_snapshot_id}")
        if rc != 0:
            return print_result(False, "New snapshot verify failed")
        
        # Replace new with old (rollback attack)
        print("[4.4] Thay snapshot mới bằng cũ (rollback attack)...")
        old_manifest = Path(f"store/snapshots/snapshot_{old_snapshot_id}.json")
        new_manifest = Path(f"store/snapshots/snapshot_{new_snapshot_id}.json")
        
        # Backup new manifest
        import shutil as sh
        new_manifest_backup = new_manifest.with_suffix('.json.bak')
        sh.copy(new_manifest, new_manifest_backup)
        
        # Replace with old
        sh.copy(old_manifest, new_manifest)
        print("    Đã thay manifest mới bằng cũ")
        
        # Verify (should detect rollback)
        print("[4.5] Verify sau khi rollback...")
        rc, out, err = run_command(f"python3 cli.py verify {new_snapshot_id}")
        
        # Restore manifest
        sh.copy(new_manifest_backup, new_manifest)
        new_manifest_backup.unlink()
        
        # Không cleanup - giữ lại để kiểm tra
        print(f"    Kết quả lưu tại: {test_data}")
        
        if rc != 0 and ("ROLLBACK" in out or "rollback" in out.lower()):
            return print_result(True, "Detect được rollback attack!")
        else:
            return print_result(False, "KHÔNG detect được rollback attack")
        
    except Exception as e:
        return print_result(False, f"Exception: {e}")

def test_5_crash_recovery():
    print_header("Crash Recovery (WAL/Journal)", 5)
    
    try:
        # Copy all resources (large data set)
        print("[5.1] Copy toàn bộ resources (để backup lâu hơn)...")
        test_data = LAB_DIR / "test_data_5"
        if test_data.exists():
            shutil.rmtree(test_data)
        shutil.copytree(RESOURCES_DIR, test_data)
        
        total_size = sum(f.stat().st_size for f in test_data.rglob('*') if f.is_file())
        print(f"    Total size: {total_size / 1024 / 1024:.1f} MB")
        
        # Start backup in background and kill it
        print("[5.2] Bắt đầu backup và kill giữa chừng...")
        import subprocess
        import time
        import signal
        
        proc = subprocess.Popen(
            f"python3 cli.py backup {test_data}",
            shell=True,
            cwd=LAB_DIR,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE
        )
        
        time.sleep(0.5)  # Let it start
        proc.send_signal(signal.SIGKILL)
        proc.wait()
        print("    Đã kill process backup")
        
        # Check journal
        journal_path = Path("store/journal.log")
        if journal_path.exists():
            journal = journal_path.read_text()
            print(f"    Journal có {journal.count('BEGIN')} BEGIN, {journal.count('COMMIT')} COMMIT")
        
        # Try to list snapshots (should work)
        print("[5.3] List snapshots sau khi crash...")
        rc, out, err = run_command("python3 cli.py list")
        if rc != 0:
            return print_result(False, "List failed after crash")
        
        # Check no incomplete snapshot in list
        snapshot_count = out.count("Snapshot ID:")
        print(f"    Snapshots hợp lệ: {snapshot_count}")
        
        # Try another backup (should work)
        print("[5.4] Thử backup mới sau crash...")
        test_data2 = LAB_DIR / "test_data_5b"
        if test_data2.exists():
            shutil.rmtree(test_data2)
        test_data2.mkdir()
        
        # Copy one file from resources
        first_img = list(RESOURCES_DIR.glob('*.jpg'))[0]
        shutil.copy(first_img, test_data2 / first_img.name)
        
        rc, out, err = run_command(f"python3 cli.py backup {test_data2}")
        
        # Không cleanup - giữ lại để kiểm tra
        print(f"    Kết quả lưu tại: {test_data} và {test_data2}")
        
        if rc == 0:
            return print_result(True, "Store hoạt động bình thường sau crash!")
        else:
            return print_result(False, "Store bị lỗi sau crash")
        
    except Exception as e:
        return print_result(False, f"Exception: {e}")

def test_6_policy_deny():
    print_header("Policy Enforcement - DENY", 6)
    
    try:
        # Simulate user without permission
        print("[6.1] Kiểm tra policy...")
        
        # Read current policy
        policy_path = LAB_DIR / "policy.yaml"
        if not policy_path.exists():
            return print_result(False, "Policy file not found")
        
        import yaml
        with open(policy_path, 'r') as f:
            policy = yaml.safe_load(f)
        
        # Find auditor user
        auditor_user = None
        for user, role in policy.get('users', {}).items():
            if role == 'auditor':
                auditor_user = user
                break
        
        if not auditor_user:
            print("    Không tìm thấy auditor user, thêm vào policy...")
            policy['users']['testauditor'] = 'auditor'
            with open(policy_path, 'w') as f:
                yaml.dump(policy, f, default_flow_style=False)
            auditor_user = 'testauditor'
        
        print(f"    Auditor user: {auditor_user}")
        
        # Simulate auditor trying to backup (should DENY)
        print("[6.2] Simulate auditor chạy backup (should DENY)...")
        
        # Create test command that simulates auditor
        test_script = LAB_DIR / "test_policy_sim.py"
        test_script.write_text(f"""
                import sys
                sys.path.insert(0, '.')
                from cli import enforce_policy
                try:
                    enforce_policy('{auditor_user}', 'backup', args='/test/path')
                    print('NOT_DENIED')
                except SystemExit:
                    print('DENIED')
                """)
        
        rc, out, err = run_command("python3 test_policy_sim.py")
        test_script.unlink()
        
        denied = "DENIED" in out or "DENY" in out
        
        # Check audit log
        print("[6.3] Kiểm tra audit log...")
        audit_path = Path("store/audit.log")
        if audit_path.exists():
            audit_content = audit_path.read_text()
            has_deny = auditor_user in audit_content and "DENY" in audit_content
            print(f"    Audit log có DENY entry: {has_deny}")
        else:
            has_deny = False
        
        if denied and has_deny:
            return print_result(True, f"User '{auditor_user}' bị DENY và ghi audit log!")
        else:
            return print_result(False, "Policy enforcement không hoạt động đúng")
        
    except Exception as e:
        return print_result(False, f"Exception: {e}")

def test_7_audit_tamper():
    print_header("Audit Log Tamper Detection", 7)
    
    try:
        # Check audit log exists
        print("[7.1] Kiểm tra audit log...")
        audit_path = Path("store/audit.log")
        if not audit_path.exists():
            return print_result(False, "Audit log not found")
        
        original = audit_path.read_text()
        entries = original.count('FULL_ENTRY:')
        print(f"    Audit log có {entries} entries")
        
        # Verify original (should pass)
        print("[7.2] Verify audit log ban đầu...")
        rc, out, err = run_command("python3 cli.py audit")
        if "INVALID" in out:
            return print_result(False, "Original audit log invalid")
        
        # Tamper audit log
        print("[7.3] Sửa 1 ký tự trong audit log...")
        lines = original.split('\n')
        
        # Find FULL_ENTRY line and tamper it
        for i, line in enumerate(lines):
            if 'FULL_ENTRY:' in line and i > len(lines) - 30:
                parts = line.split(': ', 1)
                if len(parts) == 2:
                    old_hash = parts[1].strip()
                    new_hash = 'X' + old_hash[1:]
                    lines[i] = f"{parts[0]}: {new_hash}"
                    print(f"    Changed hash at line {i}")
                    break
        
        tampered = '\n'.join(lines)
        audit_path.write_text(tampered)
        
        # Verify tampered (should fail)
        print("[7.4] Verify audit log sau khi sửa...")
        rc, out, err = run_command("python3 cli.py audit")
        
        corrupted = "INVALID" in out or "broken" in out.lower() or rc != 0
        
        # Restore original
        audit_path.write_text(original)
        print("[7.5] Restore audit log...")
        
        # Verify restored (should pass)
        rc, out, err = run_command("python3 cli.py audit")
        restored_valid = "VALID" in out
        
        if corrupted and restored_valid:
            return print_result(True, "Audit tamper được detect và hash chain hoạt động!")
        else:
            return print_result(False, "Audit tamper detection không hoạt động")
        
    except Exception as e:
        return print_result(False, f"Exception: {e}")

def main():
    """Run all tests"""
    
    print("\n" + "=" * 70)
    print("MASTER TEST SCRIPT - 7 YÊU CẦU ĐỀ BÀI")
    print("Secure Backup System - Automated Testing")
    print("=" * 70)
    print(f"Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 70)
    
    # Cleanup before testing
    print("\n[Setup] Cleanup và init...")
    cleanup()
    run_command("python3 cli.py init")
    
    # Run all tests
    results = {}
    
    results['Yêu cầu #1'] = test_1_restore_compare()
    results['Yêu cầu #2'] = test_2_tamper_chunk()
    results['Yêu cầu #3'] = test_3_tamper_manifest()
    results['Yêu cầu #4'] = test_4_rollback()
    results['Yêu cầu #5'] = test_5_crash_recovery()
    results['Yêu cầu #6'] = test_6_policy_deny()
    results['Yêu cầu #7'] = test_7_audit_tamper()
    
    # Summary
    print("\n" + "=" * 70)
    print("TỔNG KẾT KẾT QUẢ")
    print("=" * 70)
    
    passed = sum(1 for v in results.values() if v)
    total = len(results)
    
    for name, result in results.items():
        status = "✓ PASSED" if result else "❌ FAILED"
        print(f"{status:12} {name}")
    
    print("\n" + "-" * 70)
    print(f"Tổng số:   {total}")
    print(f"Đạt:       {passed}")
    print(f"Không đạt: {total - passed}")
    print(f"Tỷ lệ:     {passed/total*100:.1f}%")
    print("=" * 70)
    
    if passed == total:
        print("\nTẤT CẢ TESTS ĐỀU PASSED!")
        print("Hệ thống đáp ứng đầy đủ 7 yêu cầu đề bài!")
    else:
        print(f"\n⚠ CÒN {total - passed} TESTS CHƯA PASSED")
    
    print("\n")
    
    return 0 if passed == total else 1

if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n\nTest bị ngắt bởi user")
        sys.exit(1)
