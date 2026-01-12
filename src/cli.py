#!/usr/bin/env python3
"""
Module 4: CLI & Policy Enforcement
Command-line interface cho Secure Backup System với policy enforcement.

LINUX ONLY - Chương trình chỉ chạy trên Linux
"""

import argparse
import getpass
import json
import os
import sys
import yaml
from pathlib import Path
from typing import Optional, Dict, Any

# Check Linux only
import platform
if platform.system() != 'Linux':
    print("❌ ERROR: Chương trình này chỉ hỗ trợ Linux!")
    print(f"   Hệ điều hành hiện tại: {platform.system()}")
    sys.exit(1)

# Import từ các modules trước
from storage_engine import STORE_PATH, CHUNKS_DIR
from snapshot_manager import (
    create_snapshot, restore_snapshot, list_snapshots, load_snapshot, 
    SNAPSHOTS_DIR, append_to_roots_log, verify_no_rollback, verify_snapshot_integrity
)
from security import compute_merkle_root, log_audit, get_current_user, verify_audit_chain, read_audit_log

# Cấu hình
LAB_DIR = Path(__file__).parent
POLICY_PATH = LAB_DIR / "policy.yaml"


def get_user_identity() -> str:
    import platform
    
    # Ưu tiên 1: SUDO_USER (Linux/macOS khi dùng sudo)
    sudo_user = os.environ.get('SUDO_USER')
    if sudo_user:
        return sudo_user
    
    # Ưu tiên 2: getpass.getuser() (works on all platforms)
    try:
        username = getpass.getuser()
        if username:
            # Windows: Thêm domain nếu có
            if platform.system() == 'Windows':
                domain = os.environ.get('USERDOMAIN')
                if domain and domain != username:
                    return domain + "\\" + username
            return username
    except Exception:
        pass
    
    # Ưu tiên 3: Platform-specific fallbacks
    system = platform.system()
    
    if system in ['Linux', 'Darwin']:  # Linux hoặc macOS
        # Unix-specific: os.getuid() và pwd
        try:
            import pwd
            uid = os.getuid()
            user_info = pwd.getpwuid(uid)
            return user_info.pw_name
        except Exception:
            try:
                return str(os.getuid())
            except:
                pass
    
    elif system == 'Windows':
        # Windows-specific
        username = os.environ.get('USERNAME')
        if username:
            domain = os.environ.get('USERDOMAIN')
            if domain:
                return domain + "\\" + username
            return username
    
    # Fallback cuối cùng: Unknown user
    raise RuntimeError(
        "Không thể xác định user identity. "
        "Hệ thống yêu cầu username để audit và policy enforcement."
    )


def load_policy() -> Dict[str, Any]:
    if not POLICY_PATH.exists():
        raise FileNotFoundError(
            f"Policy file không tồn tại: {POLICY_PATH}\n"
            f"Hãy chạy 'init' trước hoặc tạo file policy.yaml."
        )
    
    try:
        with open(POLICY_PATH, 'r', encoding='utf-8') as f:
            policy = yaml.safe_load(f)
            return policy if policy else {}
    except yaml.YAMLError as e:
        raise ValueError(f"Lỗi parse policy.yaml: {e}")


def check_permission(user: str, command: str, policy: Dict[str, Any]) -> bool:
    users = policy.get('users', {})
    roles = policy.get('roles', {})
    
    # 1. Lấy role của user
    user_role = users.get(user)
    
    if not user_role:
        # User không tồn tại trong policy -> DENY
        return False
    
    # 2. Lấy danh sách commands được phép của role
    allowed_commands = roles.get(user_role, [])
    
    # 3. Kiểm tra command có trong danh sách không
    # Normalize command names: list -> list-snapshots
    command_normalized = command
    if command == 'list':
        command_normalized = 'list-snapshots'
    elif command == 'audit':
        command_normalized = 'audit-verify'
    
    return command_normalized in allowed_commands


def enforce_policy(user: str, command: str, args: str = "") -> None:
    try:
        policy = load_policy()
    except Exception as e:
        print(f"❌ Lỗi load policy: {e}")
        log_audit(command, user=user, args=args, status="FAILED")
        sys.exit(1)
    
    # Kiểm tra quyền
    if not check_permission(user, command, policy):
        print(f"❌ DENY: User '{user}' không có quyền thực hiện lệnh '{command}'")
        log_audit(command, user=user, args=args, status="DENY")
        sys.exit(1)
    
    # Có quyền -> OK
    print(f"✓ User '{user}' có quyền thực hiện '{command}'")


# ==================== CLI Commands ====================

def cmd_init(args):
    """
    Khởi tạo cấu trúc thư mục store.
    """
    user = get_user_identity()
    print(f"\n🔧 Khởi tạo Secure Backup System")
    print(f"   User: {user}")
    print("=" * 60)
    
    # Enforce policy - chỉ admin mới có quyền init
    enforce_policy(user, "init", args="")
    
    try:
        # Tạo thư mục cần thiết với permission cho phép mọi user ghi
        STORE_PATH.mkdir(parents=True, exist_ok=True)
        CHUNKS_DIR.mkdir(parents=True, exist_ok=True)
        SNAPSHOTS_DIR.mkdir(parents=True, exist_ok=True)
        
        # Set permission 0777 cho store để mọi user có thể ghi
        import os
        os.chmod(STORE_PATH, 0o777)
        os.chmod(CHUNKS_DIR, 0o777)
        os.chmod(SNAPSHOTS_DIR, 0o777)
        
        print(f"✓ Đã tạo thư mục: {STORE_PATH}")
        print(f"✓ Đã tạo thư mục: {CHUNKS_DIR}")
        print(f"✓ Đã tạo thư mục: {SNAPSHOTS_DIR}")
        
        # Ghi audit log
        log_audit("init", user=user, args="", status="OK")
        
        print("\n✓ Khởi tạo hoàn tất!")
        print(f"   Store location: {STORE_PATH}")
        
    except Exception as e:
        print(f"\n❌ Lỗi: {e}")
        log_audit("init", user=user, args="", status="FAIL")
        sys.exit(1)


def cmd_backup(args):
    """
    Backup một thư mục.
    """
    user = get_user_identity()
    source_dir = Path(args.source).resolve()
    label = getattr(args, 'label', '')
    
    print(f"\n💾 Backup Request")
    print(f"   User: {user}")
    print(f"   Source: {source_dir}")
    if label:
        print(f"   Label: {label}")
    print("=" * 60)
    
    # Kiểm tra đã init chưa
    if not STORE_PATH.exists():
        print(f"❌ Hệ thống chưa được khởi tạo!")
        print(f"   Vui lòng chạy: python3 cli.py init")
        sys.exit(1)
    
    # Kiểm tra source tồn tại
    if not source_dir.exists():
        print(f"❌ Thư mục không tồn tại: {source_dir}")
        log_audit("backup", user=user, args=str(source_dir), status="FAIL")
        sys.exit(1)
    
    # Enforce policy
    enforce_policy(user, "backup", args=str(source_dir))
    
    try:
        # Tạo snapshot
        print("\n📸 Đang tạo snapshot...")
        snapshot_id = create_snapshot(str(source_dir))
        
        # Load manifest để tính Merkle Root
        manifest = load_snapshot(snapshot_id)
        
        print("\n🔐 Đang tính Merkle Root...")
        merkle_root = compute_merkle_root(manifest)
        
        # Lưu Merkle Root và label vào manifest
        manifest['merkle_root'] = merkle_root
        if label:
            manifest['label'] = label
        manifest_path = SNAPSHOTS_DIR / f"snapshot_{snapshot_id}.json"
        
        with open(manifest_path, 'w', encoding='utf-8') as f:
            json.dump(manifest, f, indent=2, ensure_ascii=False)
        
        print(f"✓ Merkle Root: {merkle_root}")
        
        # Ghi vào roots.log để chống rollback
        append_to_roots_log(snapshot_id, merkle_root)
        
        # Ghi audit log
        log_audit("backup", user=user, args=str(source_dir), status="OK")
        
        print("\n" + "=" * 60)
        print(f"✓ Backup thành công!")
        print(f"   Snapshot ID: {snapshot_id}")
        print(f"   Merkle Root: {merkle_root[:16]}...")
        
    except KeyboardInterrupt:
        print("\n\n⚠ Backup bị ngắt bởi user (Ctrl+C)")
        log_audit("backup", user=user, args=str(source_dir), status="FAIL")
        print("✓ Đã ghi audit log")
        sys.exit(130)  # Standard exit code for SIGINT
        
    except Exception as e:
        print(f"\n❌ Lỗi: {e}")
        log_audit("backup", user=user, args=str(source_dir), status="FAIL")
        sys.exit(1)


def cmd_restore(args):
    """
    Restore một snapshot.
    """
    user = get_user_identity()
    snapshot_id = args.snapshot_id
    dest_dir = Path(args.destination).resolve()
    
    print(f"\n📂 Restore Request")
    print(f"   User: {user}")
    print(f"   Snapshot ID: {snapshot_id}")
    print(f"   Destination: {dest_dir}")
    print("=" * 60)
    
    # Kiểm tra đã init chưa
    if not STORE_PATH.exists():
        print(f"❌ Hệ thống chưa được khởi tạo!")
        print(f"   Vui lòng chạy: python3 cli.py init")
        sys.exit(1)
    
    # Enforce policy
    enforce_policy(user, "restore", args=f"{snapshot_id} -> {dest_dir}")
    
    try:
        # Load manifest
        print("\n📋 Đang load manifest...")
        manifest = load_snapshot(snapshot_id)
        
        # Verify Merkle Root nếu có
        if 'merkle_root' in manifest:
            print("\n🔐 Đang verify Merkle Root...")
            stored_root = manifest['merkle_root']
            computed_root = compute_merkle_root(manifest)
            
            if stored_root != computed_root:
                print(f"❌ VERIFY FAILED: Merkle Root không khớp!")
                print(f"   Stored:   {stored_root}")
                print(f"   Computed: {computed_root}")
                log_audit("restore", user=user, args=f"{snapshot_id} -> {dest_dir}", status="FAIL")
                sys.exit(1)
            
            print(f"✓ Merkle Root verified: {stored_root[:16]}...")
        else:
            print("⚠ Warning: Snapshot không có Merkle Root (snapshot cũ?)")
        
        # Restore snapshot
        print("\n📂 Đang restore files...")
        restore_snapshot(snapshot_id, str(dest_dir))
        
        # Ghi audit log
        log_audit("restore", user=user, args=f"{snapshot_id} -> {dest_dir}", status="OK")
        
        print("\n" + "=" * 60)
        print(f"✓ Restore thành công!")
        print(f"   Location: {dest_dir}")
        
    except KeyboardInterrupt:
        print("\n\n⚠ Restore bị ngắt bởi user (Ctrl+C)")
        log_audit("restore", user=user, args=f"{snapshot_id} -> {dest_dir}", status="FAIL")
        print("✓ Đã ghi audit log")
        sys.exit(130)
        
    except FileNotFoundError as e:
        print(f"\n❌ Lỗi: {e}")
        log_audit("restore", user=user, args=f"{snapshot_id} -> {dest_dir}", status="FAIL")
        sys.exit(1)
    except Exception as e:
        print(f"\n❌ Lỗi: {e}")
        log_audit("restore", user=user, args=f"{snapshot_id} -> {dest_dir}", status="FAIL")
        sys.exit(1)


def cmd_verify(args):
    """
    Verify tính toàn vẹn của snapshot bằng Merkle Root.
    """
    user = get_user_identity()
    snapshot_id = args.snapshot_id
    
    print(f"\n🔍 Verify Snapshot")
    print(f"   User: {user}")
    print(f"   Snapshot ID: {snapshot_id}")
    print("=" * 60)
    
    # Kiểm tra đã init chưa
    if not STORE_PATH.exists():
        print(f"❌ Hệ thống chưa được khởi tạo!")
        print(f"   Vui lòng chạy: python3 cli.py init")
        sys.exit(1)
    
    # Enforce policy
    enforce_policy(user, "verify", args=snapshot_id)
    
    try:
        # Load manifest
        print("\n📋 Đang load manifest...")
        manifest = load_snapshot(snapshot_id)
        
        print(f"   Snapshot: {snapshot_id}")
        print(f"   Timestamp: {manifest['timestamp']}")
        print(f"   Files: {manifest['total_files']}")
        print(f"   Chunks: {manifest['total_chunks']}")
        
        # Tính Merkle Root hiện tại
        print("\n🔐 Đang tính Merkle Root...")
        computed_root = compute_merkle_root(manifest)
        
        # So sánh với stored root (nếu có)
        if 'merkle_root' in manifest:
            stored_root = manifest['merkle_root']
            
            print(f"\n📊 Kết quả:")
            print(f"   Stored Root:   {stored_root}")
            print(f"   Computed Root: {computed_root}")
            
            if stored_root == computed_root:
                print("\n✓ VERIFY PASSED: Merkle Root khớp!")
                
                # Kiểm tra chunk integrity
                print("\n🔒 Đang kiểm tra chunk integrity...")
                chunks_valid, chunk_errors = verify_snapshot_integrity(manifest)
                
                if not chunks_valid:
                    print("\u274c CHUNK INTEGRITY FAILED!")
                    for error in chunk_errors:
                        print(f"   - {error}")
                    log_audit("verify", user=user, args=snapshot_id, status="FAIL")
                    sys.exit(1)
                
                print("✓ All chunks integrity verified")
                
                # Kiểm tra rollback
                print("\n🔐 Đang kiểm tra rollback...")
                if verify_no_rollback(snapshot_id, stored_root):
                    print("✓ No rollback detected")
                    log_audit("verify", user=user, args=snapshot_id, status="OK")
                else:
                    print("❌ ROLLBACK DETECTED!")
                    log_audit("verify", user=user, args=snapshot_id, status="FAIL")
                    sys.exit(1)
            else:
                print("\n❌ VERIFY FAILED: Snapshot đã bị thay đổi!")
                log_audit("verify", user=user, args=snapshot_id, status="FAIL")
                sys.exit(1)
        else:
            print(f"\n⚠ Warning: Snapshot không có Merkle Root")
            print(f"   Computed Root: {computed_root}")
            print("\nBạn có thể cập nhật manifest với root này.")
            log_audit("verify", user=user, args=snapshot_id, status="OK")
    
    except KeyboardInterrupt:
        print("\n\n⚠ Verify bị ngắt bởi user (Ctrl+C)")
        log_audit("verify", user=user, args=snapshot_id, status="FAIL")
        print("✓ Đã ghi audit log")
        sys.exit(130)
        
    except FileNotFoundError as e:
        print(f"\n❌ Lỗi: {e}")
        log_audit("verify", user=user, args=snapshot_id, status="FAIL")
        sys.exit(1)
    except Exception as e:
        print(f"\n❌ Lỗi: {e}")
        log_audit("verify", user=user, args=snapshot_id, status="FAIL")
        sys.exit(1)


def cmd_list(args):
    """
    Liệt kê tất cả snapshots.
    """
    user = get_user_identity()
    
    print(f"\n📋 List Snapshots")
    print(f"   User: {user}")
    print("=" * 60)
    
    # Kiểm tra đã init chưa
    if not STORE_PATH.exists():
        print(f"❌ Hệ thống chưa được khởi tạo!")
        print(f"   Vui lòng chạy: python3 cli.py init")
        sys.exit(1)
    
    # Enforce policy
    enforce_policy(user, "list", args="")
    
    try:
        snapshots = list_snapshots()
        
        if not snapshots:
            print("\n(Không có snapshot nào)")
            log_audit("list", user=user, args="", status="OK")
            return
        
        print(f"\nTìm thấy {len(snapshots)} snapshot(s):\n")
        
        for i, snap in enumerate(snapshots, 1):
            print(f"{i}. Snapshot ID: {snap['snapshot_id']}")
            print(f"   Timestamp: {snap['timestamp']}")
            print(f"   Source: {snap['source_dir']}")
            print(f"   Files: {snap['total_files']}, Chunks: {snap['total_chunks']}")
            print(f"   Size: {snap['total_size']:,} bytes")
            print()
        
        log_audit("list", user=user, args="", status="OK")
        
    except Exception as e:
        print(f"\n❌ Lỗi: {e}")
        log_audit("list", user=user, args="", status="FAIL")
        sys.exit(1)


def cmd_audit(args):
    """
    Hiển thị audit log và verify hash chain.
    """
    user = get_user_identity()
    
    print(f"\n📜 Audit Log")
    print(f"   User: {user}")
    print("=" * 60)
    
    # Log audit action
    log_audit(command='audit', user=user, args='', status='OK')
    
    try:
        # Verify hash chain
        print("\n🔐 Verifying audit log hash chain...")
        is_valid, errors = verify_audit_chain()
        
        if is_valid:
            print("✓ Hash chain is VALID")
        else:
            print("❌ Hash chain is INVALID!")
            for error in errors:
                print(f"   - {error}")
            print()
        
        # Hiển thị entries
        limit = args.limit if hasattr(args, 'limit') else None
        entries = read_audit_log(limit=limit)
        
        if not entries:
            print("\n(Audit log trống)")
            return
        
        total_entries = len(entries)
        print(f"\nAudit Log Entries (total: {total_entries}):\n")
        
        for i, entry in enumerate(entries, 1):
            print(f"{i}. [{entry['timestamp_str']}]")
            print(f"   User: {entry['user']}")
            print(f"   Command: {entry['command']}")
            print(f"   Status: {entry['status']}")
            print(f"   Entry Hash: {entry['entry_hash'][:16]}...")
            print(f"   Prev Hash:  {entry['prev_hash'][:16]}...")
            print()
        
    except Exception as e:
        print(f"\n❌ Lỗi: {e}")
        sys.exit(1)


def main():
    """
    Main CLI entry point.
    """
    parser = argparse.ArgumentParser(
        description='Secure Backup System - Content-Addressable Storage với Policy Enforcement',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s init                                      # Khởi tạo hệ thống
  %(prog)s backup /home/user/data                    # Backup thư mục
  %(prog)s list                                      # Liệt kê snapshots
  %(prog)s list-snapshots                            # Liệt kê snapshots (alias)
  %(prog)s verify 20260103_120000                    # Verify snapshot
  %(prog)s restore 20260103_120000 /tmp/restore      # Restore snapshot
  %(prog)s audit                                     # Xem audit log
  %(prog)s audit-verify                              # Xem audit log (alias)
        """
    )
    
    subparsers = parser.add_subparsers(dest='command', help='Available commands')
    
    # init command
    parser_init = subparsers.add_parser('init', help='Khởi tạo cấu trúc thư mục store')
    parser_init.set_defaults(func=cmd_init)
    
    # backup command
    parser_backup = subparsers.add_parser('backup', help='Backup một thư mục')
    parser_backup.add_argument('source', help='Đường dẫn thư mục cần backup')
    parser_backup.add_argument('--label', type=str, default='', help='Nhãn mô tả cho snapshot')
    parser_backup.set_defaults(func=cmd_backup)
    
    # restore command
    parser_restore = subparsers.add_parser('restore', help='Restore một snapshot')
    parser_restore.add_argument('snapshot_id', help='ID của snapshot cần restore')
    parser_restore.add_argument('destination', help='Đường dẫn thư mục đích')
    parser_restore.set_defaults(func=cmd_restore)
    
    # verify command
    parser_verify = subparsers.add_parser('verify', help='Verify tính toàn vẹn của snapshot')
    parser_verify.add_argument('snapshot_id', help='ID của snapshot cần verify')
    parser_verify.set_defaults(func=cmd_verify)
    
    # list command (supports both 'list' and 'list-snapshots')
    parser_list = subparsers.add_parser('list', help='Liệt kê tất cả snapshots', aliases=['list-snapshots'])
    parser_list.set_defaults(func=cmd_list)
    
    # audit command (supports both 'audit' and 'audit-verify')
    parser_audit = subparsers.add_parser('audit', help='Xem audit log và verify hash chain', aliases=['audit-verify'])
    parser_audit.add_argument('--limit', type=int, default=None, help='Số lượng entries hiển thị (default: tất cả)')
    parser_audit.set_defaults(func=cmd_audit)
    
    # Parse arguments
    args = parser.parse_args()
    
    if not args.command:
        parser.print_help()
        sys.exit(1)
    
    try:
        # Execute command
        args.func(args)
    except KeyboardInterrupt:
        print("\n\n⚠ Lệnh bị ngắt bởi user (Ctrl+C)")
        sys.exit(130)  # Standard exit code for SIGINT


if __name__ == "__main__":
    main()
