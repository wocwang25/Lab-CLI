"""
Module 1: Storage Engine
Xử lý việc cắt file thành chunks, lưu trữ content-addressable, và khôi phục file.
"""

import hashlib
import os
from pathlib import Path
from typing import List, Generator

# Cấu hình
CHUNK_SIZE = 1024 * 1024  # 1MB
STORE_PATH = Path(__file__).parent / "store"
CHUNKS_DIR = STORE_PATH / "chunks"

# Note: Thư mục sẽ được tạo khi gọi init hoặc khi cần thiết


def chunk_file(filepath: str) -> Generator[bytes, None, None]:
    filepath = Path(filepath)
    
    if not filepath.exists():
        raise FileNotFoundError(f"File không tồn tại: {filepath}")
    
    if not filepath.is_file():
        raise ValueError(f"Đường dẫn không phải là file: {filepath}")
    
    # Đọc file theo từng chunk 1MB
    with open(filepath, 'rb') as f:
        while True:
            chunk = f.read(CHUNK_SIZE)
            if not chunk:
                break
            yield chunk


def save_chunk(chunk_data: bytes) -> str:
    # Đảm bảo thư mục chunks tồn tại
    CHUNKS_DIR.mkdir(parents=True, exist_ok=True)
    
    # Tính SHA-256 hash của chunk
    chunk_hash = hashlib.sha256(chunk_data).hexdigest()
    
    # Đường dẫn file chunk
    chunk_path = CHUNKS_DIR / chunk_hash
    
    # Deduplication: chỉ ghi nếu file chưa tồn tại
    if not chunk_path.exists():
        try:
            # ATOMIC WRITE: ghi vào file tạm, sau đó rename
            # Tránh chunk bị corrupt khi bị interrupt giữa chừng
            temp_path = chunk_path.with_suffix('.tmp')
            
            with open(temp_path, 'wb') as f:
                f.write(chunk_data)
                f.flush()  # Đảm bảo data được flush vào disk
                os.fsync(f.fileno())  # Force sync to disk
            
            # Rename atomic operation
            temp_path.rename(chunk_path)
            print(f"✓ Đã lưu chunk mới: {chunk_hash}")
        except IOError as e:
            # Cleanup file tạm nếu có lỗi
            if temp_path.exists():
                temp_path.unlink()
            raise IOError(f"Không thể lưu chunk {chunk_hash}: {e}")
        except KeyboardInterrupt:
            # Cleanup file tạm khi bị Ctrl+C
            if temp_path.exists():
                temp_path.unlink()
            raise
    else:
        print(f"○ Chunk đã tồn tại (deduplicated): {chunk_hash}")
    
    return chunk_hash


def verify_chunk_integrity(chunk_hash: str, chunk_data: bytes) -> bool:
    actual_hash = hashlib.sha256(chunk_data).hexdigest()
    return actual_hash == chunk_hash


def reconstruct_file(chunk_hashes: List[str], output_path: str, verify_integrity: bool = True) -> None:
    output_path = Path(output_path)
    
    # Tạo thư mục cha nếu chưa tồn tại
    output_path.parent.mkdir(parents=True, exist_ok=True)
    
    # Kiểm tra tất cả chunks có tồn tại không
    missing_chunks = []
    for chunk_hash in chunk_hashes:
        chunk_path = CHUNKS_DIR / chunk_hash
        if not chunk_path.exists():
            missing_chunks.append(chunk_hash)
    
    if missing_chunks:
        raise FileNotFoundError(
            f"Không tìm thấy {len(missing_chunks)} chunk(s): {missing_chunks[:3]}..."
        )
    
    # Ghép các chunks lại thành file
    try:
        with open(output_path, 'wb') as output_file:
            for i, chunk_hash in enumerate(chunk_hashes):
                chunk_path = CHUNKS_DIR / chunk_hash
                
                # Đọc chunk
                with open(chunk_path, 'rb') as chunk_file:
                    chunk_data = chunk_file.read()
                
                # Verify chunk integrity nếu được yêu cầu
                if verify_integrity:
                    if not verify_chunk_integrity(chunk_hash, chunk_data):
                        raise ValueError(
                            f"❌ CHUNK TAMPERED: Chunk {chunk_hash[:16]}... bị thay đổi!\n"
                            f"   Expected hash: {chunk_hash}\n"
                            f"   Actual hash:   {hashlib.sha256(chunk_data).hexdigest()}"
                        )
                
                # Ghi vào file output
                output_file.write(chunk_data)
                
                print(f"✓ Đã ghép chunk {i+1}/{len(chunk_hashes)}: {chunk_hash}")
        
        print(f"\n✓ Đã khôi phục file thành công: {output_path}")
        
    except IOError as e:
        raise IOError(f"Không thể ghi file output {output_path}: {e}")


def backup_file(filepath: str) -> List[str]:
    print(f"\n📦 Đang backup file: {filepath}")
    
    chunk_hashes = []
    
    # Cắt file thành chunks và lưu từng chunk
    for chunk_data in chunk_file(filepath):
        chunk_hash = save_chunk(chunk_data)
        chunk_hashes.append(chunk_hash)
    
    print(f"\n✓ Backup hoàn tất: {len(chunk_hashes)} chunk(s)")
    return chunk_hashes