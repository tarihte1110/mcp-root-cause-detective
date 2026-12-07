"""Log dosyalarının sonunu (tail) bellek dostu biçimde okuyan yardımcılar."""

from __future__ import annotations

import gzip
import os
from collections import deque
from pathlib import Path
from typing import List, Tuple

# Büyük dosyalarda tüm dosyayı RAM'e yüklememek için sondan blok okuma eşiği (5 MB)
FAST_TAIL_SIZE_THRESHOLD_BYTES = 5 * 1024 * 1024
TAIL_CHUNK_SIZE_BYTES = 64 * 1024


def _fast_tail_plain_file(path: Path, max_lines: int) -> List[str]:
    """Çok büyük düz metin dosyalarının yalnızca son `max_lines` satırını sondan okuyarak alır."""
    with path.open("rb") as f:
        f.seek(0, os.SEEK_END)
        file_size = f.tell()
        if file_size == 0:
            return []

        buffer = b""
        position = file_size
        lines_found = 0

        while position > 0 and lines_found <= max_lines:
            read_size = min(TAIL_CHUNK_SIZE_BYTES, position)
            position -= read_size
            f.seek(position)
            chunk = f.read(read_size)
            buffer = chunk + buffer
            lines_found = buffer.count(b"\n")

        decoded = buffer.decode("utf-8", errors="replace")
        return decoded.splitlines()[-max_lines:]


def read_tail_lines(path: Path, max_lines: int) -> Tuple[List[str], int]:
    """Bir log dosyasının son `max_lines` satırını ve başlangıç satır numarasını döndürür."""
    if max_lines <= 0:
        return [], 1

    # Sıkıştırılmış (.gz) dosyalar geriye seek desteklemediği için akış halinde deque ile okunur
    if path.suffix.lower() == ".gz":
        window: deque[str] = deque(maxlen=max_lines)
        total_lines = 0
        with gzip.open(path, "rt", encoding="utf-8", errors="replace") as f:
            for line in f:
                total_lines += 1
                window.append(line.rstrip("\r\n"))
        start_line = max(1, total_lines - len(window) + 1)
        return list(window), start_line

    file_size = path.stat().st_size
    if file_size > FAST_TAIL_SIZE_THRESHOLD_BYTES:
        return _fast_tail_plain_file(path, max_lines), 1

    window = deque(maxlen=max_lines)
    total_lines = 0
    with path.open("r", encoding="utf-8", errors="replace") as f:
        for line in f:
            total_lines += 1
            window.append(line.rstrip("\r\n"))
    start_line = max(1, total_lines - len(window) + 1)
    return list(window), start_line
