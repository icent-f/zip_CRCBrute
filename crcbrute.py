"""crcbrute — ZIP CRC32 明文碰撞还原

读取 zip 中央目录里明文存储的 CRC32 与原始长度，枚举等长明文比对 CRC32，
命中后按原文件名写入输出目录。zipcrypto 加密成员同样适用（CRC 是真实明文的）。

用法:
    python3 crcbrute.py <zip文件> <输出目录>
"""

import itertools
import os
import sys
import zipfile
import zlib
from concurrent.futures import ProcessPoolExecutor

PRINTABLE = bytes(range(32, 127))   # 95 个可打印 ASCII
FULL = bytes(range(256))            # 全字节
MAX_LEN = 4                         # 可还原的最大明文长度
AES = 99                            # WinZip AES 的 compress_type
JOBS = os.cpu_count() or 4


def is_aes(info):
    """WinZip AES 的 CRC 被置 0，不泄露明文"""
    return info.compress_type == AES or (
        info.flag_bits & 1 and info.CRC == 0
        and info.compress_size == info.file_size + 28)


def scan(task):
    """枚举一个首字节分片，返回全部 CRC 命中的明文"""
    target, n, prefix, charset = task
    base = zlib.crc32(prefix)       # crc32(data, crc) 可增量续算，避免重复哈希前缀
    hits = []
    for tail in itertools.product(charset, repeat=n - len(prefix)):
        if zlib.crc32(bytes(tail), base) == target:
            hits.append(prefix + bytes(tail))
    return hits


def crack(target, n, ex):
    """返回全部候选；≤3 字节先试 printable，未命中再试全字节"""
    if n == 0:
        return [b""] if target == 0 else []
    for charset in ([PRINTABLE, FULL] if n <= 3 else [PRINTABLE]):
        if n < 3:
            hits = scan((target, n, b"", charset))
        else:
            hits = [p for hs in ex.map(
                scan, [(target, n, bytes((b,)), charset) for b in charset])
                for p in hs]
        if hits:
            return hits
    return []


def main():
    if len(sys.argv) != 3:
        print("用法: python3 crcbrute.py <zip文件> <输出目录>")
        return 1
    src, outdir = sys.argv[1], sys.argv[2]
    if not os.path.isfile(src):
        print(f"[!] 文件不存在: {src}", file=sys.stderr)
        return 1
    if not zipfile.is_zipfile(src):
        print(f"[!] 不是 zip 文件: {src}", file=sys.stderr)
        return 1

    os.makedirs(outdir, exist_ok=True)
    done = miss = 0
    with zipfile.ZipFile(src) as z, ProcessPoolExecutor(JOBS) as ex:
        for i in z.infolist():
            if i.is_dir():
                continue
            if is_aes(i):
                print(f"[SKIP] {i.filename}  AES 加密，CRC 被置 0")
                miss += 1
                continue
            if i.file_size > MAX_LEN:
                print(f"[SKIP] {i.filename}  {i.file_size} 字节 > {MAX_LEN}")
                miss += 1
                continue

            hits = crack(i.CRC, i.file_size, ex)
            if not hits:
                print(f"[FAIL] {i.filename}  crc=0x{i.CRC:08x}  {i.file_size} 字节")
                miss += 1
                continue

            name = os.path.basename(i.filename.replace("\\", "/")) or "block"
            dst = os.path.join(outdir, name)
            with open(dst, "wb") as f:
                f.write(hits[0])
            note = f"  ({len(hits)} 个碰撞，取首个)" if len(hits) > 1 else ""
            print(f"[OK]   {i.filename}  ->  {dst}{note}")
            done += 1

    print(f"\n还原 {done} / 未还原 {miss}")
    return 0 if done else 2


if __name__ == "__main__":
    sys.exit(main())
