#!/usr/bin/env python3
"""
Brute-force an 8-digit numeric password on a password-protected zip file.

Usage:
    python crack_zip.py yourfile.zip

Tries 00000000 through 99999999 directly against the zip (no wordlist file
needed) and stops as soon as it finds a working password.

Requires only the Python standard library for standard (ZipCrypto) zips.
If your zip uses AES encryption, install pyzipper first:
    pip install pyzipper
and the script will use it automatically.
"""

import sys
import time
import zipfile

try:
    import pyzipper
    HAVE_PYZIPPER = True
except ImportError:
    HAVE_PYZIPPER = False


def try_password(zf, pwd_bytes, test_member):
    # Quick check first (cheap, but has ~1/256 false-positive rate on its own)
    try:
        zf.read(test_member, pwd=pwd_bytes)
    except RuntimeError:
        return False
    except Exception:
        return False

    # Passed the quick check -- now verify properly by checking CRCs of
    # ALL entries in the zip. A wrong password will almost certainly fail
    # at least one of these, eliminating false positives from the quick check.
    zf.setpassword(pwd_bytes)
    try:
        bad_file = zf.testzip()
    except RuntimeError:
        return False
    except Exception:
        return False

    return bad_file is None


def main():
    if len(sys.argv) != 2:
        print("Usage: python crack_zip.py <path-to-zip>")
        sys.exit(1)

    zip_path = sys.argv[1]

    # Open with stdlib first to inspect encryption type / pick a test member
    opener = zipfile.ZipFile
    try:
        zf = opener(zip_path)
    except zipfile.BadZipFile:
        print("That doesn't look like a valid zip file.")
        sys.exit(1)

    names = zf.namelist()
    if not names:
        print("Zip file has no entries to test against.")
        sys.exit(1)

    # Pick the smallest NON-EMPTY file to test against (fastest to decompress,
    # but must have actual content or every password will falsely "succeed")
    candidates = [n for n in names if zf.getinfo(n).file_size > 0]
    if not candidates:
        print("Zip only contains empty files/folders — can't verify a password "
              "against it. Add a real file with content to the zip and retry.")
        sys.exit(1)
    test_member = min(candidates, key=lambda n: zf.getinfo(n).file_size)

    # Detect AES vs ZipCrypto (compress_type doesn't tell us; check via flag)
    info = zf.getinfo(test_member)
    is_aes = info.compress_type == 99  # WZ_AES compression type marker

    if is_aes and not HAVE_PYZIPPER:
        print("This zip uses AES encryption. Install pyzipper to crack it:")
        print("    pip install pyzipper")
        sys.exit(1)

    if is_aes:
        zf.close()
        zf = pyzipper.AESZipFile(zip_path)

    print(f"Testing against member: {test_member}")
    print("Starting brute force over 00000000-99999999 ...")

    start = time.time()
    attempts = 0

    for i in range(100_000_000):
        pwd = f"{i:08d}"
        pwd_bytes = pwd.encode()
        attempts += 1

        if try_password(zf, pwd_bytes, test_member):
            elapsed = time.time() - start
            print(f"\nFOUND PASSWORD: {pwd}")
            print(f"Attempts: {attempts}, Time: {elapsed:.1f}s")
            return

        if attempts % 10000 == 0:
            elapsed = time.time() - start
            rate = attempts / elapsed if elapsed > 0 else 0
            print(f"\rTried {attempts:,} / 100,000,000  "
                  f"({rate:.0f}/s, {elapsed:.0f}s elapsed)", end="", flush=True)

    print("\nExhausted all 8-digit combinations. Password not found "
          "(it may not be purely 8 digits, or may include leading zeros "
          "handled differently, or the zip may be corrupted).")


if __name__ == "__main__":
    main()
