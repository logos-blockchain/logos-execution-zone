#!/usr/bin/env python3
"""Offline CLI smoke test; supply the wallet binary path; no real wallet data."""
import base64
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def base58(raw):
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    number = int.from_bytes(raw, "big")
    out = ""
    while number:
        number, rem = divmod(number, 58)
        out = alphabet[rem] + out
    return "1" * (len(raw) - len(raw.lstrip(b"\0"))) + out


def main():
    binary = Path(sys.argv[1]).resolve(strict=True)
    fixture = Path(__file__).resolve().parents[2] / "receive_codec/tests/vectors/private-v1.txt"
    code, account_hex, fingerprint = fixture.read_text().splitlines()
    payload = base64.urlsafe_b64decode(code[5:])
    zone, npk, vpk = payload[2:34], payload[34:66], payload[66:1250]
    account_id = base58(bytes.fromhex(account_hex))

    with tempfile.TemporaryDirectory(prefix="private-receive-cli-") as directory:
        absent_home = Path(directory) / "wallet-must-not-be-created"
        env = dict(os.environ, LEE_WALLET_HOME_DIR=str(absent_home))

        def run(args, stdin="", success=True):
            result = subprocess.run([str(binary), "receive-code", *args],
                                    input=stdin, text=True, capture_output=True,
                                    env=env, timeout=15, check=False)
            assert (result.returncode == 0) == success, (
                "unexpected result", args[0], result.returncode
            )
            assert not absent_home.exists(), "codec unexpectedly touched wallet storage"
            return result.stdout

        encode_args = ["encode-private", "--zone", zone.hex(), "--account-id", account_id]
        decode_args = ["decode-private", "--zone", zone.hex()]
        material = npk.hex() + "\n" + vpk.hex() + "\n"
        out = run(encode_args, material)
        assert code in out and account_id in out and fingerprint in out
        out = run(decode_args, code + "\n")
        assert account_id in out and fingerprint in out and zone.hex() in out
        assert code not in out and vpk.hex() not in out
        # Paste presentation CRLF accepted; canonical decoder remains strict.
        assert fingerprint in run(decode_args, code + "\r\n")
        assert not run(["decode-private", "--zone", "23"*32], code, success=False)
        assert not run(["decode-private"], code, success=False)
        assert not run(decode_args, code + " ", success=False)
        assert not run(decode_args, "x"*100000, success=False)
        assert not run(encode_args, npk.hex() + "\n" + "ff"*1184 + "\n", success=False)
        assert not run(encode_args, material + "\n", success=False)
        wrong = ["encode-private", "--zone", zone.hex(), "--account-id", "1"*32]
        assert not run(wrong, material, success=False)
        # Correct checksum over a structurally invalid ML-KEM key must still fail.
        body = bytearray(payload[:1250]); body[66] = 255; body[67] |= 15
        checksum = hashlib.sha256(b"LEZ/PrivateReceive/v1\0"+body).digest()[:16]
        invalid = "lezp:"+base64.urlsafe_b64encode(body+checksum).decode()
        assert not run(decode_args, invalid, success=False)
        public = "tlez1qqqqwpc8qurswpc8qurswpc8qurswpc8qurswpc8qurswpc8qurswpcvh65hm"
        assert public in run(["decode", "--network", "testnet", "--code", public])
        assert not run(decode_args, public, success=False)
    print("PASS: 13 offline CLI checks; no wallet directory created")


if __name__ == "__main__":
    main()
