#!/usr/bin/env python3

import sys
from pathlib import Path


def main() -> int:
    if len(sys.argv) not in (4, 5):
        print(
            "usage: fenrir_patch.py <input> <output> <config.json> [partition_size]",
            file=sys.stderr,
        )
        return 2

    input_path = Path(sys.argv[1])
    output_path = Path(sys.argv[2])
    config_path = Path(sys.argv[3])
    partition_size = int(sys.argv[4], 0) if len(sys.argv) == 5 and sys.argv[4] else 0

    injector_dir = Path("fenrir/injector")
    if not injector_dir.is_dir():
        print("error: fenrir/injector not found; clone Fenrir first", file=sys.stderr)
        return 2

    sys.path.insert(0, str(injector_dir.resolve()))

    from cert_bypass import CertBypass
    from injector import BootloaderInjector

    injector = BootloaderInjector(
        str(input_path),
        payload_dir="fenrir/payload/build",
        device_name="X6873",
    )
    injector.load_config(str(config_path))

    if not injector.inject_all_stages():
        print("error: Fenrir did not apply any patch", file=sys.stderr)
        return 1

    pre_cert_path = Path(str(output_path) + ".pre-cert")
    injector.save_patched_bootloader(str(pre_cert_path))
    pre_cert_data = pre_cert_path.read_bytes()
    input_data = input_path.read_bytes()
    pre_cert_path.unlink(missing_ok=True)

    if pre_cert_data == input_data:
        print("error: No Fenrir patches were applied to the input image", file=sys.stderr)
        return 1

    injector.apply_cert_bypass(CertBypass.OVERRIDE)
    injector.save_patched_bootloader(str(output_path))

    data = output_path.read_bytes()
    original_size = input_path.stat().st_size
    target_size = partition_size or original_size

    if len(data) > target_size:
        overflow = data[target_size:]
        if overflow.strip(b"\x00"):
            print(
                "error: Fenrir output exceeds %d bytes and the overflow is not zero padding"
                % target_size,
                file=sys.stderr,
            )
            return 1
        output_path.write_bytes(data[:target_size])
        print("Trimmed %d zero bytes to %d bytes" % (len(data) - target_size, target_size))
    elif len(data) < target_size:
        print(
            "note: output is %d bytes, smaller than target %d bytes"
            % (len(data), target_size)
        )

    print("Wrote %s (%d bytes)" % (output_path, output_path.stat().st_size))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
