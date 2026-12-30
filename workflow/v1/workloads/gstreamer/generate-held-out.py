"""Reconstruct the 256-sample signed little-endian PCM fixture."""

import argparse
from hashlib import sha256
from pathlib import Path
import struct

EXPECTED = "ff43e93761bb3b0ede8fc719acda4cc19866b58bd26fedcf461f628f11b2e857"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    path = parser.parse_args().output
    pcm = struct.pack("<256h", *((i % 31 - 15) * 128 for i in range(256)))
    checksum = sha256(pcm).hexdigest()
    if checksum != EXPECTED:
        raise ValueError("held-out PCM fixture digest changed")
    with path.open("xb") as stream:
        stream.write(pcm)
    print(checksum)


if __name__ == "__main__":
    main()
