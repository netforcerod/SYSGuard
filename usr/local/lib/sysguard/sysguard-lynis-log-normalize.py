#!/usr/bin/python3
"""Convert Lynis display escapes into inert, readable log bytes."""
import re
import sys

# Bounded numeric fields. All unhandled ESC bytes are made visible, not lost.
DISPLAY = re.compile(rb"\x1b\[(?:([0-9]{0,3})C|([0-9;:]{0,64})m)|\x1b")
MAX_PADDING = 256

def normalize(data):
    def replace(match):
        padding, sgr = match.groups()
        if padding is not None:
            # Lynis uses 0C for zero padding; omitted count is one space.
            count = int(padding) if padding else 1
            if count <= MAX_PADDING:
                return b" " * count
        elif sgr is not None:
            return b""
        return b"\\x1b" + match[0][1:]
    return DISPLAY.sub(replace, data)

def main():
    try:
        for line in sys.stdin.buffer:
            sys.stdout.buffer.write(normalize(line))
        sys.stdout.buffer.flush()
        return 0
    except OSError as exc:
        print(f"Normalizzazione log Lynis: {exc}", file=sys.stderr)
        return 2

if __name__ == "__main__":
    sys.exit(main())
