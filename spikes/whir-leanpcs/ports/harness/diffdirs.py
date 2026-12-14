"""Write a unified diff (git-apply compatible) between two copies of a source tree.

Usage: python3 diffdirs.py OLD_DIR NEW_DIR OUT.patch
Paths in the patch are relative to the tree root, with a/ and b/ prefixes. Only .sol files are compared."""
import difflib
import os
import sys


def files(root):
    out = set()
    for d, _, names in os.walk(root):
        for n in names:
            if n.endswith(".sol"):
                out.add(os.path.relpath(os.path.join(d, n), root))
    return out


def diff(old, new):
    chunks = []
    for rel in sorted(files(old) | files(new)):
        a = os.path.join(old, rel)
        b = os.path.join(new, rel)
        la = open(a).read().splitlines(keepends=True) if os.path.exists(a) else []
        lb = open(b).read().splitlines(keepends=True) if os.path.exists(b) else []
        if la == lb:
            continue
        src = f"a/{rel}" if la else "/dev/null"
        dst = f"b/{rel}" if lb else "/dev/null"
        body = list(difflib.unified_diff(la, lb, src, dst, n=3))
        if not body:
            continue
        header = [f"diff --git a/{rel} b/{rel}\n"]
        if not la:
            header.append("new file mode 100644\n")
        if not lb:
            header.append("deleted file mode 100644\n")
        for line in body:
            if not line.endswith("\n"):
                line += "\n\\ No newline at end of file\n"
            header.append(line)
        chunks.append("".join(header))
    return "".join(chunks)


if __name__ == "__main__":
    old, new, out = sys.argv[1:4]
    text = diff(old, new)
    with open(out, "w") as f:
        f.write(text)
    print(f"{out}: {text.count(chr(10))} lines")
