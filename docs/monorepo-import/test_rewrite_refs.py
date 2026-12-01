"""Tests for rewrite_refs.py. Run with: python3 -I test_rewrite_refs.py

`-I` implies `-P`, which keeps this script's directory off sys.path, so the
directory is added explicitly before importing the module under test.
"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from rewrite_refs import rewrite_refs as r, is_upstream, fork_numbers

# Issue and PR numbers that exist in each fork (the real highest numbers on
# 2026-12-01: core 151, common 19, policy 4).
CORE = frozenset(range(1, 152))
COMMON = frozenset(range(1, 20))
POLICY = frozenset(range(1, 5))

# Upstream commits: a bare reference is an upstream PR, whatever the fork holds.
assert r(b"Fix x (#148)", "core", True, CORE) == b"Fix x (org-zpr/zpr-core#148)"
assert r(b"Fix x (#74)", "policy", True, POLICY) == b"Fix x (org-zpr/zpr-policy#74)"

# Fork-only commits: the fork's own number if it exists there, else the tracker.
assert r(b"Fix x (#148)", "core", False, CORE) == b"Fix x (org-zpr/zl-zpr-core#148)"
assert r(b"Merge pull request #151 from org-zpr/a", "core", False, CORE) == b"Merge pull request org-zpr/zl-zpr-core#151 from org-zpr/a"
assert r(b"#12, #13", "common", False, COMMON) == b"org-zpr/zl-zpr-common#12, org-zpr/zl-zpr-common#13"
assert r(b"Add x (#74) (#2)", "policy", False, POLICY) == b"Add x (org-zpr/zl-zipline#74) (org-zpr/zl-zpr-policy#2)"
assert r(b"see #237", "core", False, CORE) == b"see org-zpr/zl-zipline#237"

# Text that only looks like a reference stays untouched, upstream or not.
for keep in [b"see org-zpr/zl-zipline#237", b"zl-zipline#237", b"core#147",
             b"https://github.com/org-zpr/zl-zpr-core/pull/148#issuecomment-9",
             b"#![allow(dead_code)]", b"#[derive(Debug)]", b"x.y#3", b"&#123;",
             b"[details](#123)"]:
    for upstream in (False, True):
        assert r(keep, "core", upstream, CORE) == keep, keep


def temp_file(text):
    """Write `text` to a new temporary file and return its path."""
    with tempfile.NamedTemporaryFile("w", delete=False) as f:
        f.write(text)
    return f.name


# is_upstream reads one sha per line and answers for bytes ids.
path = temp_file("a" * 40 + "\n" + "b" * 40 + "\n")
try:
    assert is_upstream(b"a" * 40, path)
    assert not is_upstream(b"c" * 40, path)
finally:
    os.unlink(path)

# fork_numbers reads one number per line; an empty file is an error.
path = temp_file("3\n1\n2\n")
try:
    assert fork_numbers(path) == frozenset({1, 2, 3})
finally:
    os.unlink(path)
path = temp_file("")
try:
    fork_numbers(path)
    raise AssertionError("empty number file accepted")
except ValueError:
    pass
finally:
    os.unlink(path)

print("ok")
