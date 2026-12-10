"""Tests for fedramp_auto.ci.changed_lines"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from fedramp_auto.ci.changed_lines import parse_changed_lines

ZERO_CONTEXT = """\
diff --git a/infra/main.tf b/infra/main.tf
index 1111111..2222222 100644
--- a/infra/main.tf
+++ b/infra/main.tf
@@ -9 +9 @@ resource "aws_s3_bucket" "logs" {
-    enabled = true
+    enabled = false
@@ -20,0 +21,2 @@ resource "aws_kms_key" "k" {
+  enable_key_rotation = true
+  deletion_window_in_days = 30
"""


def test_zero_context_diff_records_new_side_lines():
    assert parse_changed_lines(ZERO_CONTEXT) == {"infra/main.tf": {9, 21, 22}}


def test_context_lines_advance_but_are_not_recorded():
    diff = """\
diff --git a/a.tf b/a.tf
--- a/a.tf
+++ b/a.tf
@@ -3,4 +3,5 @@
 keep 3
-old 4
+new 4
+added 5
 keep 6
 keep 7
"""
    assert parse_changed_lines(diff) == {"a.tf": {4, 5}}


def test_pure_deletions_record_nothing():
    diff = """\
diff --git a/a.tf b/a.tf
--- a/a.tf
+++ b/a.tf
@@ -5,2 +4,0 @@
-gone
-also gone
"""
    assert parse_changed_lines(diff) == {}


def test_deleted_file_is_skipped_and_new_file_is_recorded():
    diff = """\
diff --git a/old.tf b/old.tf
deleted file mode 100644
--- a/old.tf
+++ /dev/null
@@ -1,2 +0,0 @@
-a
-b
diff --git a/new.json b/new.json
new file mode 100644
--- /dev/null
+++ b/new.json
@@ -0,0 +1,3 @@
+{
+  "Resources": {}
+}
"""
    assert parse_changed_lines(diff) == {"new.json": {1, 2, 3}}


def test_multiple_files_and_no_newline_marker():
    diff = """\
diff --git a/x.tf b/x.tf
--- a/x.tf
+++ b/x.tf
@@ -1 +1 @@
-a
\\ No newline at end of file
+b
\\ No newline at end of file
diff --git a/y.tf b/y.tf
--- a/y.tf
+++ b/y.tf
@@ -7,0 +8 @@
+c
"""
    assert parse_changed_lines(diff) == {"x.tf": {1}, "y.tf": {8}}


def test_lines_that_look_like_headers_inside_a_hunk_are_content():
    diff = """\
diff --git a/notes.md b/notes.md
--- a/notes.md
+++ b/notes.md
@@ -1,0 +2,2 @@
+++ b/not-a-header
+--- also content
"""
    assert parse_changed_lines(diff) == {"notes.md": {2, 3}}


def test_quoted_and_spaced_paths():
    diff = (
        'diff --git "a/caf\\303\\251 dir/m\\tain.tf" "b/caf\\303\\251 dir/m\\tain.tf"\n'
        '--- "a/caf\\303\\251 dir/m\\tain.tf"\n'
        '+++ "b/caf\\303\\251 dir/m\\tain.tf"\n'
        "@@ -1 +1 @@\n-a\n+b\n"
        "diff --git a/my dir/x.tf b/my dir/x.tf\n"
        "--- a/my dir/x.tf\n+++ b/my dir/x.tf\n"
        "@@ -2 +2 @@\n-a\n+b\n"
    )
    assert parse_changed_lines(diff) == {"café dir/m\tain.tf": {1}, "my dir/x.tf": {2}}


def test_empty_diff():
    assert parse_changed_lines("") == {}


def test_plain_diff_u_without_git_headers():
    diff = """\
--- a.tf\t2026-12-10 11:00:00
+++ a.tf\t2026-12-10 11:05:00
@@ -1,2 +1,2 @@
 keep
-old
+new
--- b.tf\t2026-12-10 11:00:00
+++ b.tf\t2026-12-10 11:05:00
@@ -4 +4,2 @@
 x
+y
"""
    assert parse_changed_lines(diff) == {"a.tf": {2}, "b.tf": {5}}
