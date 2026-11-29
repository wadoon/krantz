//! A small, dependency-free unified diff for pending proposals (design §8,
//! §10).
//!
//! The reviewer only needs to read the change, not apply it: accepting a
//! pending proposal re-validates and writes the full stored Markdown, never a
//! patched file. The implementation is therefore deliberately small: a line
//! LCS capped so a pathological page cannot make it quadratic, standard
//! `---`/`+++`/`@@` headers, and `context` unchanged lines around each hunk.
//!
//! When the cap is exceeded the diff degrades to one hunk that removes every
//! old line and adds every new line. That is coarse, but it stays linear and
//! never hides a change.

/// Longest file, in lines, that gets a line-accurate diff.
const MAX_DIFF_LINES: usize = 2_000;
/// Largest LCS table, in cells, that is computed at all.
const MAX_DIFF_CELLS: usize = 200_000;
/// Unchanged lines shown around a hunk by callers that do not choose.
pub const DEFAULT_CONTEXT: usize = 3;

/// One edit operation of the LCS walk.
#[derive(Clone, Copy, Debug)]
enum Op<'a> {
    Equal(&'a str),
    Delete(&'a str),
    Insert(&'a str),
}

/// Render a unified diff between `old` and `new`.
///
/// Returns an empty string when the texts are equal. Headers name the two
/// sides `original` and `proposed`; callers that know the journal path use the
/// crate-private named variant instead.
pub fn unified_diff(old: &str, new: &str, context: usize) -> String {
    unified_diff_named(old, new, context, "original", "proposed")
}

/// Render a unified diff with explicit `---`/`+++` labels.
pub(crate) fn unified_diff_named(
    old: &str,
    new: &str,
    context: usize,
    old_name: &str,
    new_name: &str,
) -> String {
    if old == new {
        return String::new();
    }

    let old_lines: Vec<&str> = old.lines().collect();
    let new_lines: Vec<&str> = new.lines().collect();
    let ops = diff_ops(&old_lines, &new_lines);

    let mut out = String::new();
    out.push_str(&format!("--- {old_name}\n+++ {new_name}\n"));

    let changes: Vec<usize> = ops
        .iter()
        .enumerate()
        .filter(|(_, op)| !matches!(op, Op::Equal(_)))
        .map(|(index, _)| index)
        .collect();
    if changes.is_empty() {
        return String::new();
    }

    let mut groups: Vec<(usize, usize)> = Vec::new();
    let mut first = changes[0];
    let mut last = changes[0];
    for &index in &changes[1..] {
        let unchanged = index - last - 1;
        if unchanged <= context.saturating_mul(2) {
            last = index;
        } else {
            groups.push((first, last));
            first = index;
            last = index;
        }
    }
    groups.push((first, last));

    let mut old_line = 1usize;
    let mut new_line = 1usize;
    let mut cursor = 0usize;
    for (first, last) in groups {
        let start = first.saturating_sub(context);
        let end = last.saturating_add(context).min(ops.len() - 1);

        while cursor < start {
            match ops[cursor] {
                Op::Equal(_) => {
                    old_line += 1;
                    new_line += 1;
                }
                Op::Delete(_) => old_line += 1,
                Op::Insert(_) => new_line += 1,
            }
            cursor += 1;
        }

        let hunk = &ops[start..=end];
        let old_count = hunk
            .iter()
            .filter(|op| matches!(op, Op::Equal(_) | Op::Delete(_)))
            .count();
        let new_count = hunk
            .iter()
            .filter(|op| matches!(op, Op::Equal(_) | Op::Insert(_)))
            .count();
        let old_start = if old_count == 0 {
            old_line - 1
        } else {
            old_line
        };
        let new_start = if new_count == 0 {
            new_line - 1
        } else {
            new_line
        };
        out.push_str(&format!(
            "@@ -{old_start},{old_count} +{new_start},{new_count} @@\n"
        ));
        for op in hunk {
            match op {
                Op::Equal(line) => {
                    out.push(' ');
                    out.push_str(line);
                    out.push('\n');
                    old_line += 1;
                    new_line += 1;
                }
                Op::Delete(line) => {
                    out.push('-');
                    out.push_str(line);
                    out.push('\n');
                    old_line += 1;
                }
                Op::Insert(line) => {
                    out.push('+');
                    out.push_str(line);
                    out.push('\n');
                    new_line += 1;
                }
            }
        }
        cursor = end + 1;
    }
    out
}

/// Build the edit script for two line slices.
///
/// A pathologically large pair skips the LCS and becomes one coarse
/// delete-all/insert-all script, keeping the cost bounded.
fn diff_ops<'a>(old: &[&'a str], new: &[&'a str]) -> Vec<Op<'a>> {
    if old.len() > MAX_DIFF_LINES
        || new.len() > MAX_DIFF_LINES
        || old.len().saturating_mul(new.len()) > MAX_DIFF_CELLS
    {
        let mut ops = Vec::with_capacity(old.len() + new.len());
        ops.extend(old.iter().map(|line| Op::Delete(line)));
        ops.extend(new.iter().map(|line| Op::Insert(line)));
        return ops;
    }

    let width = new.len() + 1;
    let mut table = vec![0u32; (old.len() + 1) * width];
    for (i, old_line) in old.iter().enumerate() {
        for (j, new_line) in new.iter().enumerate() {
            let index = (i + 1) * width + j + 1;
            table[index] = if old_line == new_line {
                table[i * width + j] + 1
            } else {
                table[(i + 1) * width + j].max(table[i * width + j + 1])
            };
        }
    }

    let mut ops = Vec::with_capacity(old.len().max(new.len()));
    let (mut i, mut j) = (old.len(), new.len());
    while i > 0 || j > 0 {
        if i > 0 && j > 0 && old[i - 1] == new[j - 1] {
            ops.push(Op::Equal(old[i - 1]));
            i -= 1;
            j -= 1;
        } else if j > 0 && (i == 0 || table[i * width + j - 1] >= table[(i - 1) * width + j]) {
            ops.push(Op::Insert(new[j - 1]));
            j -= 1;
        } else {
            ops.push(Op::Delete(old[i - 1]));
            i -= 1;
        }
    }
    ops.reverse();
    ops
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equal_texts_produce_no_diff() {
        assert_eq!(unified_diff("same\n", "same\n", 3), "");
        assert_eq!(unified_diff("", "", 3), "");
    }

    #[test]
    fn a_changed_line_has_headers_a_hunk_and_context() {
        let old = "one\ntwo\nthree\nfour\nfive\nsix\nseven\n";
        let new = "one\ntwo\nTHREE\nfour\nfive\nsix\nseven\n";

        let diff = unified_diff(old, new, 1);

        assert!(diff.starts_with("--- original\n+++ proposed\n"), "{diff}");
        assert!(diff.contains("@@ -2,3 +2,3 @@\n"), "{diff}");
        assert!(diff.contains(" two\n-three\n+THREE\n four\n"), "{diff}");
        assert!(!diff.contains("-one"), "{diff}");
        assert!(!diff.contains("-five"), "{diff}");
    }

    #[test]
    fn separated_changes_become_separate_hunks_without_context() {
        let old = "a\nb\nc\nd\ne\n";
        let new = "A\nb\nc\nd\nE\n";

        let diff = unified_diff(old, new, 0);

        assert_eq!(diff.matches("@@ ").count(), 2, "{diff}");
        assert!(diff.contains("@@ -1,1 +1,1 @@\n-a\n+A\n"), "{diff}");
        assert!(diff.contains("@@ -5,1 +5,1 @@\n-e\n+E\n"), "{diff}");
    }

    #[test]
    fn nearby_changes_merge_into_one_hunk() {
        let old = "a\nb\nc\nd\ne\nf\ng\n";
        let new = "A\nb\nc\nd\ne\nF\ng\n";

        let diff = unified_diff(old, new, 3);

        assert_eq!(diff.matches("@@ ").count(), 1, "{diff}");
        assert!(diff.contains("@@ -1,7 +1,7 @@\n"), "{diff}");
    }

    #[test]
    fn an_insertion_at_the_end_uses_a_zero_length_old_range() {
        let diff = unified_diff("a\n", "a\nb\n", 0);
        assert!(diff.contains("@@ -1,0 +2,1 @@\n+b\n"), "{diff}");
    }

    #[test]
    fn a_deletion_at_the_start_uses_a_zero_length_new_range() {
        let diff = unified_diff("a\nb\n", "b\n", 0);
        assert!(diff.contains("@@ -1,1 +0,0 @@\n-a\n"), "{diff}");
    }

    #[test]
    fn empty_old_text_adds_every_line() {
        let diff = unified_diff("", "one\ntwo\n", 3);
        assert!(diff.contains("@@ -0,0 +1,2 @@\n+one\n+two\n"), "{diff}");
    }

    #[test]
    fn empty_new_text_removes_every_line() {
        let diff = unified_diff("one\ntwo\n", "", 3);
        assert!(diff.contains("@@ -1,2 +0,0 @@\n-one\n-two\n"), "{diff}");
    }

    #[test]
    fn named_diffs_use_the_labels() {
        let diff = unified_diff_named("old\n", "new\n", 0, "a/THREAD.md", "b/THREAD.md");
        assert!(
            diff.starts_with("--- a/THREAD.md\n+++ b/THREAD.md\n"),
            "{diff}"
        );
    }

    #[test]
    fn the_line_cap_falls_back_even_below_the_cell_cap() {
        // 2001 old lines x 1 new line is only 2001 cells, so only the line
        // cap (2000) can trigger the coarse fallback here.
        let old: String = (0..2_001).map(|n| format!("old {n}\n")).collect();
        let new = "new\n";

        let diff = unified_diff(&old, new, 3);

        assert_eq!(diff.matches("@@ ").count(), 1, "{diff}");
        assert!(diff.contains("@@ -1,2001 +1,1 @@\n"), "{diff}");
        assert_eq!(diff.matches("\n-old").count(), 2_001, "{diff}");
        assert!(diff.contains("\n+new\n"), "{diff}");
    }

    #[test]
    fn an_over_large_pair_falls_back_to_one_coarse_hunk() {
        let old: String = (0..500).map(|n| format!("old {n}\n")).collect();
        let new: String = (0..500).map(|n| format!("new {n}\n")).collect();

        let diff = unified_diff(&old, &new, 3);

        assert_eq!(diff.matches("@@ ").count(), 1, "{diff}");
        assert!(diff.contains("@@ -1,500 +1,500 @@\n"), "{diff}");
        assert_eq!(diff.matches("\n-old").count(), 500, "{diff}");
        assert_eq!(diff.matches("\n+new").count(), 500, "{diff}");
    }
}
