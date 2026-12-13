# SPDX-License-Identifier: Apache-2.0
# Shared text helpers for the gosec rules. Not a rule: it emits no findings.
#
# Rules match Go source line by line, so a pattern written for code also
# matches the same words inside a string literal or a comment ("exec" in a log
# message, "0.0.0.0" in a CIDR list, `25[0-5]` in a regular expression). code()
# empties every literal on a line and drops its comment, so a rule can match
# the code alone and still report the original line.

package vulnetix.gosec_helpers

import rego.v1

# One alternation, scanned left to right, so whichever of a literal or a
# comment starts first wins: "http://x" stays a string, and a quote inside a
# comment stays comment. Groups 1-3 capture the opening quote of an
# interpreted string, a raw string and a rune literal; a comment captures
# nothing. A raw string with no closing backtick on the line (the first line
# of a multi-line literal) runs to the end of the line.
_literal_or_comment := "(\")(?:[^\"\\\\]|\\\\.)*\"|(`)[^`]*(?:`|$)|(')(?:[^'\\\\]|\\\\.)+'|//.*|/\\*.*?\\*/"

# code(line) is line with every string and rune literal emptied ("" stays,
# its contents go) and any comment removed.
code(line) := regex.replace(line, _literal_or_comment, "${1}${1}${2}${2}${3}${3}")

# comment_line(line) holds for a line that is only a comment, including the
# continuation lines of a /* */ block.
comment_line(line) if startswith(trim_space(line), "//")

comment_line(line) if startswith(trim_space(line), "/*")

comment_line(line) if regex.match(`^\s*\*(\s|/|$)`, line)

# test_file(path) holds for a Go test file. Upstream gosec skips test files
# unless it is run with -tests.
test_file(path) if endswith(path, "_test.go")

# The index of the top-level func declaration that encloses line i, the
# nearest line at or above i that starts with "func ".
func_start(lines, i) := max(starts) if {
	starts := [j | some j in numbers.range(0, i); startswith(lines[j], "func ")]
	count(starts) > 0
}

# The index of the closing brace of that declaration: the first line at or
# below i that starts with "}".
func_end(lines, i) := min(ends) if {
	ends := [j | some j in numbers.range(i, count(lines) - 1); startswith(lines[j], "}")]
	count(ends) > 0
}

# func_text(lines, i) is the text of the top-level function enclosing line i.
func_text(lines, i) := concat("\n", array.slice(lines, s, e + 1)) if {
	s := func_start(lines, i)
	e := func_end(lines, i)
}

# The contents of each string literal on line (interpreted or raw), in order.
literals(line) := [concat("", [m[1], m[2]]) |
	some m in regex.find_all_string_submatch_n("\"((?:[^\"\\\\]|\\\\.)*)\"|`([^`]*)`", line, -1)
]

# sql_text(s) holds for literal text that reads as SQL: two upper-case SQL
# keywords as whole words, or one beside SQL punctuation (= * ? ( or $1), or
# a lower-case statement shape. A keyword inside a longer word ("created",
# "executed", "dropped"), one upper-case word in a message ("COMPUTED FROM A
# SAMPLE") or a lower-case verb on its own ("select a model") does not count.
_sql_keyword := `\b(SELECT|INSERT|UPDATE|DELETE|FROM|WHERE|INTO|VALUES|DROP|CREATE|ALTER|UNION|EXEC|JOIN|ORDER BY|GROUP BY)\s`

sql_text(s) if count(regex.find_n(_sql_keyword, s, 2)) >= 2

sql_text(s) if {
	regex.match(_sql_keyword, s)
	regex.match(`[=*?(]|\$\d`, s)
}

sql_text(s) if regex.match(`(?i)\bselect\s.+\sfrom\s|\binsert\s+into\s|\bdelete\s+from\s|\bupdate\s+\w+\s+set\s|\b(create|drop|alter)\s+(table|index|view|database|schema)\b`, s)

# request_input_re matches a read of user input from an *http.Request held in
# r, req or request: query and form values, headers, the path and the body.
request_input_re := `\b(r|req|request)\.(URL\.Query\(\)|URL\.RawQuery|URL\.Path|FormValue\(|PostFormValue\(|Form\b|PostForm\b|Header\.Get\(|Body\b|PathValue\()`

# handler_text(lines, i) is the text of the top-level function enclosing
# line i when that function handles an HTTP request (an *http.Request appears
# in it, as a parameter of the function or of a handler literal inside it).
handler_text(lines, i) := text if {
	text := func_text(lines, i)
	contains(text, "*http.Request")
}

# generated_lines(lines) holds for a file carrying the standard generated-code
# header (https://go.dev/s/generatedcode): a line "// Code generated ... DO NOT
# EDIT." before the package clause. Generated code (protobuf, stringer, sqlc)
# is fixed by changing its generator, so a finding on it cannot be acted on.
# The header must come before the package clause, so only the first lines are
# read.
generated_lines(lines) if {
	some line in array.slice(lines, 0, 40)
	startswith(line, "// Code generated ")
	endswith(trim_right(line, "\r"), " DO NOT EDIT.")
}

# block_end(lines, s) is the index of the line that closes the brace block
# opened on line s: the first line after s where the count of "{" minus "}" in
# code, summed from s, comes back to zero. Literals and comments are blanked
# first, so a brace in a string does not count. Blocks longer than 600 lines
# are not followed.
block_end(lines, s) := min(ends) if {
	last := min([count(lines) - 1, s + 600])
	deltas := [_brace_delta(lines[j]) | some j in numbers.range(s, last)]
	deltas[0] > 0
	ends := [e |
		some k in numbers.range(1, count(deltas) - 1)
		sum(array.slice(deltas, 0, k + 1)) <= 0
		e := s + k
	]
	count(ends) > 0
}

# A block that opens and closes on line s (a one-line function literal) ends
# there.
block_end(lines, s) := s if {
	contains(code(lines[s]), "{")
	_brace_delta(lines[s]) == 0
}

_brace_delta(line) := count(indexof_n(c, "{")) - count(indexof_n(c, "}")) if c := code(line)
