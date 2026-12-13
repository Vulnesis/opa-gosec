# SPDX-License-Identifier: Apache-2.0
# Detect slice accesses that are out of range by construction.
#
# Upstream gosec proves bounds with SSA. Text cannot, so this rule reports
# only the two shapes whose overrun is visible on the page:
#   - inside `for i := range s`, an access s[i+N], which overruns on the last
#     N iterations, unless len(s) is checked in the loop before it;
#   - after `s := make([]T, L[, C])` with constant sizes, a constant index
#     s[K] with K >= L or a constant slice bound above C, before s is
#     assigned again.
# Arithmetic indexes with other guards (s[n-1] after n > 0, loops from 1),
# and brackets inside strings and regular expressions, are not reported.
# Test files are skipped, as upstream does without -tests.

package vulnetix.rules.gosec_g602

import data.vulnetix.gosec_helpers as helpers
import rego.v1

metadata := {
	"id": "GOSEC-G602",
	"name": "Slice bounds out of range",
	"description": "A slice is indexed or sliced past its length in a way visible from the source: s[i+N] inside a range loop over s with no length check, or a constant index or bound beyond the constant length given to make. Either panics at run time. Arbitrary index arithmetic is not reported, since its bounds cannot be judged from text. Test files are skipped, as upstream gosec does by default.",
	"help_uri": "https://github.com/securego/gosec/blob/master/rules/slice_bounds.go",
	"languages": ["go"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [118],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["go", "gosec", "bounds-check", "slice"],
}

_indent(line) := count(line) - count(trim_left(line, " \t"))

# The index of the first line after i that is indented no deeper than line i,
# which ends the block line i opens.
_block_end(lines, i) := min(ends) if {
	ends := [k |
		some k in numbers.range(i + 1, min([count(lines) - 1, i + 200]))
		trim_space(lines[k]) != ""
		_indent(lines[k]) <= _indent(lines[i])
	]
	count(ends) > 0
}

_quote(s) := regex.replace(s, `\.`, `\.`)

# s[i+N] inside `for i := range s`, with no len(s) between the loop head and
# the access.
findings contains finding if {
	some path in object.keys(input.file_contents)
	endswith(path, ".go")
	not helpers.test_file(path)
	lines := split(input.file_contents[path], "\n")
	not helpers.generated_lines(lines)
	some i, line in lines
	contains(line, "range")
	m := regex.find_all_string_submatch_n(`^\s*for\s+(\w+)\s*(?:,\s*\w+\s*)?:=\s*range\s+([A-Za-z_][\w.]*)\s*\{\s*$`, helpers.code(line), 1)[0]
	idx := m[1]
	coll := m[2]
	idx != "_"
	end := _block_end(lines, i)
	some j in numbers.range(i + 1, end - 1)
	regex.match(sprintf(`(^|[^\w.])%s\[\s*%s\s*\+\s*[1-9]\d*\s*\]`, [_quote(coll), idx]), helpers.code(lines[j]))
	not _len_checked(lines, i, j, coll)
	finding := {
		"rule_id": metadata.id,
		"message": "Index past the loop variable in a range loop over the same slice; it overruns on the last iteration; check the length first",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": j + 1,
		"snippet": lines[j],
	}
}

_len_checked(lines, i, j, coll) if {
	some k in numbers.range(i + 1, j)
	contains(helpers.code(lines[k]), sprintf("len(%s)", [coll]))
}

# A constant index or bound beyond the constant size given to make.
findings contains finding if {
	some path in object.keys(input.file_contents)
	endswith(path, ".go")
	not helpers.test_file(path)
	lines := split(input.file_contents[path], "\n")
	not helpers.generated_lines(lines)
	some i, line in lines
	contains(line, "make(")
	m := regex.find_all_string_submatch_n(`(\w+)\s*:?=\s*make\(\s*\[\][^,()]+,\s*(\d+)\s*(?:,\s*(\d+)\s*)?\)`, helpers.code(line), 1)[0]
	name := m[1]
	length := to_number(m[2])
	capacity := _capacity(length, m[3])
	some j in numbers.range(i + 1, min([count(lines) - 1, i + 30]))
	not _reassigned(lines, i, j, name)
	out := regex.find_all_string_submatch_n(sprintf(`(^|[^\w.])%s\[\s*(\d*)\s*(:?)\s*(\d*)\s*\]`, [name]), helpers.code(lines[j]), -1)
	some o in out
	_out_of_range(o, length, capacity)
	finding := {
		"rule_id": metadata.id,
		"message": sprintf("Constant index or bound on %s is beyond the length it was made with; this panics at run time", [name]),
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": j + 1,
		"snippet": lines[j],
	}
}

_capacity(length, "") := length

_capacity(_, c) := to_number(c) if c != ""

# s[K] with K >= len.
_out_of_range(o, length, _) if {
	o[3] == ""
	o[2] != ""
	to_number(o[2]) >= length
}

# s[A:B] or s[:B] with B > cap.
_out_of_range(o, _, capacity) if {
	o[3] == ":"
	o[4] != ""
	to_number(o[4]) > capacity
}

# s[A:] with A > len.
_out_of_range(o, length, _) if {
	o[3] == ":"
	o[2] != ""
	to_number(o[2]) > length
}

# The slice is assigned again (append, reslice) between make and line j.
_reassigned(lines, i, j, name) if {
	some k in numbers.range(i + 1, j - 1)
	regex.match(sprintf(`(^|[^\w.])%s\s*(=|:=)[^=]`, [name]), helpers.code(lines[k]))
}
