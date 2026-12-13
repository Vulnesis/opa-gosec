# SPDX-License-Identifier: Apache-2.0
# Detect filesystem operations on the walked path inside a filepath.Walk,
# filepath.WalkDir or fs.WalkDir callback (symlink TOCTOU).
#
# Upstream gosec follows the callback passed to the walk (a function literal
# or a named function) and reports a call in its body to an os or ioutil
# function that opens, writes, removes, renames or changes the mode of a path
# derived from the callback's path parameter. Stat and Lstat are not sinks,
# and a filesystem call outside a walk callback is never reported. This rule
# does the same on text: it finds the callback (a literal on the walk line or
# the next one, or a function of that name declared in the same file), takes
# its body by brace depth, and reports a sink whose arguments name the path
# parameter or a variable assigned from an expression that names it. Test
# files are skipped, as upstream does without -tests.

package vulnetix.rules.gosec_g122

import data.vulnetix.gosec_helpers as helpers
import rego.v1

metadata := {
	"id": "GOSEC-G122",
	"name": "filepath.Walk TOCTOU symlink traversal",
	"description": "A filesystem operation inside a filepath.Walk, filepath.WalkDir or fs.WalkDir callback uses the callback's path argument (or a path built from it) in an open, write, remove, rename or chmod sink. Between the walk and the operation a symlink can be swapped in, redirecting the operation to an unintended target. Use os.Root-scoped APIs. Calls outside a walk callback, and Stat or Lstat calls, are not reported.",
	"help_uri": "https://github.com/securego/gosec/blob/master/analyzers/walk_symlink_race.go",
	"languages": ["go"],
	"severity": "medium",
	"level": "warning",
	"kind": "sast",
	"cwe": [362],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["go", "gosec", "toctou", "race-condition", "symlink"],
}

_walk_re := `\b(filepath\.Walk|filepath\.WalkDir|fs\.WalkDir)\(`

_sink_re := `\b(os\.(Open|OpenFile|Create|WriteFile|ReadFile|Remove|RemoveAll|Mkdir|MkdirAll|Chmod|Chown|Lchown|Chtimes|Rename|Symlink|Link)|ioutil\.(ReadFile|WriteFile))\(`

# A function literal callback opened on the walk line.
_callback(_, c, i) := [i, p] if {
	m := regex.find_all_string_submatch_n(`(?:Walk|WalkDir)\(.*\bfunc\s*\(\s*(\w+)`, c, 1)[0]
	p := m[1]
}

# A function literal callback opened on the line after the walk.
_callback(lines, c, i) := [i + 1, p] if {
	not regex.match(`(?:Walk|WalkDir)\(.*\bfunc\s*\(`, c)
	i + 1 < count(lines)
	m := regex.find_all_string_submatch_n(`^\s*func\s*\(\s*(\w+)`, helpers.code(lines[i + 1]), 1)[0]
	p := m[1]
}

# A named callback, the last argument of the walk, declared in this file.
_callback(lines, c, _) := [s, p] if {
	not regex.match(`(?:Walk|WalkDir)\(.*\bfunc\s*\(`, c)
	m := regex.find_all_string_submatch_n(`(?:Walk|WalkDir)\((?:[^()]|\([^()]*\))*,\s*(?:\w+\.)?(\w+)\s*\)`, c, 1)[0]
	name := m[1]
	decl := sprintf(`^func\s+(?:\([^)]*\)\s*)?%s\s*\(\s*(\w+)`, [name])
	some s, l in lines
	regex.match(decl, l)
	p := regex.find_all_string_submatch_n(decl, l, 1)[0][1]
}

# Names that carry the walked path in the body s..e: the parameter, and every
# variable assigned (in one step) from an expression that names it.
_derived(lines, s, e, p) := {p} | {v |
	some j in numbers.range(s + 1, e)
	c := helpers.code(lines[j])
	m := regex.find_all_string_submatch_n(`^\s*(?:if\s+)?(\w+(?:\s*,\s*\w+)*)\s*:?=\s*(.*)$`, c, 1)[0]
	regex.match(sprintf(`\b%s\b`, [p]), m[2])
	some raw in split(m[1], ",")
	v := trim_space(raw)
	not v in {"_", "err", "ok", p}
}

findings contains finding if {
	some path in object.keys(input.file_contents)
	endswith(path, ".go")
	not helpers.test_file(path)
	content := input.file_contents[path]
	regex.match(_walk_re, content)
	lines := split(content, "\n")
	not helpers.generated_lines(lines)
	some i, line in lines
	c := helpers.code(line)
	regex.match(_walk_re, c)
	[s, p] := _callback(lines, c, i)
	p != "_"
	e := helpers.block_end(lines, s)
	names := _derived(lines, s, e, p)
	some j in numbers.range(s, e)
	sc := helpers.code(lines[j])
	regex.match(_sink_re, sc)
	args := regex.split(_sink_re, sc)[1]
	some n in names
	regex.match(sprintf(`\b%s\b`, [n]), args)
	finding := {
		"rule_id": metadata.id,
		"message": "Filesystem operation inside a Walk/WalkDir callback uses the walked path; a symlink swapped in between the walk and the call redirects it. Use os.Root-scoped APIs",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": j + 1,
		"snippet": lines[j],
	}
}
