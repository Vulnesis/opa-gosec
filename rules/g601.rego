# SPDX-License-Identifier: Apache-2.0
# Detect implicit memory aliasing in range loops (pre-Go 1.22 semantics).
#
# Go 1.22 made range loop variables per-iteration, so the bug class only exists
# in modules whose go.mod declares a language version below 1.22. Upstream
# gosec stopped reporting G601 for Go 1.22 and later for the same reason. This
# rule reads the go directive of the nearest go.mod above each .go file and
# stays silent when it is 1.22 or later. A file with no go.mod above it in the
# scan (GOPATH layout, go.mod excluded) is still checked, because its language
# version is unknown.

package vulnetix.rules.gosec_g601

import rego.v1

metadata := {
	"id": "GOSEC-G601",
	"name": "Implicit memory aliasing in range loop",
	"description": "In Go versions before 1.22, the loop variable in a range loop is reused across iterations. Taking the address of the loop variable (&v) captures the same memory address, causing all iterations to see the last value. Use a local copy inside the loop body. Not reported for files in a module whose go.mod declares go 1.22 or later, where every iteration has its own variable (matching upstream gosec, which disables G601 for Go 1.22+).",
	"help_uri": "https://github.com/securego/gosec/blob/master/rules/implicit_aliasing.go",
	"languages": ["go"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [118],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["go", "gosec", "range-loop", "aliasing"],
}

_range_re := `for\s+(\w+)\s*,\s*(\w+)\s*:=\s*range\b`

# The go.mod paths that could own path, one per ancestor directory.
_gomod_candidates(path) := [p |
	parts := split(path, "/")
	some n in numbers.range(0, count(parts) - 1)
	p := concat("/", array.concat(array.slice(parts, 0, n), ["go.mod"]))
]

# The nearest go.mod in the scan that owns path (the deepest ancestor).
_owning_gomod(path) := found[count(found) - 1] if {
	found := [p | some p in _gomod_candidates(path); input.file_contents[p]]
	count(found) > 0
}

# The module targets Go 1.22 or later: go 1.N with N >= 22, or a major above 1.
_modern_go(gomod) if {
	m := regex.find_all_string_submatch_n(`(?m)^\s*go\s+(\d+)\.(\d+)`, input.file_contents[gomod], 1)[0]
	to_number(m[1]) == 1
	to_number(m[2]) >= 22
}

_modern_go(gomod) if {
	m := regex.find_all_string_submatch_n(`(?m)^\s*go\s+(\d+)\.(\d+)`, input.file_contents[gomod], 1)[0]
	to_number(m[1]) > 1
}

_per_iteration_loopvars(path) if _modern_go(_owning_gomod(path))

findings contains finding if {
	some path in object.keys(input.file_contents)
	endswith(path, ".go")
	not _per_iteration_loopvars(path)
	content := input.file_contents[path]
	# File contains a range loop
	regex.match(_range_re, content)
	lines := split(content, "\n")
	some i, line in lines
	not startswith(trim_space(line), "//")
	# One of the nearby preceding lines (up to 5 back) is the range statement
	j := numbers.range(max([0, i - 5]), i)[_]
	m := regex.find_all_string_submatch_n(_range_re, lines[j], 1)[0]
	some name in [m[1], m[2]]
	name != "_"
	# The address of that loop variable is taken. A preceding & would make
	# it the && operator, and & followed by a letter only ever starts &name.
	regex.match(sprintf(`(^|[^&])&\s*%s\b`, [name]), line)
	finding := {
		"rule_id": metadata.id,
		"message": "Address of loop variable taken inside range loop — in Go < 1.22 all iterations share the same address; copy the variable first",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}
