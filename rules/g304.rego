# SPDX-License-Identifier: Apache-2.0
# Detect file path provided as taint input to file open operations.
#
# Upstream gosec reports os.Open, os.OpenFile, os.ReadFile, os.Create and
# ioutil.ReadFile when the path argument is a variable, a filepath.Join of a
# variable, or a string concatenation, and the variable was not passed
# through filepath.Clean first. A path built by a call (fs.Arg(0), a method)
# or read from a field is not reported, and neither is os.Stat, which opens
# nothing. Test files are skipped, as upstream does without -tests.

package vulnetix.rules.gosec_g304

import data.vulnetix.gosec_helpers as helpers
import rego.v1

metadata := {
	"id": "GOSEC-G304",
	"name": "File path provided as taint input",
	"description": "os.Open, os.OpenFile, os.ReadFile, os.Create or ioutil.ReadFile is called with a path held in a variable, joined from a variable, or concatenated, so it may come from user input. Unvalidated paths can lead to directory traversal and unauthorized file access. A variable cleaned with filepath.Clean in the same function is not reported, matching upstream gosec. Test files are skipped, as upstream gosec does by default.",
	"help_uri": "https://github.com/securego/gosec/blob/master/rules/readfile.go",
	"languages": ["go"],
	"severity": "high",
	"level": "error",
	"kind": "sast",
	"cwe": [22],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["go", "gosec", "path-traversal", "file"],
}

_open_re := `(?:^|[^\w.])(?:os\.(?:Open|OpenFile|ReadFile|Create)|ioutil\.ReadFile)\(\s*(.*)$`

# The first argument is a concatenation.
_tainted(_, _, args) if {
	regex.match(`^[^,()]*\+`, args)
}

# The first argument is a bare variable, which is reported unless the same
# function cleaned it.
_tainted(lines, i, args) if {
	m := regex.find_all_string_submatch_n(`^([A-Za-z_]\w*)\s*[,)]`, args, 1)[0]
	not _cleaned(lines, i, m[1])
}

# The arguments of a filepath.Join that starts the call, allowing one level
# of nested calls inside it.
_join_args(args) := m[1] if {
	m := regex.find_all_string_submatch_n(`^filepath\.Join\(((?:[^()]|\([^()]*\))*)\)`, args, 1)[0]
}

# A filepath.Join with a variable among its elements.
_tainted(lines, i, args) if {
	some part in split(_join_args(args), ",")
	v := trim_space(part)
	regex.match(`^[A-Za-z_]\w*$`, v)
	not _cleaned(lines, i, v)
}

# A filepath.Join with a concatenated element.
_tainted(_, _, args) if {
	regex.match(`[\w)]\s*\+|\+\s*[\w(]`, _join_args(args))
}

_cleaned(lines, i, v) if {
	regex.match(sprintf(`\b%s\s*:?=\s*filepath\.Clean\(`, [v]), helpers.func_text(lines, i))
}

findings contains finding if {
	some path in object.keys(input.file_contents)
	endswith(path, ".go")
	not helpers.test_file(path)
	lines := split(input.file_contents[path], "\n")
	not helpers.generated_lines(lines)
	some i, line in lines
	regex.match(`(os|ioutil)\.`, line)
	m := regex.find_all_string_submatch_n(_open_re, helpers.code(line), 1)[0]
	_tainted(lines, i, m[1])
	finding := {
		"rule_id": metadata.id,
		"message": "File opened with a variable path; clean it and confine it to a root (filepath.Clean plus a prefix check, or os.Root) to prevent directory traversal",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}
