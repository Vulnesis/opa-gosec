# SPDX-License-Identifier: Apache-2.0
# Detect files created at a predictable path in the shared temp directory.
#
# A fixed name in a world-writable temp directory can be claimed first by
# another local user, as a symlink to a file the program will then
# overwrite. This rule reports os.Create, os.WriteFile and ioutil.WriteFile
# when the path is a literal in a shared temp directory (/tmp, /var/tmp,
# /dev/shm) or os.TempDir(), on its own, at the start of a concatenation, or
# as the first element of a path.Join or filepath.Join. os.CreateTemp,
# os.MkdirTemp and ioutil.TempFile choose an unguessable name and refuse an
# existing one, so they are never reported, whatever directory they are
# given. Test files and generated files are skipped.

package vulnetix.rules.gosec_g303

import data.vulnetix.gosec_helpers as helpers
import rego.v1

metadata := {
	"id": "GOSEC-G303",
	"name": "Creating tempfile using a predictable path",
	"description": "os.Create, os.WriteFile or ioutil.WriteFile writes a fixed name in the shared temp directory (a /tmp literal or os.TempDir(), directly or through a join or concatenation). Another local user can plant a symlink at that name first. Use os.CreateTemp, which picks an unguessable name and opens with O_EXCL, or a private directory.",
	"help_uri": "https://github.com/securego/gosec/blob/master/rules/tempfiles.go",
	"languages": ["go"],
	"severity": "medium",
	"level": "warning",
	"kind": "sast",
	"cwe": [377],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["go", "gosec", "tempfile", "symlink"],
}

# The first argument of the sink: a shared temp path, optionally inside a
# join, followed by the end of the argument, a separator or a concatenation.
_tmp_arg := `(?:"/(?:tmp|var/tmp|dev/shm)(?:/[^"]*)?"|os\.TempDir\(\))`

_sink_re := sprintf(`\b(?:os\.(?:Create|WriteFile)|ioutil\.WriteFile)\(\s*(?:(?:path|filepath)\.Join\(\s*)?%s\s*[,)+]`, [_tmp_arg])

findings contains finding if {
	some path in object.keys(input.file_contents)
	endswith(path, ".go")
	not helpers.test_file(path)
	lines := split(input.file_contents[path], "\n")
	not helpers.generated_lines(lines)
	some i, line in lines
	regex.match(`tmp|shm|TempDir`, line)
	regex.match(_sink_re, line)
	regex.match(`\b(os\.(Create|WriteFile)|ioutil\.WriteFile)\(`, helpers.code(line))
	finding := {
		"rule_id": metadata.id,
		"message": "File created at a predictable path in the shared temp directory; use os.CreateTemp or a private directory to avoid symlink attacks",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}
