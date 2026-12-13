# SPDX-License-Identifier: Apache-2.0
# Detect files created at a predictable path in the shared temp directory.
#
# Upstream gosec reports os.Create, os.WriteFile and ioutil.WriteFile when the
# path is a literal under /tmp, /var/tmp or /usr/tmp, a call to os.TempDir(),
# or a concatenation or path.Join/filepath.Join that starts with one of those.
# os.CreateTemp and ioutil.TempFile are the safe API (they pick an unguessable
# name and open with O_EXCL), so they are never reported, whatever directory
# they are given. Test files and generated files are skipped.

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
_tmp_arg := `(?:"(?:/usr|/var)?/tmp(?:/[^"]*)?"|os\.TempDir\(\))`

_sink_re := sprintf(`\b(?:os\.(?:Create|WriteFile)|ioutil\.WriteFile)\(\s*(?:(?:path|filepath)\.Join\(\s*)?%s\s*[,)+]`, [_tmp_arg])

findings contains finding if {
	some path in object.keys(input.file_contents)
	endswith(path, ".go")
	not helpers.test_file(path)
	lines := split(input.file_contents[path], "\n")
	not helpers.generated_lines(lines)
	some i, line in lines
	regex.match(`tmp|TempDir`, line)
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
