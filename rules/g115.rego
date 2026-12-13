# SPDX-License-Identifier: Apache-2.0
# Detect potential integer overflow from numeric type conversions.
#
# Upstream gosec knows the type of the converted value and its range, and
# reports a conversion to a smaller integer type only when the value can fall
# outside it. Text sees neither, so this rule reports a conversion to int32,
# int16, uint32, uint16 or uint8 unless the code shows why it is safe or
# deliberate:
#   - the value is not an integer: a math function (math.Round, math.Max), an
#     expression with an operand assigned from float64(...) or math.*, or a
#     file mode (Mode(), Perm(), already a uint32);
#   - the bits are reinterpreted, not narrowed: intN(binary.*Endian.UintN(...))
#     or intN(uintN(...)) decoding a sample, or uintN(v) passed straight to
#     PutUintN;
#   - the value is cut on purpose: a shift (v >> 16), a mask (v & 0xff), a
#     remainder (v % n), or the low byte beside shifted ones on the same line;
#   - the value is a variable (optionally plus or minus constants) that the
#     enclosing function parsed with strconv.ParseInt/ParseUint at a bit size
#     that fits, assigned from a masked or shifted expression, or compared
#     against a bound (math.MaxUint16, 65535);
#   - the "conversion" is a slice or array type ([]int16(nil)).
# Test files and generated files are skipped.

package vulnetix.rules.gosec_g115

import data.vulnetix.gosec_helpers as helpers
import rego.v1

metadata := {
	"id": "GOSEC-G115",
	"name": "Potential integer overflow in type conversion",
	"description": "Conversion of a numeric value to a smaller integer type (int32, int16, uint32, uint16, uint8) may silently overflow if the source value exceeds the target type's range. Conversions whose safety is visible in the code are not reported: float results of math functions, file modes, same-width bit reinterpretation for binary encoding, deliberate truncation by shift, mask or remainder, values parsed by strconv at a bit size that fits, and values compared against a bound in the same function.",
	"help_uri": "https://github.com/securego/gosec/blob/master/analyzers/conversion_overflow.go",
	"languages": ["go"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [190],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["go", "gosec", "integer-overflow"],
}

# A conversion to a narrow integer type, with its argument (up to two levels
# of nested parentheses). The type must not follow a word character, a dot, a
# "]" or a "*", so []int16(x), pkg.uint32(x) and *uint8(x) are not matched.
_conv_re := `(?:^|[^\w.\]*])(int32|int16|uint32|uint16|uint8)\(((?:[^()]|\((?:[^()]|\([^()]*\))*\))*)\)`

_bits := {"int16": 16, "int32": 32, "uint8": 8, "uint16": 16, "uint32": 32}

# The argument is not an integer, or is not narrowed.
_excused(_, _, _, _, arg) if regex.match(`^\s*math\.(Round|RoundToEven|Floor|Ceil|Trunc|Max|Min|Abs|Sqrt|Pow|Log\w*|Exp\w*)\(`, arg)

_excused(_, _, _, _, arg) if regex.match(`^\s*float(32|64)\(`, arg)

_excused(_, _, _, t, arg) if {
	t == "uint32"
	regex.match(`\.(Perm|Mode)\(\)`, arg)
}

# Same-width reinterpretation for binary encoding and decoding.
_excused(_, _, _, t, arg) if {
	regex.match(sprintf(`^\s*binary\.(LittleEndian|BigEndian|NativeEndian)\.Uint%d\(`, [_bits[t]]), arg)
}

_excused(_, _, _, t, arg) if {
	startswith(t, "int")
	regex.match(sprintf(`^\s*u%s\(`, [t]), arg)
}

_excused(_, _, c, t, _) if {
	startswith(t, "uint")
	regex.match(sprintf(`PutUint%d\([^,]*,\s*%s\(`, [_bits[t], t]), c)
}

# Deliberate truncation: a shift, a mask or a remainder.
_excused(_, _, _, _, arg) if regex.match(`>>|&\s*(0[xX][0-9a-fA-F]+|0[bB][01]+|\d+)\b|%`, arg)

# The low byte of a value whose other bytes the same line extracts by shift:
# uint8(v >> 16), uint8(v >> 8), uint8(v).
_excused(_, _, c, t, arg) if {
	name := trim_space(arg)
	regex.match(`^\w+$`, name)
	regex.match(sprintf(`\b%s\(%s\s*>>`, [t, name]), c)
}

# A variable plus or minus constants (exp-15+127) whose provenance bounds it.
_excused(lines, i, _, t, arg) if {
	m := regex.find_all_string_submatch_n(`^\s*(\w+)(?:\s*[-+]\s*\d+)+\s*$`, arg, 1)[0]
	_bounded(helpers.func_text(lines, i), m[1], t)
}

# An expression with a float operand is a float: Go does not mix float and
# integer operands, so a float conversion is not an integer overflow.
_excused(lines, i, _, _, arg) if {
	text := helpers.func_text(lines, i)
	some name in regex.find_n(`\b[a-zA-Z_]\w*\b`, arg, -1)
	regex.match(sprintf(`\b%s\s*:?=\s*(float(32|64)\(|math\.)`, [name]), text)
}

# A variable whose provenance in the enclosing function bounds it.
_excused(lines, i, _, t, arg) if {
	name := trim_space(arg)
	regex.match(`^\w+$`, name)
	_bounded(helpers.func_text(lines, i), name, t)
}

# Parsed by strconv at a bit size that fits the target.
_bounded(text, name, t) if {
	some m in regex.find_all_string_submatch_n(sprintf(`\b%s\s*,\s*\w+\s*:?=\s*strconv\.Parse(Int|Uint)\([^;\n]*,\s*(8|16|32)\s*\)`, [name]), text, -1)
	_parse_fits(m[1], to_number(m[2]), t)
}

# Assigned from a masked, shifted or remaindered expression.
_bounded(text, name, _) if {
	regex.match(sprintf(`(?m)\b%s\s*:?=[^\n]*(&\s*(0[xX][0-9a-fA-F]+|\d+)\b|>>|%%)[^\n]*$`, [name]), text)
}

# Compared against a bound: a math limit constant or a number.
_bounded(text, name, _) if {
	regex.match(sprintf(`\b%s\s*(<|>|<=|>=)\s*(math\.(Max|Min)\w+|-?\d+)\b|(math\.(Max|Min)\w+|-?\d+)\s*(<|>|<=|>=)\s*%s\b`, [name, name]), text)
}

_parse_fits("Uint", b, t) if {
	startswith(t, "uint")
	b <= _bits[t]
}

_parse_fits("Int", b, t) if {
	startswith(t, "int")
	b <= _bits[t]
}

_parse_fits("Uint", b, t) if {
	startswith(t, "int")
	b < _bits[t]
}

findings contains finding if {
	some path in object.keys(input.file_contents)
	endswith(path, ".go")
	not helpers.test_file(path)
	lines := split(input.file_contents[path], "\n")
	not helpers.generated_lines(lines)
	some i, line in lines
	regex.match(`\b(int32|int16|uint32|uint16|uint8)\s*\(`, line)
	c := helpers.code(line)
	some m in regex.find_all_string_submatch_n(_conv_re, c, -1)
	regex.match(`^\s*[a-zA-Z]`, m[2])
	not _excused(lines, i, c, m[1], m[2])
	finding := {
		"rule_id": metadata.id,
		"message": "Numeric type conversion to smaller integer type may overflow — add bounds check",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}
