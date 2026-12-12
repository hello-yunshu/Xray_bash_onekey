package i18n

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

type formatContract struct {
	args     map[int][]string
	percents int
}

// ValidateFormat checks Go fmt directives by argument position, type, and
// formatting shape. Positional reordering is allowed; adding, dropping, or
// changing an argument contract is not. Literal percent escapes must be kept.
func ValidateFormat(source, translated string) error {
	src, err := parseFormat(source)
	if err != nil {
		return fmt.Errorf("source format: %w", err)
	}
	dst, err := parseFormat(translated)
	if err != nil {
		return fmt.Errorf("translated format: %w", err)
	}
	if src.percents != dst.percents {
		return fmt.Errorf("escaped percent count changed: %d to %d", src.percents, dst.percents)
	}
	if !sameContract(src.args, dst.args) {
		return fmt.Errorf("format arguments changed: source %v, translated %v", src.args, dst.args)
	}
	args := sampleArguments(src.args)
	for label, value := range map[string]string{"source": source, "translated": translated} {
		formatted := fmt.Sprintf(value, args...)
		if strings.Contains(formatted, "%!") {
			return fmt.Errorf("%s format produces fmt diagnostic %q", label, formatted)
		}
	}
	return nil
}

func parseFormat(value string) (formatContract, error) {
	contract := formatContract{args: map[int][]string{}}
	next := 1
	for i := 0; i < len(value); {
		if value[i] != '%' {
			i++
			continue
		}
		i++
		if i >= len(value) {
			return contract, fmt.Errorf("trailing %%")
		}
		if value[i] == '%' {
			contract.percents++
			i++
			continue
		}
		argOverride := 0
		if n, end, ok, err := formatIndex(value, i); err != nil {
			return contract, err
		} else if ok {
			argOverride, i = n, end
		}
		flagsStart := i
		for i < len(value) && strings.ContainsRune("+#0- ", rune(value[i])) {
			i++
		}
		flags := value[flagsStart:i]
		width := ""
		if i < len(value) && value[i] == '*' {
			index := next
			if argOverride > 0 {
				index = argOverride
				next = index
				argOverride = 0
			}
			contract.add(index, "int:width")
			next = index + 1
			width = "*"
			i++
		} else {
			start := i
			for i < len(value) && value[i] >= '0' && value[i] <= '9' {
				i++
			}
			width = value[start:i]
		}
		precision := ""
		if i < len(value) && value[i] == '.' {
			i++
			precisionIndex := 0
			if n, end, ok, err := formatIndex(value, i); err != nil {
				return contract, err
			} else if ok && end < len(value) && value[end] == '*' {
				precisionIndex, i = n, end
			}
			if i < len(value) && value[i] == '*' {
				index := next
				if precisionIndex > 0 {
					index = precisionIndex
				}
				contract.add(index, "int:precision")
				next = index + 1
				precision = "*"
				i++
			} else {
				start := i
				for i < len(value) && value[i] >= '0' && value[i] <= '9' {
					i++
				}
				precision = value[start:i]
			}
		}
		if n, end, ok, err := formatIndex(value, i); err != nil {
			return contract, err
		} else if ok {
			argOverride, i = n, end
		}
		if i >= len(value) {
			return contract, fmt.Errorf("missing verb")
		}
		verb := value[i]
		i++
		typeName, ok := formatType(verb)
		if !ok {
			return contract, fmt.Errorf("unsupported fmt verb %%%c", verb)
		}
		index := next
		if argOverride > 0 {
			index = argOverride
		}
		contract.add(index, fmt.Sprintf("%s:verb:%c:flags=%s:width=%s:precision=%s", typeName, verb, flags, width, precision))
		next = index + 1
	}
	for index := range contract.args {
		sort.Strings(contract.args[index])
	}
	return contract, nil
}

func formatIndex(s string, at int) (int, int, bool, error) {
	if at >= len(s) || s[at] != '[' {
		return 0, at, false, nil
	}
	endRel := strings.IndexByte(s[at+1:], ']')
	if endRel < 0 {
		return 0, at, false, fmt.Errorf("unterminated argument index")
	}
	end := at + endRel + 2
	n, err := strconv.Atoi(s[at+1 : end-1])
	if err != nil || n < 1 {
		return 0, at, false, fmt.Errorf("invalid argument index")
	}
	return n, end, true, nil
}

func (c *formatContract) add(index int, shape string) {
	c.args[index] = append(c.args[index], shape)
}

func formatType(verb byte) (string, bool) {
	switch verb {
	case 's', 'q', 'w':
		return "string", true
	case 'd', 'b', 'o', 'O', 'x', 'X', 'c', 'U':
		return "int", true
	case 'e', 'E', 'f', 'F', 'g', 'G':
		return "float", true
	case 't':
		return "bool", true
	case 'p':
		return "pointer", true
	case 'v', 'T':
		return "any", true
	default:
		return "", false
	}
}

func sameContract(a, b map[int][]string) bool {
	if len(a) != len(b) {
		return false
	}
	for index, left := range a {
		right, ok := b[index]
		if !ok || len(left) != len(right) {
			return false
		}
		for i := range left {
			if left[i] != right[i] {
				return false
			}
		}
	}
	return true
}

func sampleArguments(args map[int][]string) []any {
	max := 0
	for index := range args {
		if index > max {
			max = index
		}
	}
	out := make([]any, max)
	for index, shapes := range args {
		kind := ""
		if len(shapes) > 0 {
			kind = strings.SplitN(shapes[0], ":", 2)[0]
		}
		switch kind {
		case "int":
			out[index-1] = 7
		case "float":
			out[index-1] = 1.25
		case "bool":
			out[index-1] = true
		case "pointer":
			out[index-1] = new(int)
		default:
			out[index-1] = "sample"
		}
	}
	return out
}
