package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

type argument struct {
	Type  string      `json:"type"`
	Value interface{} `json:"value"`
}

type request struct {
	Source     string     `json:"source"`
	Translated string     `json:"translated"`
	Arguments  []argument `json:"arguments"`
}

type response struct {
	Valid  bool   `json:"valid"`
	Error  string `json:"error,omitempty"`
	Source string `json:"sourceOutput,omitempty"`
	Target string `json:"translatedOutput,omitempty"`
}

func main() {
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 4096), 4*1024*1024)
	encoder := json.NewEncoder(os.Stdout)
	for scanner.Scan() {
		var input request
		if err := json.Unmarshal(scanner.Bytes(), &input); err != nil {
			_ = encoder.Encode(response{Error: "invalid request: " + err.Error()})
			continue
		}
		args, err := sampleArgs(input.Arguments)
		if err != nil {
			_ = encoder.Encode(response{Error: err.Error()})
			continue
		}
		sourceOutput := fmt.Sprintf(input.Source, args...)
		targetOutput := fmt.Sprintf(input.Translated, args...)
		if strings.Contains(sourceOutput, "%!") {
			_ = encoder.Encode(response{Error: "source fmt sample contains a formatting failure", Source: sourceOutput})
			continue
		}
		if strings.Contains(targetOutput, "%!") {
			_ = encoder.Encode(response{Error: "translated fmt sample contains a formatting failure", Target: targetOutput})
			continue
		}
		_ = encoder.Encode(response{Valid: true, Source: sourceOutput, Target: targetOutput})
	}
	if err := scanner.Err(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
}

func sampleArgs(values []argument) ([]interface{}, error) {
	args := make([]interface{}, 0, len(values))
	for _, value := range values {
		switch value.Type {
		case "string":
			text, ok := value.Value.(string)
			if !ok {
				return nil, fmt.Errorf("string sample has wrong value type")
			}
			args = append(args, text)
		case "int":
			number, ok := value.Value.(float64)
			if !ok {
				return nil, fmt.Errorf("integer sample has wrong value type")
			}
			args = append(args, int(number))
		case "float":
			number, ok := value.Value.(float64)
			if !ok {
				return nil, fmt.Errorf("float sample has wrong value type")
			}
			args = append(args, number)
		case "bool":
			flag, ok := value.Value.(bool)
			if !ok {
				return nil, fmt.Errorf("boolean sample has wrong value type")
			}
			args = append(args, flag)
		case "pointer":
			var marker int
			args = append(args, &marker)
		default:
			return nil, fmt.Errorf("unsupported sample argument type %q", value.Type)
		}
	}
	return args, nil
}
