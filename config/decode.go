package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// decode reads the YAML over cfg. A key that is not a setting is an error: ignored, a misspelt one would leave a
// protection off, or a default in force, without a word.
func decode(data []byte, cfg *Config) error {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(cfg); err != nil && !errors.Is(err, io.EOF) {
		return describe(err)
	}
	// Only the first document is read, so settings in a later one would be ignored too. An empty one is harmless.
	for {
		var more any
		switch err := dec.Decode(&more); {
		case errors.Is(err, io.EOF):
			return nil
		case err != nil:
			return err
		case more != nil:
			return errors.New(`the file holds more than one YAML document and only the first would be read: remove the "---"`)
		}
	}
}

var unknownField = regexp.MustCompile(`^(line \d+): field (.*) not found in type .*$`)

// describe words the decoder's errors, one to a line, in the file's terms rather than Go's.
func describe(err error) error {
	var typeErr *yaml.TypeError
	if !errors.As(err, &typeErr) {
		return err
	}
	lines := make([]string, len(typeErr.Errors))
	for i, line := range typeErr.Errors {
		lines[i] = unknownField.ReplaceAllString(line, `$1: unknown key "$2"`)
	}
	return fmt.Errorf("invalid settings:\n  %s", strings.Join(lines, "\n  "))
}
