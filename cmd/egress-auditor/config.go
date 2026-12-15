package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Options that make no sense in a configuration file: they take no value
// and exit, or they would make files include each other.
var notInConfig = map[string]struct{}{
	"list":       {},
	"version":    {},
	"help":       {},
	"config":     {},
	"config-dir": {},
}

// configLocations extracts the values of -c/--config and -d/--config-dir
// from the command line, in order. It runs before the real parsing, which
// needs the content of those files.
func configLocations(args []string) (files, dirs []string, err error) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		var target *[]string
		var name, value string
		hasValue := false
		switch {
		case a == "-c" || a == "--config":
			target, name = &files, a
		case a == "-d" || a == "--config-dir":
			target, name = &dirs, a
		case strings.HasPrefix(a, "--config="):
			target, name, value, hasValue = &files, "--config", strings.TrimPrefix(a, "--config="), true
		case strings.HasPrefix(a, "--config-dir="):
			target, name, value, hasValue = &dirs, "--config-dir", strings.TrimPrefix(a, "--config-dir="), true
		default:
			continue
		}
		if !hasValue {
			if i+1 >= len(args) {
				return nil, nil, fmt.Errorf("%s requires a value", name)
			}
			i++
			value = args[i]
		}
		if value == "" {
			return nil, nil, fmt.Errorf("%s requires a non-empty value", name)
		}
		*target = append(*target, value)
	}
	return files, dirs, nil
}

// configArgs reads the configuration files, then the *.conf files of the
// configuration directories in lexical order, and returns their content as
// command-line arguments ("--<option>", "<value>").
//
// One option per line: the long option name, whitespace, then the value,
// which runs to the end of the line (no quoting). Blank lines and lines
// starting with # are skipped. known reports whether a long option exists.
func configArgs(files, dirs []string, known func(string) bool) ([]string, error) {
	all := append([]string{}, files...)
	for _, dir := range dirs {
		st, err := os.Stat(dir)
		if err != nil {
			return nil, fmt.Errorf("config directory: %w", err)
		}
		if !st.IsDir() {
			return nil, fmt.Errorf("config directory: %s is not a directory", dir)
		}
		found, err := filepath.Glob(filepath.Join(dir, "*.conf"))
		if err != nil {
			return nil, fmt.Errorf("config directory: %w", err)
		}
		sort.Strings(found)
		all = append(all, found...)
	}

	var args []string
	for _, file := range all {
		data, err := os.ReadFile(file)
		if err != nil {
			return nil, fmt.Errorf("config file: %w", err)
		}
		for i, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			key, value := line, ""
			if sep := strings.IndexAny(line, " \t"); sep >= 0 {
				key, value = line[:sep], strings.TrimSpace(line[sep:])
			}
			if _, refused := notInConfig[key]; refused {
				return nil, fmt.Errorf("%s:%d: option %q is not allowed in a configuration file", file, i+1, key)
			}
			if !known(key) {
				return nil, fmt.Errorf("%s:%d: unknown option %q", file, i+1, key)
			}
			if value == "" {
				return nil, fmt.Errorf("%s:%d: option %q requires a value", file, i+1, key)
			}
			args = append(args, "--"+key, value)
		}
	}
	return args, nil
}
