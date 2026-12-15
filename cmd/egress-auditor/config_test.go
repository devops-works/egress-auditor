package main

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func known(name string) bool {
	switch name {
	case "input", "output", "inopt", "outopt", "rename", "list", "version", "config", "config-dir":
		return true
	}
	return false
}

func write(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestConfigLocations(t *testing.T) {
	files, dirs, err := configLocations([]string{
		"-i", "ebpf", "-c", "/a", "--config=/b", "--config-dir", "/d1", "-d", "/d2", "--config-dir=/d3",
		"-I", "ebpf:ignore-cmdline:-c", "--", "-c", "/ignored",
	})
	if err != nil {
		t.Fatal(err)
	}
	// "-I ebpf:ignore-cmdline:-c" is a value, not an exact "-c": not picked.
	if want := []string{"/a", "/b"}; !reflect.DeepEqual(files, want) {
		t.Errorf("files = %v, want %v", files, want)
	}
	if want := []string{"/d1", "/d2", "/d3"}; !reflect.DeepEqual(dirs, want) {
		t.Errorf("dirs = %v, want %v", dirs, want)
	}
	if _, _, err := configLocations([]string{"-i", "ebpf", "--config-dir"}); err == nil {
		t.Error("a trailing --config-dir without value must be refused")
	}
}

func TestConfigArgs(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "50-rules.conf", "inopt ebpf:ignore-cidr:2001:db8::/32\n"+
		"inopt\tebpf:ignore-cmdline:/usr/bin/dockerd *\n")
	write(t, dir, "10-main.conf", `
# main
input ebpf
  output   logfmt
outopt logfmt:file:/var/log/egress-auditor.log
`)
	write(t, dir, "README", "bogus line\n")
	single := write(t, t.TempDir(), "extra", "rename kworker\n")

	got, err := configArgs([]string{single}, []string{dir}, known)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"--rename", "kworker",
		"--input", "ebpf",
		"--output", "logfmt",
		"--outopt", "logfmt:file:/var/log/egress-auditor.log",
		"--inopt", "ebpf:ignore-cidr:2001:db8::/32",
		"--inopt", "ebpf:ignore-cmdline:/usr/bin/dockerd *",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}

	if got, err := configArgs(nil, []string{t.TempDir()}, known); err != nil || len(got) != 0 {
		t.Errorf("empty directory: got %v, %v", got, err)
	}
}

func TestConfigArgsErrors(t *testing.T) {
	cases := []struct{ name, content, wantInErr string }{
		{"unknown option", "input ebpf\nbogus x\n", "bad.conf:2: unknown option"},
		{"no value", "# c\n\ninput\n", "bad.conf:3"},
		{"list refused", "list\n", `"list" is not allowed`},
		{"nested config refused", "config-dir /etc\n", `"config-dir" is not allowed`},
		{"flag syntax refused", "--input ebpf\n", "unknown option"},
	}
	for _, c := range cases {
		dir := t.TempDir()
		write(t, dir, "bad.conf", c.content)
		_, err := configArgs(nil, []string{dir}, known)
		if err == nil || !strings.Contains(err.Error(), c.wantInErr) {
			t.Errorf("%s: error %v does not mention %q", c.name, err, c.wantInErr)
		}
	}
	if _, err := configArgs(nil, []string{filepath.Join(t.TempDir(), "missing")}, known); err == nil {
		t.Error("a missing directory must be refused")
	}
	if _, err := configArgs([]string{filepath.Join(t.TempDir(), "missing")}, nil, known); err == nil {
		t.Error("a missing file must be refused")
	}
	file := write(t, t.TempDir(), "f", "")
	if _, err := configArgs(nil, []string{file}, known); err == nil {
		t.Error("a file given as directory must be refused")
	}
}
