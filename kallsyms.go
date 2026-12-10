package manager

import (
	"bufio"
	"io"
	"strings"
)

// findUniqueModuleSymbol reports the module of name if r, in /proc/kallsyms format,
// lists exactly one symbol called name, of any type, and that symbol belongs to a module.
func findUniqueModuleSymbol(r io.Reader, name string) (module string, ok bool, err error) {
	var count int
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.Contains(line, name) {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[2] != name {
			continue
		}
		count++
		if count >= 2 {
			return "", false, nil
		}
		if len(fields) >= 4 {
			module = strings.TrimSuffix(strings.TrimPrefix(fields[3], "["), "]")
		}
	}
	if err := scanner.Err(); err != nil {
		return "", false, err
	}
	return module, module != "", nil
}
