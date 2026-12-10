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
		// a module symbol has a [module] fourth field
		if len(fields) >= 4 && len(fields[3]) > 2 && strings.HasPrefix(fields[3], "[") && strings.HasSuffix(fields[3], "]") {
			module = fields[3][1 : len(fields[3])-1]
		}
	}
	if err := scanner.Err(); err != nil {
		return "", false, err
	}
	return module, module != "", nil
}
