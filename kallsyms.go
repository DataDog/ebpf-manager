package manager

import (
	"bufio"
	"io"
	"os"
	"strings"
)

// findModuleOfSymbol runs findUniqueModuleSymbol on the file symFile.
func findModuleOfSymbol(name, symFile string) (string, error) {
	f, err := os.Open(symFile)
	if err != nil {
		return "", err
	}
	defer f.Close()

	return findUniqueModuleSymbol(f, name)
}

// findUniqueModuleSymbol returns the module of name if r, in /proc/kallsyms format, lists exactly one symbol called
// name, of any type, and that symbol belongs to a module. Otherwise it returns an empty module.
func findUniqueModuleSymbol(r io.Reader, name string) (string, error) {
	var module string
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
			return "", nil
		}
		// a module symbol has a [module] fourth field
		if len(fields) >= 4 && strings.HasPrefix(fields[3], "[") && strings.HasSuffix(fields[3], "]") {
			module = fields[3][1 : len(fields[3])-1]
		}
	}
	if err := scanner.Err(); err != nil {
		return "", err
	}
	return module, nil
}
