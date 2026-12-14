package manager

import (
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

func TestFindUniqueModuleSymbol(t *testing.T) {
	const name = "__nf_conntrack_hash_insert"
	errRead := errors.New("read failed")

	entries := []struct {
		desc       string
		reader     io.Reader
		wantModule string
		wantErr    error
	}{
		{
			desc: "single module entry",
			reader: strings.NewReader("ffff800008a10000 T do_sys_openat2\n" +
				"ffff800001234560 t __nf_conntrack_hash_insert\t[nf_conntrack]\n" +
				"ffff800001234890 t nf_conntrack_hash_check_insert\t[nf_conntrack]\n"),
			wantModule: "nf_conntrack",
		},
		{
			desc: "module and module duplicate",
			reader: strings.NewReader("ffff800001234560 t __nf_conntrack_hash_insert\t[nf_conntrack]\n" +
				"ffff800002345670 t __nf_conntrack_hash_insert\t[other_mod]\n"),
		},
		{
			desc: "module and built-in duplicate",
			reader: strings.NewReader("ffff800008a10000 T __nf_conntrack_hash_insert\n" +
				"ffff800001234560 t __nf_conntrack_hash_insert\t[nf_conntrack]\n"),
		},
		{
			desc:   "built-in only",
			reader: strings.NewReader("ffff800008a10000 T __nf_conntrack_hash_insert\n"),
		},
		{
			desc: "absent",
			reader: strings.NewReader("ffff800008a10000 T do_sys_openat2\n" +
				"ffff800001234890 t nf_conntrack_hash_check_insert\t[nf_conntrack]\n"),
		},
		{
			desc: "cold and isra siblings next to a single module entry",
			reader: strings.NewReader("ffff800001234400 t __nf_conntrack_hash_insert.cold\t[nf_conntrack]\n" +
				"ffff800001234560 t __nf_conntrack_hash_insert\t[nf_conntrack]\n" +
				"ffff800001234700 t __nf_conntrack_hash_insert.isra.0\t[nf_conntrack]\n" +
				"ffff800008a10000 t __nf_conntrack_hash_insert.isra.0\n"),
			wantModule: "nf_conntrack",
		},
		{
			desc:       "global T type",
			reader:     strings.NewReader("ffff800001234560 T __nf_conntrack_hash_insert\t[nf_conntrack]\n"),
			wantModule: "nf_conntrack",
		},
		{
			desc: "arm64 mapping symbols",
			reader: strings.NewReader("ffff800001234000 t $x\t[nf_conntrack]\n" +
				"ffff800001234560 t __nf_conntrack_hash_insert\t[nf_conntrack]\n" +
				"ffff800001234800 t $d\t[nf_conntrack]\n" +
				"ffff800001234900 t $x\t[nf_conntrack]\n"),
			wantModule: "nf_conntrack",
		},
		{
			desc:   "non-bracketed fourth field",
			reader: strings.NewReader("ffff800001234560 t __nf_conntrack_hash_insert annotation\n"),
		},
		{
			desc:   "empty module brackets",
			reader: strings.NewReader("ffff800001234560 t __nf_conntrack_hash_insert\t[]\n"),
		},
		{
			desc:    "reader error",
			reader:  iotest.ErrReader(errRead),
			wantErr: errRead,
		},
	}

	for _, entry := range entries {
		t.Run(entry.desc, func(t *testing.T) {
			module, err := findUniqueModuleSymbol(entry.reader, name)
			if !errors.Is(err, entry.wantErr) {
				t.Fatalf("err = %v, want %v", err, entry.wantErr)
			}
			if module != entry.wantModule {
				t.Fatalf("module = %q, want %q", module, entry.wantModule)
			}
		})
	}
}
