package scriptsurface

import "testing"

// A Python script's own pip install -r names its file from the script's directory, and from the
// build root when the script is in a subdirectory: the file binds only when each reads it.
// Anything else (no such file, an absolute or escaping path, a variable, a form other than -r,
// a script that is not Python) withholds as before.
func TestVeto_PythonScriptRequirementsFile(t *testing.T) {
	const reqs = "x==1\n"
	run := func(argv string) string {
		return "import subprocess\nsubprocess.call(" + argv + ")\n"
	}
	const list = `["inst", "install", "-r", "reqs.txt"]`
	tests := []struct {
		name  string
		files map[string]string
		want  bool // withheld
	}{
		{"file beside a root script", map[string]string{"tasks.py": run(list), "reqs.txt": reqs}, false},
		{"spelled-out flag the test spec does not allow", map[string]string{"tasks.py": run(`["inst", "install", "--requirement", "reqs.txt"]`), "reqs.txt": reqs}, true},
		{"shell string", map[string]string{"tasks.py": "import os\nos.system(\"inst install -r reqs.txt\")\n", "reqs.txt": reqs}, false},
		{"python shebang without an extension", map[string]string{"deps": "#!/usr/bin/env python3\n" + run(list), "reqs.txt": reqs}, false},
		{"subdirectory script, file beside it and at the root", map[string]string{"tools/fetch.py": run(list), "tools/reqs.txt": reqs, "reqs.txt": reqs}, false},
		{"file missing", map[string]string{"tasks.py": run(list)}, true},
		{"subdirectory script, file only beside it", map[string]string{"tools/fetch.py": run(list), "tools/reqs.txt": reqs}, true},
		{"subdirectory script, file only at the root", map[string]string{"tools/fetch.py": run(list), "reqs.txt": reqs}, true},
		{"absolute path", map[string]string{"tasks.py": run(`["inst", "install", "-r", "/tmp/reqs.txt"]`), "reqs.txt": reqs}, true},
		{"path escaping the build", map[string]string{"tasks.py": run(`["inst", "install", "-r", "../reqs.txt"]`), "reqs.txt": reqs}, true},
		{"subdirectory path escaping the build", map[string]string{"tools/fetch.py": run(`["inst", "install", "-r", "../reqs.txt"]`), "reqs.txt": reqs}, true},
		{"file the lane does not read", map[string]string{"tasks.py": run(`["inst", "install", "-r", "other.txt"]`), "other.txt": reqs}, true},
		{"variable path", map[string]string{"tasks.py": "import os\nos.system(\"inst install -r $REQS\")\n", "reqs.txt": reqs}, true},
		{"another form is not bound by the script's directory", map[string]string{"tasks.py": run(`["inst", "sync"]`), "inst.toml": "[deps]\n", "inst.lock": "lock\n"}, true},
		{"not a Python script", map[string]string{"tools/setup.js": "require('child_process').execSync('inst install -r reqs.txt')\n", "tools/reqs.txt": reqs}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := writeTree(t, tt.files)
			if got, at := backstopped(root); got != tt.want {
				t.Errorf("withheld = %v (at %q), want %v", got, at, tt.want)
			}
		})
	}
}
