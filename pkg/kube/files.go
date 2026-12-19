package kube

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const (
	maxFileSize = 20 << 20
	stdinPath   = "-"
	stdinName   = "<stdin>"
)

// LoadFiles reads the RBAC objects, ServiceAccounts and workloads defined in paths: manifest files,
// directories, or "-" for stdin. Namespaced objects without a namespace get defaultNamespace.
func LoadFiles(paths []string, stdin io.Reader, defaultNamespace string) (*Snapshot, error) {
	workingDir, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	l := &loader{
		collector:        collector{snap: &Snapshot{Offline: true, Sources: map[ObjectRef]Source{}}},
		workingDir:       workingDir,
		defaultNamespace: defaultNamespace,
		read:             map[string]bool{},
	}
	for _, path := range paths {
		if path == stdinPath {
			err = l.loadStdin(stdin)
		} else {
			err = l.loadPath(path)
		}
		if err != nil {
			return nil, err
		}
	}
	if l.recognised == 0 {
		return nil, fmt.Errorf("no RBAC or workload objects found in %s", strings.Join(paths, ", "))
	}
	l.snap.Warnings = l.warnings()
	l.finish()
	return l.snap, nil
}

type loader struct {
	collector
	workingDir       string
	defaultNamespace string
	read             map[string]bool // inputs already read: overlapping paths must not double the objects

	recognised   int      // objects of a kind the audit reads
	unnamespaced int      // namespaced ones without a namespace
	symlinks     []string // found in directories and not followed
}

func (l *loader) warnings() []string {
	var warnings []string
	if l.unnamespaced > 0 {
		namespace, hint := l.defaultNamespace, ""
		if namespace == "" {
			namespace, hint = metav1.NamespaceDefault, " (set -n to choose)"
		}
		warnings = append(warnings, fmt.Sprintf("%s no metadata.namespace: assumed %q%s",
			count(l.unnamespaced, "namespaced object has", "namespaced objects have"), namespace, hint))
	}
	if len(l.symlinks) > 0 {
		warnings = append(warnings, fmt.Sprintf("%s not followed (first: %s)",
			count(len(l.symlinks), "symbolic link was", "symbolic links were"), l.symlinks[0]))
	}
	return warnings
}

func count(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

func (l *loader) loadStdin(stdin io.Reader) error {
	if l.read[stdinName] {
		return errors.New(`stdin ("-") can be read only once`)
	}
	l.read[stdinName] = true
	return l.loadFile(stdinName, false, stdin)
}

// loadPath loads a path the user named. If it is a symbolic link, its target is what they asked for.
func (l *loader) loadPath(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if info.IsDir() {
		return l.loadDir(path)
	}
	return l.openFile(path, func() (*os.File, error) { return os.Open(path) })
}

// loadDir loads the manifests below dir. os.Root keeps every open inside dir, even if a link appears during the walk.
func (l *loader) loadDir(dir string) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	return fs.WalkDir(root.FS(), ".", func(name string, entry fs.DirEntry, err error) error {
		path := filepath.Join(dir, filepath.FromSlash(name))
		switch {
		case err != nil:
			return fmt.Errorf("%s: %w", path, err)
		case entry.IsDir():
			if name != "." && strings.HasPrefix(entry.Name(), ".") {
				return fs.SkipDir
			}
			return nil
		case entry.Type()&fs.ModeSymlink != 0:
			if link := l.displayName(path); !slices.Contains(l.symlinks, link) {
				l.symlinks = append(l.symlinks, link)
			}
			return nil
		case !entry.Type().IsRegular() || !slices.Contains([]string{".yaml", ".yml", ".json"}, filepath.Ext(name)):
			return nil
		}
		return l.openFile(path, func() (*os.File, error) { return root.Open(filepath.FromSlash(name)) })
	})
}

func (l *loader) openFile(path string, open func() (*os.File, error)) error {
	name := l.displayName(path)
	if l.read[name] {
		return nil
	}
	l.read[name] = true
	f, err := open()
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	defer f.Close()
	return l.loadFile(name, filepath.Ext(path) == ".json", f)
}

// displayName is the Source.File of a path.
func (l *loader) displayName(path string) string {
	if !filepath.IsAbs(path) {
		path = filepath.Join(l.workingDir, path)
	}
	path = filepath.Clean(path)
	if rel, err := filepath.Rel(l.workingDir, path); err == nil && filepath.IsLocal(rel) {
		path = rel
	}
	return filepath.ToSlash(path)
}

func (l *loader) loadFile(name string, isJSON bool, r io.Reader) error {
	data, err := readText(r)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	docs, toJSON := splitDocuments(data), yamlToJSON
	if isJSON {
		docs, toJSON = jsonDocument(data), checkJSON
	}
	for _, doc := range docs {
		raw, err := toJSON(doc)
		if err != nil {
			hint := ""
			if bytes.Contains(data, []byte("{{")) {
				hint = helmHint
			}
			return fmt.Errorf("%s:%d: %w%s", name, doc.line, err, hint)
		}
		if err := l.loadObject(raw, metav1.TypeMeta{}, Source{File: name, Line: doc.line}); err != nil {
			return fmt.Errorf("%s:%d: %w", name, doc.line, err)
		}
	}
	return nil
}
