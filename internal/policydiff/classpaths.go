package policydiff

import (
	"sort"
	"strings"

	"github.com/bulkhead-labs/merge-checkers/internal/checks/pathrule"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
)

// isPathPrefixOrEqual reports whether prefix is path or an ancestor of path on
// a segment boundary, without allocating "prefix/".
func isPathPrefixOrEqual(prefix, path string) bool {
	if prefix == "" || path == "" {
		return prefix == path
	}
	if len(path) < len(prefix) || !strings.HasPrefix(path, prefix) {
		return false
	}
	return len(path) == len(prefix) || path[len(prefix)] == '/'
}

// matchPathPrefix mirrors pathrule's symmetric matching: a path is protected
// by a prefix when the path and prefix are equal or one is an ancestor of the
// other. changeclass uses pathrule, so class-path comparisons must too.
func matchPathPrefix(path, prefix string) bool {
	if path == "" || prefix == "" {
		return false
	}
	return isPathPrefixOrEqual(prefix, path) || isPathPrefixOrEqual(path, prefix)
}

// classPathsValid mirrors changeclass's validation: any class_paths entry the
// path matcher rejects makes changeclass return privileged for every PR.
func classPathsValid(p engine.Policy) bool {
	for _, class := range []engine.ChangeClass{engine.ClassSensitive, engine.ClassPrivileged} {
		for _, prefix := range p.ClassPaths[class] {
			if err := pathrule.ValidateProtectedPrefix(prefix); err != nil {
				return false
			}
		}
	}
	return true
}

// effectiveClassPath returns the class a path gets under p. Per #197 H4,
// privileged always wins over sensitive regardless of prefix depth: with
// `src` privileged and `src/docs` sensitive, `src/docs/a.md` is privileged. A
// stored policy whose class_paths the matcher rejects is privileged for every
// PR, as changeclass does.
func effectiveClassPath(p engine.Policy, path string) engine.ChangeClass {
	if !classPathsValid(p) {
		return engine.ClassPrivileged
	}
	for _, prefix := range p.ClassPaths[engine.ClassPrivileged] {
		if matchPathPrefix(path, prefix) {
			return engine.ClassPrivileged
		}
	}
	for _, prefix := range p.ClassPaths[engine.ClassSensitive] {
		if matchPathPrefix(path, prefix) {
			return engine.ClassSensitive
		}
	}
	return engine.ClassOrdinary
}

// classPathNode is one path-segment node in the shared trie of both policies'
// class_paths. Storing only the segment edge (not the full path) and a single
// child inline, allocating a children map only at branches, keeps memory O(1)
// per input segment instead of the sum of path depths.
type classPathNode struct {
	parent   int
	childSeg string
	childIdx int
	children map[string]int
	baseSens bool
	basePriv bool
	nextSens bool
	nextPriv bool
}

type classPathTrie struct {
	nodes      []classPathNode
	prefixNode map[string]int
}

func (t *classPathTrie) child(idx int, seg string) int {
	n := &t.nodes[idx]
	if n.children != nil {
		if c, ok := n.children[seg]; ok {
			return c
		}
		c := len(t.nodes)
		t.nodes = append(t.nodes, classPathNode{parent: idx, childIdx: -1})
		t.nodes[idx].children[seg] = c
		return c
	}
	if n.childIdx >= 0 {
		if n.childSeg == seg {
			return n.childIdx
		}
		existingSeg, existingIdx := n.childSeg, n.childIdx
		c := len(t.nodes)
		t.nodes = append(t.nodes, classPathNode{parent: idx, childIdx: -1})
		t.nodes[idx].children = map[string]int{existingSeg: existingIdx, seg: c}
		t.nodes[idx].childSeg = ""
		return c
	}
	c := len(t.nodes)
	t.nodes = append(t.nodes, classPathNode{parent: idx, childIdx: -1})
	t.nodes[idx].childSeg = seg
	t.nodes[idx].childIdx = c
	return c
}

func buildClassPathTrie(base, next engine.Policy) *classPathTrie {
	t := &classPathTrie{
		nodes:      []classPathNode{{parent: -1, childIdx: -1}},
		prefixNode: map[string]int{},
	}
	add := func(paths []string, mark func(*classPathNode)) {
		for _, prefix := range paths {
			idx := 0
			for _, seg := range strings.Split(prefix, "/") {
				idx = t.child(idx, seg)
			}
			mark(&t.nodes[idx])
			t.prefixNode[prefix] = idx
		}
	}
	add(base.ClassPaths[engine.ClassSensitive], func(n *classPathNode) { n.baseSens = true })
	add(base.ClassPaths[engine.ClassPrivileged], func(n *classPathNode) { n.basePriv = true })
	add(next.ClassPaths[engine.ClassSensitive], func(n *classPathNode) { n.nextSens = true })
	add(next.ClassPaths[engine.ClassPrivileged], func(n *classPathNode) { n.nextPriv = true })
	return t
}

func listedClassPaths(p engine.Policy) map[string]bool {
	out := map[string]bool{}
	for _, class := range []engine.ChangeClass{engine.ClassSensitive, engine.ClassPrivileged} {
		for _, prefix := range p.ClassPaths[class] {
			out[prefix] = true
		}
	}
	return out
}

// classPathAnalysis computes each trie node's effective class under base and
// next, and the class of a generic descendant of each node. Every non-empty
// path is either a trie node or a non-node path whose deepest trie ancestor
// determines which listed prefixes are its ancestors; it cannot have listed
// descendants. The two class arrays therefore cover every class transition
// any PR path can have.
type classPathAnalysis struct {
	trie                     *classPathTrie
	nodeBase, nodeNext       []engine.ChangeClass
	genericBase, genericNext []engine.ChangeClass
}

func analyzeClassPaths(base, next engine.Policy) classPathAnalysis {
	t := buildClassPathTrie(base, next)
	n := len(t.nodes)
	localBaseSens := make([]bool, n)
	localBasePriv := make([]bool, n)
	localNextSens := make([]bool, n)
	localNextPriv := make([]bool, n)
	for i, node := range t.nodes {
		localBaseSens[i] = node.baseSens
		localBasePriv[i] = node.basePriv
		localNextSens[i] = node.nextSens
		localNextPriv[i] = node.nextPriv
	}

	// Subtree aggregates: listed prefixes at or below a node.
	subBaseSens := append([]bool(nil), localBaseSens...)
	subBasePriv := append([]bool(nil), localBasePriv...)
	subNextSens := append([]bool(nil), localNextSens...)
	subNextPriv := append([]bool(nil), localNextPriv...)
	for i := n - 1; i > 0; i-- {
		p := t.nodes[i].parent
		subBaseSens[p] = subBaseSens[p] || subBaseSens[i]
		subBasePriv[p] = subBasePriv[p] || subBasePriv[i]
		subNextSens[p] = subNextSens[p] || subNextSens[i]
		subNextPriv[p] = subNextPriv[p] || subNextPriv[i]
	}

	// Ancestor aggregates: listed prefixes at or above a node.
	ancBaseSens := make([]bool, n)
	ancBasePriv := make([]bool, n)
	ancNextSens := make([]bool, n)
	ancNextPriv := make([]bool, n)
	for i := 0; i < n; i++ {
		if i == 0 {
			ancBaseSens[i] = localBaseSens[i]
			ancBasePriv[i] = localBasePriv[i]
			ancNextSens[i] = localNextSens[i]
			ancNextPriv[i] = localNextPriv[i]
			continue
		}
		p := t.nodes[i].parent
		ancBaseSens[i] = ancBaseSens[p] || localBaseSens[i]
		ancBasePriv[i] = ancBasePriv[p] || localBasePriv[i]
		ancNextSens[i] = ancNextSens[p] || localNextSens[i]
		ancNextPriv[i] = ancNextPriv[p] || localNextPriv[i]
	}

	invalidBase, invalidNext := !classPathsValid(base), !classPathsValid(next)
	classFor := func(invalid, priv, sens bool) engine.ChangeClass {
		if invalid {
			return engine.ClassPrivileged
		}
		if priv {
			return engine.ClassPrivileged
		}
		if sens {
			return engine.ClassSensitive
		}
		return engine.ClassOrdinary
	}
	a := classPathAnalysis{
		trie:     t,
		nodeBase: make([]engine.ChangeClass, n), nodeNext: make([]engine.ChangeClass, n),
		genericBase: make([]engine.ChangeClass, n), genericNext: make([]engine.ChangeClass, n),
	}
	for i := 0; i < n; i++ {
		a.genericBase[i] = classFor(invalidBase, ancBasePriv[i], ancBaseSens[i])
		a.genericNext[i] = classFor(invalidNext, ancNextPriv[i], ancNextSens[i])
		a.nodeBase[i] = classFor(invalidBase,
			ancBasePriv[i] || subBasePriv[i], ancBaseSens[i] || subBaseSens[i])
		a.nodeNext[i] = classFor(invalidNext,
			ancNextPriv[i] || subNextPriv[i], ancNextSens[i] || subNextSens[i])
	}
	return a
}

func (a classPathAnalysis) prefixClasses(prefix string) (engine.ChangeClass, engine.ChangeClass) {
	if idx, ok := a.trie.prefixNode[prefix]; ok {
		return a.nodeBase[idx], a.nodeNext[idx]
	}
	return engine.ClassOrdinary, engine.ClassOrdinary
}

func closeClassPairs(seen map[classPair]bool) []classPair {
	// A PR may touch several files, and changeclass takes the highest class of
	// all changed paths. Close the transition set under component-wise max.
	changed := true
	for changed {
		changed = false
		pairs := make([]classPair, 0, len(seen))
		for p := range seen {
			pairs = append(pairs, p)
		}
		for _, p := range pairs {
			for _, q := range pairs {
				maxed := classPair{c0: maxClass(p.c0, q.c0), c1: maxClass(p.c1, q.c1)}
				if !seen[maxed] {
					seen[maxed] = true
					changed = true
				}
			}
		}
	}
	out := make([]classPair, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].c0 != out[j].c0 {
			return classRank(out[i].c0) < classRank(out[j].c0)
		}
		return classRank(out[i].c1) < classRank(out[j].c1)
	})
	return out
}

func (a classPathAnalysis) transitions() []classPair {
	seen := map[classPair]bool{{c0: engine.ClassOrdinary, c1: engine.ClassOrdinary}: true}
	for i := 1; i < len(a.trie.nodes); i++ {
		seen[classPair{c0: a.nodeBase[i], c1: a.nodeNext[i]}] = true
	}
	// The root's generic descendant is an unlisted fresh path.
	for i := 0; i < len(a.trie.nodes); i++ {
		seen[classPair{c0: a.genericBase[i], c1: a.genericNext[i]}] = true
	}
	return closeClassPairs(seen)
}
