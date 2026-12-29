// Generate public interoperability fixtures with Go's independent sumdb code.
// No private key is emitted in fixture mode. Keygen mode is for ephemeral
// qualification servers and writes a fresh private key directly to a file.
package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

type checkpoint struct {
	Size uint64 `json:"size"`
	Root string `json:"root"`
	Note string `json:"note"`
}

type inclusion struct {
	Size  uint64   `json:"size"`
	Index uint64   `json:"index"`
	Entry string   `json:"entry"`
	Path  []string `json:"path"`
}

type consistency struct {
	Old  uint64   `json:"old"`
	New  uint64   `json:"new"`
	Path []string `json:"path"`
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func encode(hashes []tlog.Hash) []string {
	result := make([]string, 0, len(hashes))
	for _, h := range hashes {
		result = append(result, hex.EncodeToString(h[:]))
	}
	return result
}

// fixtures accumulates every published value while the tree is replayed.
type fixtures struct {
	origin        string
	signer        note.Signer
	otherSigner   note.Signer
	stored        []tlog.Hash
	entries       [][]byte
	leaves        []string
	checkpoints   []checkpoint
	inclusions    []inclusion
	consistencies []consistency
	tiles         map[string]string
	conflicting   map[uint64]string
	untrusted     map[uint64]string
}

func (f *fixtures) ReadHashes(indices []int64) ([]tlog.Hash, error) {
	result := make([]tlog.Hash, 0, len(indices))
	for _, index := range indices {
		if index < 0 || index >= int64(len(f.stored)) {
			return nil, fmt.Errorf("invalid fixture hash index")
		}
		result = append(result, f.stored[index])
	}
	return result, nil
}

func (f *fixtures) appendLeaves(count int, publicEntry []byte) {
	for index := 0; index < count; index++ {
		entry := []byte(fmt.Sprintf("leaf-%04d", index))
		if index == 0 {
			entry = publicEntry
		}
		f.entries = append(f.entries, entry)
		f.leaves = append(f.leaves, base64.StdEncoding.EncodeToString(entry))
		hashes, err := tlog.StoredHashes(int64(index), entry, f)
		must(err)
		f.stored = append(f.stored, hashes...)
	}
}

func (f *fixtures) sign(size int64, root []byte, signer note.Signer) string {
	text := fmt.Sprintf("%s\n%d\n%s\n", f.origin, size, base64.StdEncoding.EncodeToString(root))
	signed, err := note.Sign(&note.Note{Text: text}, signer)
	must(err)
	return string(signed)
}

func (f *fixtures) addCheckpoint(size int64, root tlog.Hash) {
	signed := f.sign(size, root[:], f.signer)
	f.checkpoints = append(f.checkpoints, checkpoint{uint64(size), hex.EncodeToString(root[:]), signed})
	f.untrusted[uint64(size)] = f.sign(size, root[:], f.otherSigner)
	if size > 0 {
		forkRoot := sha256.Sum256([]byte(fmt.Sprintf("conflict-%d", size)))
		f.conflicting[uint64(size)] = f.sign(size, forkRoot[:], f.signer)
	}
}

// distinct keeps the first occurrence of each value from 0 to max.
func distinct(values []int64, max int64) []int64 {
	seen := make(map[int64]bool)
	var kept []int64
	for _, value := range values {
		if value < 0 || value > max || seen[value] {
			continue
		}
		seen[value] = true
		kept = append(kept, value)
	}
	return kept
}

func (f *fixtures) addInclusions(size int64, root tlog.Hash) {
	for _, index := range distinct([]int64{0, 1, size / 2, size - 1, 254, 255, 256}, size-1) {
		path, err := tlog.ProveRecord(size, index, f)
		must(err)
		must(tlog.CheckRecord(path, size, root, index, tlog.RecordHash(f.entries[index])))
		f.inclusions = append(f.inclusions, inclusion{uint64(size), uint64(index), f.leaves[index], encode(path)})
	}
}

func (f *fixtures) addConsistencies(size int64, root tlog.Hash) {
	for _, old := range distinct([]int64{0, 1, 2, size / 2, size - 1, size, 255, 256}, size) {
		path := tlog.TreeProof{}
		if old > 0 {
			var err error
			path, err = tlog.ProveTree(size, old, f)
			must(err)
			oldRoot, err := tlog.TreeHash(old, f)
			must(err)
			must(tlog.CheckTree(path, size, root, old, oldRoot))
		}
		f.consistencies = append(f.consistencies, consistency{uint64(old), uint64(size), encode(path)})
	}
}

func (f *fixtures) addTiles(size int64) {
	for level := 0; size>>(8*level) > 0; level++ {
		nodes := size >> (8 * level)
		for index := int64(0); index*256 < nodes; index++ {
			f.addTile(tlog.Tile{H: 8, L: level, N: index, W: int(min(nodes-index*256, 256))})
		}
	}
}

func (f *fixtures) addTile(tile tlog.Tile) {
	data, err := tlog.ReadTileData(tile, f)
	must(err)
	// C2SP fixes height eight and therefore omits that path element.
	path := strings.Replace(tile.Path(), "tile/8/", "tile/", 1)
	encoded := hex.EncodeToString(data)
	if previous, ok := f.tiles[path]; ok && previous != encoded {
		panic("reference library changed an immutable tile")
	}
	f.tiles[path] = encoded
}

// roots returns the independently calculated root of every prefix used by a proof.
func (f *fixtures) roots() map[uint64]string {
	roots := make(map[uint64]string)
	for size := int64(0); size <= int64(len(f.leaves)); size++ {
		root, err := tlog.TreeHash(size, f)
		must(err)
		roots[uint64(size)] = hex.EncodeToString(root[:])
	}
	return roots
}

func writeKeys(prefix, origin string) {
	private, public, err := note.GenerateKey(rand.Reader, origin)
	must(err)
	for suffix, contents := range map[string]string{".private": private, ".public": public} {
		file, err := os.OpenFile(prefix+suffix, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		must(err)
		_, err = file.WriteString(contents + "\n")
		must(err)
		must(file.Close())
	}
}

// fixtureSigner is deliberately reproducible public test material, never used by a service.
func fixtureSigner(seed byte, origin string) (note.Signer, string) {
	private, public, err := note.GenerateKey(bytes.NewReader(bytes.Repeat([]byte{seed}, 32)), origin)
	must(err)
	signer, err := note.NewSigner(private)
	must(err)
	return signer, public
}

func writeFixtures(output, origin string) {
	signer, public := fixtureSigner(0x71, origin)
	otherSigner, _ := fixtureSigner(0x72, origin)
	causalRoot := bytes.Repeat([]byte{0x11}, 32)
	opening := bytes.Repeat([]byte{0x22}, 32)
	preimage := append([]byte("attest-causal-root/v1\x00"), opening...)
	preimage = append(preimage, causalRoot...)
	commitment := sha256.Sum256(preimage)
	publicEntry := append([]byte("attest-causal-root/v1\n"), commitment[:]...)

	f := &fixtures{
		origin: origin, signer: signer, otherSigner: otherSigner,
		tiles: make(map[string]string), conflicting: make(map[uint64]string), untrusted: make(map[uint64]string),
	}
	f.appendLeaves(513, publicEntry)
	for _, size := range []int64{0, 1, 2, 3, 4, 5, 7, 8, 9, 16, 17, 31, 32, 33, 255, 256, 257, 511, 512, 513} {
		root, err := tlog.TreeHash(size, f)
		must(err)
		f.addCheckpoint(size, root)
		if size > 0 {
			f.addInclusions(size, root)
			f.addConsistencies(size, root)
			f.addTiles(size)
		}
	}
	data := map[string]any{
		"format":    "attest-publication-test/v1",
		"generator": "golang.org/x/mod/sumdb/{note,tlog}@v0.42.0",
		"config":    map[string]string{"format": "attest-log/v1", "origin": origin, "verifier_key": public},
		"leaves":    f.leaves, "roots": f.roots(), "checkpoints": f.checkpoints,
		"inclusion": f.inclusions, "consistency": f.consistencies, "tiles": f.tiles,
		"opening":     map[string]string{"causal_root": hex.EncodeToString(causalRoot), "nonce": hex.EncodeToString(opening), "entry": hex.EncodeToString(publicEntry)},
		"conflicting": f.conflicting, "untrusted": f.untrusted,
	}
	encoded, err := json.MarshalIndent(data, "", "  ")
	must(err)
	must(os.WriteFile(output, append(encoded, '\n'), 0644))
}

func main() {
	output := flag.String("output", "", "Fixture output, or key filename prefix in keygen mode")
	keygen := flag.Bool("keygen", false, "Generate fresh temporary log keys instead of fixtures")
	origin := flag.String("origin", "fixture.test/log", "Checkpoint origin")
	flag.Parse()
	if *output == "" {
		panic("-output is required")
	}
	if *keygen {
		writeKeys(*output, *origin)
		return
	}
	writeFixtures(*output, *origin)
}
