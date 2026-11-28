//go:build ignore

// Command generate-unicode15-stream-safe-table writes the TypeScript table of
// the non-starter counts that canonical text uses to reject long runs of
// non-starters.
//
// Go encodes and decodes canonical text with golang.org/x/text NFC and rejects
// text where that NFC inserts U+034F (internal/canonical nfc.go). x/text
// inserts U+034F when a run of more than 30 non-starters builds up, counting
// for each code point the leading and trailing non-starters of its
// compatibility decomposition, where a non-starter is a code point with a
// non-zero canonical combining class or one that combines with the code
// point before it (Hangul Jamo V and T, and vowel signs such as U+0BBE). The
// counts are not exported, so this command measures them by normalizing
// every code point after and before U+0301 runs, checks the measured counts
// against x/text on generated text, and writes them for TypeScript
// (packages/protocol-types src/text.ts) to apply the same rule.
//
// Run from the repository root with the toolchain go.mod selects:
//
//	go run scripts/generate-unicode15-stream-safe-table.go [-check]
package main

import (
	"bytes"
	"crypto/sha256"
	"flag"
	"fmt"
	"math/rand/v2"
	"os"
	"strings"

	"golang.org/x/text/unicode/norm"
)

const (
	output         = "packages/protocol-types/src/unicode15-stream-safe-table.ts"
	maxNonStarters = 30
	hangulFirst    = 0xac00
	hangulLast     = 0xd7a3
)

// counts holds the leading and trailing non-starter counts of a code point.
type counts struct{ lead, trail int }

func (c counts) value() int { return c.lead<<2 | c.trail }

func inserts(text string) bool {
	return strings.Contains(norm.NFC.String(text), norm.GraphemeJoiner)
}

// measure returns how many non-starters x/text counts before the first
// starter (lead) and after the last starter (trail) of character.
func measure(character rune) counts {
	var result counts
	for count := 1; count <= 3; count++ {
		marks := strings.Repeat("\u0301", maxNonStarters+1-count)
		if inserts(string(character) + marks) {
			result.trail = count
		}
		if inserts(marks + string(character)) {
			result.lead = count
		}
	}
	return result
}

func hangulCounts(character rune) counts {
	if (character-hangulFirst)%28 == 0 {
		return counts{trail: 1}
	}
	return counts{trail: 2}
}

// overflows applies the x/text stream-safe rule with the measured counts.
func overflows(text []rune, table map[rune]counts) bool {
	run := 0
	for _, character := range text {
		c := table[character]
		if run += c.lead; run > maxNonStarters {
			return true
		}
		if c.lead == 0 {
			run = c.trail
		}
	}
	return false
}

func main() {
	check := flag.Bool("check", false, "fail if the committed table differs")
	flag.Parse()
	if norm.Version != "15.0.0" {
		fmt.Fprintf(os.Stderr, "x/text norm tables are Unicode %s; canonical text is pinned to 15.0.0\n", norm.Version)
		os.Exit(1)
	}

	table := map[rune]counts{}
	var interesting []rune
	for character := rune(0); character <= 0x10ffff; character++ {
		if character >= 0xd800 && character <= 0xdfff || character == 0x034f {
			continue
		}
		c := measure(character)
		// TypeScript packs each count into two bits.
		if marks := strings.Repeat("\u0301", maxNonStarters-3); inserts(string(character)+marks) || inserts(marks+string(character)) {
			fmt.Fprintf(os.Stderr, "%U: counts more than 3 non-starters\n", character)
			os.Exit(1)
		}
		if c.lead > 0 && c.lead != c.trail {
			fmt.Fprintf(os.Stderr, "%U: lead %d differs from trail %d\n", character, c.lead, c.trail)
			os.Exit(1)
		}
		if character >= hangulFirst && character <= hangulLast {
			if c != hangulCounts(character) {
				fmt.Fprintf(os.Stderr, "%U: Hangul counts %+v differ from the syllable structure\n", character, c)
				os.Exit(1)
			}
		}
		if c != (counts{}) {
			table[character] = c
			if len(interesting) < 4096 || character%7 == 0 {
				interesting = append(interesting, character)
			}
		}
	}

	// The rule must agree with x/text on mixed runs, not only on the U+0301
	// runs used to measure it.
	random := rand.New(rand.NewPCG(15, 30))
	starters := []rune{'a', 0xe1, 0xac00, 0xac01, 0x0b95, 0x05d0, 0x10041, 0xe000, 0x0897, 0x105d2}
	for iteration := 0; iteration < 200_000; iteration++ {
		text := []rune{starters[random.IntN(len(starters))]}
		for length := 20 + random.IntN(20); len(text) < length; {
			if random.IntN(16) == 0 {
				text = append(text, starters[random.IntN(len(starters))])
			} else {
				text = append(text, interesting[random.IntN(len(interesting))])
			}
		}
		if got, want := overflows(text, table), inserts(string(text)); got != want {
			fmt.Fprintf(os.Stderr, "%+q: measured counts give overflow %v, x/text %v\n", string(text), got, want)
			os.Exit(1)
		}
	}

	var ranges [][3]int
	for character := rune(0); character <= 0x10ffff; character++ {
		c, ok := table[character]
		if !ok || character >= hangulFirst && character <= hangulLast {
			continue
		}
		if last := len(ranges) - 1; last >= 0 && ranges[last][1] == int(character)-1 && ranges[last][2] == c.value() {
			ranges[last][1] = int(character)
			continue
		}
		ranges = append(ranges, [3]int{int(character), int(character), c.value()})
	}
	var serialized strings.Builder
	for _, r := range ranges {
		fmt.Fprintf(&serialized, "%04X..%04X;%d\n", r[0], r[1], r[2])
	}
	digest := sha256.Sum256([]byte(serialized.String()))

	var source bytes.Buffer
	source.WriteString("// Code generated by scripts/generate-unicode15-stream-safe-table.go; DO NOT EDIT.\n")
	source.WriteString("// Source: golang.org/x/text/unicode/norm tables for Unicode " + norm.Version + "\n")
	fmt.Fprintf(&source, "// Table SHA-256: %x\n\n", digest)
	source.WriteString("// Inclusive first/last code point ranges with the non-starter counts that\n")
	source.WriteString("// x/text NFC uses for its 30 non-starter limit, as first, last, lead * 4 +\n")
	source.WriteString("// trail triples in ascending order. Lead is the number of non-starters before\n")
	source.WriteString("// the first starter of a code point's decomposition, trail the number after\n")
	source.WriteString("// the last. Other code points count 0 and 0, except Hangul syllables U+AC00\n")
	source.WriteString("// through U+D7A3, which count trail 1 (LV) or 2 (LVT) and are not listed.\n")
	source.WriteString("export const UNICODE_15_NON_STARTER_RANGES: readonly number[] = Object.freeze([\n")
	for index := 0; index < len(ranges); index += 4 {
		end := min(index+4, len(ranges))
		var row []string
		for _, r := range ranges[index:end] {
			row = append(row, fmt.Sprintf("0x%04X, 0x%04X, %d,", r[0], r[1], r[2]))
		}
		source.WriteString("  " + strings.Join(row, " ") + "\n")
	}
	source.WriteString("]);\n")

	current, err := os.ReadFile(output)
	stale := err != nil || !bytes.Equal(current, source.Bytes())
	if *check {
		if stale {
			fmt.Fprintf(os.Stderr, "stale: %s\n", output)
			os.Exit(1)
		}
	} else if stale {
		if err := os.WriteFile(output, source.Bytes(), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	fmt.Printf("%d ranges, table sha256 %x\n", len(ranges), digest)
}
