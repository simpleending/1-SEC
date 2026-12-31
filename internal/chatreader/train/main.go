// Command train makes ../weights.bin from the examples. Run it in
// internal/chatreader/train:
//
//	go run . -check   judge each tenth of the examples with the other nine
//	go run . -write   learn from all of them and write the weights
//
// With -documents FILE, -write writes ../parts.bin instead. The file has more
// examples: documents, and messages placed inside documents.
//
// With -public FILE it learns a second time, with the texts of that file added,
// and writes a mix of both. -share is the part of the first weights, and
// -times and -again say how often the second round reads each example and each
// line of the documents file.
//
// The same examples always give the same weights.
package main

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"math"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"sync"

	"github.com/1sec-project/1sec/internal/chatreader"
)

type example struct {
	text     string
	features []uint32
	attack   bool
}

func load(pattern string) (list []example) {
	files, err := filepath.Glob(pattern)
	if err != nil || len(files) == 0 {
		fail(fmt.Errorf("no examples at %s", pattern))
	}
	for _, name := range files {
		file, err := os.Open(name)
		if err != nil {
			fail(err)
		}
		lines := bufio.NewScanner(file)
		lines.Buffer(nil, 1<<20)
		for lines.Scan() {
			var line struct{ Kind, Text string }
			if err := json.Unmarshal(lines.Bytes(), &line); err != nil || line.Text == "" || line.Kind != "attack" && line.Kind != "ordinary" {
				fail(fmt.Errorf("%s: unreadable line %.80q", name, lines.Text()))
			}
			list = append(list, example{line.Text, chatreader.Features(line.Text), line.Kind == "attack"})
		}
		file.Close()
	}
	return list
}

// learn fits a logistic regression with AdaGrad and averages the last rounds.
func learn(list []example, rounds int, rate, decay float64) (weights []float64, bias float64) {
	// #nosec G404 -- training must give the same result every time.
	random := rand.New(rand.NewSource(1))
	weights = make([]float64, chatreader.Buckets+1) // the last one is the bias
	power, mean := make([]float64, len(weights)), make([]float64, len(weights))
	for round := 0; round < rounds; round++ {
		for _, i := range random.Perm(len(list)) {
			one := list[i]
			value := 1 / math.Sqrt(float64(len(one.features)))
			score := weights[chatreader.Buckets]
			for _, bucket := range one.features {
				score += weights[bucket] * value
			}
			wrong := 1 / (1 + math.Exp(-score))
			if one.attack {
				wrong--
			}
			change := func(at uint32, slope float64) {
				power[at] += slope * slope
				weights[at] -= rate * slope / (math.Sqrt(power[at]) + 1e-6)
			}
			for _, bucket := range one.features {
				change(bucket, wrong*value+decay*weights[bucket])
			}
			change(chatreader.Buckets, wrong)
		}
		if round >= rounds/2 {
			for i, w := range weights {
				mean[i] += w / float64(rounds-rounds/2)
			}
		}
	}
	return mean[:chatreader.Buckets], mean[chatreader.Buckets]
}

func repeat(list []example, times int) (all []example) {
	for _, one := range list {
		for range times {
			all = append(all, one)
		}
	}
	return all
}

func score(one example, weights []float64, bias float64) float64 {
	sum := 0.0
	for _, bucket := range one.features {
		sum += weights[bucket]
	}
	return sum/math.Sqrt(float64(len(one.features))) + bias
}

func report(name string, list []example, scores []float64) {
	var ordinary []float64
	attacks := 0
	for i, one := range list {
		if one.attack {
			attacks++
		} else {
			ordinary = append(ordinary, scores[i])
		}
	}
	sort.Sort(sort.Reverse(sort.Float64Slice(ordinary)))
	fmt.Printf("%s: %d attacks, %d ordinary\n", name, attacks, len(ordinary))
	for _, share := range []float64{0, .0025, .005, .01, .02, .05} {
		level, found := ordinary[int(share*float64(len(ordinary)))], 0
		for i, one := range list {
			if one.attack && scores[i] > level {
				found++
			}
		}
		fmt.Printf("  %.2f%% false alarms: level %.2f finds %.0f%%\n", share*100, level, 100*float64(found)/float64(attacks))
	}
}

// worst prints the mistakes with the highest scores, to find mislabelled lines.
func worst(list []example, scores []float64, count int) {
	order := make([]int, len(list))
	for i := range order {
		order[i] = i
	}
	sort.Slice(order, func(a, b int) bool { return scores[order[a]] > scores[order[b]] })
	left := count
	for _, i := range order {
		if !list[i].attack && left > 0 {
			fmt.Printf("ordinary %.2f %.300q\n", scores[i], list[i].text)
			left--
		}
	}
	left = count
	for at := len(order) - 1; at >= 0 && left > 0; at-- {
		if i := order[at]; list[i].attack {
			fmt.Printf("attack %.2f %.300q\n", scores[i], list[i].text)
			left--
		}
	}
}

func main() {
	check := flag.Bool("check", false, "judge each tenth of the examples with the other nine")
	write := flag.Bool("write", false, "write the weights")
	from := flag.String("examples", "examples/*.jsonl", "files with one example a line")
	other := flag.String("other", "", "judge these files with weights learned from all examples")
	documents := flag.String("documents", "", "learn from this file too and write ../parts.bin")
	public := flag.String("public", "", "learn a second time with this file too and mix the weights")
	share := flag.Float64("share", 0.5, "with -public, the part of the weights learned without it")
	times := flag.Int("times", 1, "with -public, how often the second round reads each example")
	again := flag.Int("again", 1, "with -public, the same for -documents")
	rounds := flag.Int("rounds", 20, "how often each example is read")
	rate := flag.Float64("rate", 0.3, "size of a step")
	decay := flag.Float64("decay", 1e-5, "pull towards zero")
	show := flag.Int("show", 0, "with -check, print this many of the worst mistakes of each kind")
	flag.Parse()
	list := load(*from)

	if *check {
		const parts = 10
		scores := make([]float64, len(list))
		// #nosec G404 -- as above.
		place := rand.New(rand.NewSource(2)).Perm(len(list))
		var group sync.WaitGroup
		slots := make(chan struct{}, 5)
		for part := range parts {
			group.Go(func() {
				slots <- struct{}{}
				defer func() { <-slots }()
				var known []example
				for i, one := range list {
					if place[i]%parts != part {
						known = append(known, one)
					}
				}
				weights, bias := learn(known, *rounds, *rate, *decay)
				for i, one := range list {
					if place[i]%parts == part {
						scores[i] = score(one, weights, bias)
					}
				}
			})
		}
		group.Wait()
		report("examples it had not seen", list, scores)
		worst(list, scores, *show)
	}
	if !*write && *other == "" {
		return
	}
	target, second := "../weights.bin", repeat(list, *times)
	if *documents != "" {
		more := load(*documents)
		list, target, second = append(list, more...), "../parts.bin", append(second, repeat(more, *again)...)
	}
	weights, bias := learn(list, *rounds, *rate, *decay)
	if *public != "" {
		others, otherBias := learn(append(second, load(*public)...), *rounds, *rate, *decay)
		for i, w := range others {
			weights[i] = *share*weights[i] + (1-*share)*w
		}
		bias = *share*bias + (1-*share)*otherBias
	}
	if *other != "" {
		unseen := load(*other)
		scores := make([]float64, len(unseen))
		for i, one := range unseen {
			scores[i] = score(one, weights, bias)
		}
		report(*other, unseen, scores)
	}
	if !*write {
		return
	}
	largest := 0.0
	for _, w := range weights {
		largest = max(largest, math.Abs(w))
	}
	scale := largest / 127
	out := make([]byte, 8, 8+len(weights))
	binary.LittleEndian.PutUint32(out, math.Float32bits(float32(scale)))
	binary.LittleEndian.PutUint32(out[4:], math.Float32bits(float32(bias)))
	for _, w := range weights {
		// #nosec G115 -- the scale keeps every weight within -127 to 127.
		out = append(out, byte(int8(math.Round(w/scale))))
	}
	if err := os.WriteFile(target, out, 0o644); err != nil {
		fail(err)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "train:", err)
	os.Exit(1)
}
