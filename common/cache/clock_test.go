package cache

import "testing"

func TestFrequentTransactionsCannotFreezeClock(t *testing.T) {
	c := Clock{Unix: 1700000000, Elapsed: 1000, Boot: 3, Floor: 1700000000}
	for i := int64(1); i <= 250; i++ {
		sample := Sample{Wall: 1700000000 + i/10, Elapsed: 1000 + i*100, Boot: 3}
		n, e := now(c, sample)
		if e != nil {
			t.Fatal(e)
		}
		c = advance(c, sample, n)
	}
	if c.Unix != 1700000025 {
		t.Fatalf("polling lost elapsed time: %d", c.Unix)
	}
}

func TestClockFractionPreservedButRebootUsesNewSample(t *testing.T) {
	c := Clock{Unix: 1700000000, Elapsed: 1000, Boot: 3, Floor: 1700000000}
	sample := Sample{Wall: 1700000001, Elapsed: 2250, Boot: 3}
	n, e := now(c, sample)
	if e != nil {
		t.Fatal(e)
	}
	c = advance(c, sample, n)
	if c.Elapsed != 2000 {
		t.Fatal("fraction discarded")
	}
	sample = Sample{Wall: 1700000010, Elapsed: 125, Boot: 4}
	n, e = now(c, sample)
	if e != nil {
		t.Fatal(e)
	}
	c = advance(c, sample, n)
	if c.Elapsed != 125 || c.Unix != sample.Wall || c.Boot != 4 {
		t.Fatal("old boot fraction carried")
	}
}
