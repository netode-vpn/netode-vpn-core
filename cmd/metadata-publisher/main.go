package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"netode.local/netcore/common/envelope"
	"netode.local/netcore/common/metadatafeed"
	"netode.local/netcore/common/trust"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"
)

func atomic(path string, raw []byte, mode os.FileMode) error {
	if info, err := os.Lstat(path); err == nil && (!info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0) {
		return errors.New("nonregular target")
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".metadata-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(mode); err == nil {
		_, err = f.Write(raw)
	}
	if err == nil {
		err = f.Sync()
	}
	closed := f.Close()
	if err == nil {
		err = closed
	}
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		d, e := os.Open(filepath.Dir(path))
		if e != nil {
			return e
		}
		defer d.Close()
		return d.Sync()
	}
	return nil
}

func run() error {
	config := flag.String("config", "/etc/netode-metadata/config.json", "public signed configuration")
	keyPath := flag.String("key", "/run/netode-metadata/key.seed", "private Ed25519 seed")
	state := flag.String("state", "/var/lib/netode-metadata/counter.json", "durable counter; never auto-reset")
	output := flag.String("output", "/public/metadata-v1.json", "public bundle")
	generate := flag.Bool("generate-key", false, "create a new private seed and public bootstrap role on stdout")
	init := flag.Bool("init", false, "explicitly initialize missing counter; output must not exist")
	check := flag.Bool("check", false, "validate current publication without mutation")
	once := flag.Bool("once", false, "publish once and exit")
	flag.Parse()
	if *generate {
		seed := make([]byte, 32)
		if _, err := rand.Read(seed); err != nil {
			return err
		}
		defer clear(seed)
		f, err := os.OpenFile(*keyPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		_, err = f.Write(seed)
		if err == nil {
			err = f.Sync()
		}
		closeErr := f.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
		now := time.Now().Unix()
		role := trust.Role{KeyID: "metadata-bootstrap-v1", Kind: envelope.Bootstrap, Epoch: 2, MaxSequence: 1000000,
			PublicKey: base64.RawURLEncoding.EncodeToString(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)), NotBefore: now - 60, NotAfter: now + 30*86400}
		return json.NewEncoder(os.Stdout).Encode(role)
	}
	seed, err := os.ReadFile(*keyPath)
	if err != nil || len(seed) != 32 {
		return errors.New("key unavailable")
	}
	defer clear(seed)
	key := ed25519.NewKeyFromSeed(seed)
	defer clear(key)
	load := func() (metadatafeed.Config, error) {
		raw, e := os.ReadFile(*config)
		if e != nil {
			return metadatafeed.Config{}, e
		}
		return metadatafeed.DecodeConfig(raw)
	}
	c, err := load()
	if err != nil {
		return err
	}
	if !*check {
		unlock, e := lockCounter(*state)
		if e != nil {
			return e
		}
		defer unlock()
	}
	if *init {
		if _, e := os.Lstat(*state); !errors.Is(e, os.ErrNotExist) {
			return errors.New("counter already exists")
		}
		if _, e := os.Lstat(*output); !errors.Is(e, os.ErrNotExist) {
			return errors.New("publication already exists")
		}
		counter, e := metadatafeed.Initialize(c, key, time.Now().UTC())
		if e != nil {
			return e
		}
		raw, _ := json.Marshal(counter)
		if e = atomic(*state, raw, 0600); e != nil {
			return e
		}
	}
	read := func() (metadatafeed.Counter, error) {
		var counter metadatafeed.Counter
		raw, e := os.ReadFile(*state)
		if e != nil || len(raw) > 4096 {
			return counter, errors.New("counter unavailable")
		}
		if envelope.DecodeStrict(raw, &counter) != nil {
			return counter, errors.New("counter invalid")
		}
		return counter, nil
	}
	if *check {
		raw, e := os.ReadFile(*output)
		if e != nil {
			return e
		}
		counter, e := read()
		if e != nil {
			return e
		}
		return metadatafeed.Check(c, key, counter, raw, time.Now().UTC())
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	for {
		publish := func() error {
			var e error
			c, e = load()
			if e != nil {
				return e
			}
			prior, e := read()
			if e != nil {
				return e
			}
			published, e := os.ReadFile(*output)
			if e == nil {
				if e = metadatafeed.GuardCounter(prior, published); e != nil {
					return e
				}
			} else if !errors.Is(e, os.ErrNotExist) {
				return e
			}
			now := time.Now().UTC()
			raw, next, e := metadatafeed.Generate(c, key, prior, now)
			if e != nil {
				return e
			}
			if len(published) != 0 {
				if e = metadatafeed.GuardPresetUpdate(c.Root, published, raw, now); e != nil {
					return e
				}
			}
			counter, _ := json.Marshal(next)
			if e = atomic(*state, counter, 0600); e != nil {
				return e
			}
			if e = atomic(*output, raw, 0644); e != nil {
				return e
			}
			fmt.Println("Public metadata publication complete")
			return nil
		}
		if err = publish(); err != nil {
			if *once || *init {
				return err
			}
			fmt.Println("Public metadata publication unavailable")
		}
		if *once {
			return nil
		}
		timer := time.NewTimer(time.Duration(c.Interval) * time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
}
func main() {
	if run() != nil {
		fmt.Fprintln(os.Stderr, "Metadata publisher failed; preserve key and counter, inspect policy without resetting state")
		os.Exit(1)
	}
}
