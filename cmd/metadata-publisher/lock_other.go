//go:build !linux

package main

import "errors"

func lockCounter(string) (func(), error) {
	return nil, errors.New("publisher execution requires Linux; key generation remains portable")
}
