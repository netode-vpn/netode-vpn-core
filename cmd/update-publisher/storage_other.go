//go:build !linux && !windows

package main

import "errors"

var unsupportedPlatform = errors.New("publication requires Linux or Windows")

func publicationLock(string) (func(), error) { return nil, unsupportedPlatform }
func syncDirectory(string) error             { return unsupportedPlatform }
func replaceManifest(string, string) error   { return unsupportedPlatform }
