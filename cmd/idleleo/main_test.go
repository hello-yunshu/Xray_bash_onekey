package main

import (
	"os"
	"testing"
)

func TestIsTTYRejectsCharacterDevicesWithoutTerminalWindow(t *testing.T) {
	devNull, err := os.Open("/dev/null")
	if err != nil {
		t.Fatal(err)
	}
	defer devNull.Close()
	if isTTY(devNull) {
		t.Fatal("/dev/null was classified as a TTY")
	}

	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	defer writer.Close()
	if isTTY(reader) || isTTY(writer) {
		t.Fatal("pipe endpoint was classified as a TTY")
	}
}
