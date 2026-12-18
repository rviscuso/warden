package controller

import (
	"strings"
	"testing"
)

// confirmed reads only its own line, so a second question gets its answer.
func TestConfirmedReadsOneLine(t *testing.T) {
	r := strings.NewReader("y\nn\n y \nyes\n")
	for i, want := range []bool{true, false, true, false, false} {
		if got := confirmed(r); got != want {
			t.Errorf("answer %d: got %v, want %v", i, got, want)
		}
	}
	if confirmed(strings.NewReader(strings.Repeat(" ", 300) + "y\n")) {
		t.Error("an overlong line was accepted")
	}
}
