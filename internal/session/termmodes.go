package session

import (
	"bytes"
	"strconv"
)

// termModes follows, from the command's output, the terminal emulator
// modes a TUI turns on that Terminal.ResetModes turns off, so that a
// session that ends with any still on (a TUI killed mid-screen) resets
// them.
//
// It knows the DEC private modes in trackedModes (CSI ? Pm h and l), the
// keypad mode (ESC = and ESC >) and the kitty keyboard protocol's flags
// (CSI > f u, CSI < n u, CSI = f ; m u). A sequence split across writes
// is carried over; anything else passes unread.
//
// Its state is bounded whatever the guest writes: one slot per tracked
// mode, a kitty stack of at most maxKitty entries (the oldest goes, as
// in kitty), and at most maxCarry bytes carried over.
type termModes struct {
	set    [len(trackedModes)]int8 // 0 not seen, 1 the last was h, -1 l
	keypad bool
	kitty  []int // the kitty protocol's pushed flags, 0-31; the top is current
	carry  []byte
}

// maxKitty bounds the kitty protocol's stack of pushed flags.
const maxKitty = 32

// kittyFlags clamps flags to the protocol's 5 bits.
func kittyFlags(f int) int { return min(max(f, 0), 31) }

// trackedModes are the DEC private modes ResetModes resets.
var trackedModes = [...]int{1049, 1047, 47, 1000, 1002, 1003, 1005, 1006, 1015, 1016, 1004, 2004, 2031, 25, 7, 1}

// modeAfterReset is each tracked mode as resetModes leaves it.
func modeAfterReset(m int) bool { return m == 25 || m == 7 }

func newTermModes() *termModes { return &termModes{} }

// maxCarry bounds an unfinished sequence carried over; a longer one is
// not one this follows.
const maxCarry = 64

// Write follows p; it never fails.
func (t *termModes) Write(p []byte) (int, error) {
	t.follow(p)
	return len(p), nil
}

func (t *termModes) follow(p []byte) {
	b := p
	if len(t.carry) > 0 {
		b = append(t.carry, p...)
		t.carry = nil
	}
	for i := 0; ; {
		k := bytes.IndexByte(b[i:], 0x1b)
		if k < 0 {
			return
		}
		i += k
		n, done := t.escape(b[i:])
		if !done {
			if len(b)-i <= maxCarry {
				t.carry = append([]byte(nil), b[i:]...)
			}
			return
		}
		i += n
	}
}

// escape reads the escape sequence at the start of b and says how long
// it is, or that it is cut off.
func (t *termModes) escape(b []byte) (n int, done bool) {
	if len(b) < 2 {
		return 0, false
	}
	switch b[1] {
	case '=':
		t.keypad = true
		return 2, true
	case '>':
		t.keypad = false
		return 2, true
	case '[':
	default:
		return 1, true
	}
	// CSI: parameter bytes, intermediate bytes, a final byte.
	j := 2
	for j < len(b) && b[j] >= 0x30 && b[j] <= 0x3f {
		j++
	}
	params := string(b[2:j])
	for j < len(b) && b[j] >= 0x20 && b[j] <= 0x2f {
		j++
	}
	if j >= len(b) {
		return 0, false
	}
	if b[j] < 0x40 || b[j] > 0x7e {
		return j, true // not a CSI after all
	}
	inter := j > 2+len(params)
	if !inter {
		t.csi(params, b[j])
	}
	return j + 1, true
}

func (t *termModes) csi(params string, final byte) {
	switch {
	case (final == 'h' || final == 'l') && len(params) > 1 && params[0] == '?':
		for _, f := range bytes.Split([]byte(params[1:]), []byte{';'}) {
			m, err := strconv.Atoi(string(f))
			if err != nil {
				continue
			}
			for i, tm := range trackedModes {
				if m == tm {
					t.set[i] = -1
					if final == 'h' {
						t.set[i] = 1
					}
				}
			}
		}
	case final == 'u' && len(params) > 0:
		nums := func(s string) []int {
			var r []int
			for _, f := range bytes.Split([]byte(s), []byte{';'}) {
				v, err := strconv.Atoi(string(f))
				if err != nil {
					v = -1
				}
				r = append(r, v)
			}
			return r
		}
		switch params[0] {
		case '>': // push
			if len(t.kitty) == maxKitty {
				t.kitty = append(t.kitty[:0], t.kitty[1:]...)
			}
			t.kitty = append(t.kitty, kittyFlags(nums(params[1:])[0]))
		case '<': // pop
			n := nums(params[1:])[0]
			if n < 1 {
				n = 1
			}
			t.kitty = t.kitty[:max(len(t.kitty)-n, 0)]
		case '=': // set the current flags
			v := nums(params[1:])
			f, mode := kittyFlags(v[0]), 1
			if len(v) > 1 && v[1] > 0 {
				mode = v[1]
			}
			if len(t.kitty) == 0 {
				t.kitty = append(t.kitty, 0)
			}
			cur := &t.kitty[len(t.kitty)-1]
			switch mode {
			case 1:
				*cur = f
			case 2:
				*cur |= f
			case 3:
				*cur &^= f
			}
			*cur = kittyFlags(*cur)
		}
	}
}

// left says whether the command's output last left on any mode that
// ResetModes resets.
func (t *termModes) left() bool {
	for i, m := range trackedModes {
		if t.set[i] != 0 && (t.set[i] == 1) != modeAfterReset(m) {
			return true
		}
	}
	return t.keypad || len(t.kitty) > 0 && t.kitty[len(t.kitty)-1] != 0
}
