package i18n

import (
	"fmt"
	"strconv"
)

// Msg: a text written in the language of whoever reads it. The same alert goes
// in English to the log and in the chosen language to the channels.
type Msg struct {
	Key  string
	Args []any
}

// M: key is a format with %s and %d, as for T. Among args another Msg is
// translated, a Num is written with the separators of the language, and the rest
// (device names, addresses) stays as it is.
func M(key string, args ...any) Msg { return Msg{key, args} }

// In: the text in language lang.
func (m Msg) In(lang string) string {
	args := make([]any, len(m.Args))
	for i, a := range m.Args {
		switch v := a.(type) {
		case Msg:
			args[i] = v.In(lang)
		case Num:
			args[i] = v.In(lang)
		default:
			args[i] = a
		}
	}
	return T(lang, m.Key, args...)
}

// Num: 1,234 in English, 1.234 in the other languages.
type Num int64

func (n Num) In(lang string) string {
	sep := "."
	if lang == Base {
		sep = ","
	}
	s := strconv.FormatInt(int64(n), 10)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + sep + s[i:]
	}
	return s
}

// Percent: 12.5% in English, 12,5% in the other languages.
func Percent(lang string, n, of int64) string {
	if of == 0 {
		return "0%"
	}
	s := fmt.Sprintf("%.1f%%", float64(n)*100/float64(of))
	if lang != Base {
		b := []byte(s)
		b[len(b)-3] = ','
		s = string(b)
	}
	return s
}
