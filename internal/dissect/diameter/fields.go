package diameter

import (
	"github.com/deeproot/cpni-strip/internal/dissect/sip"
	"github.com/deeproot/cpni-strip/internal/transform"
)

func sipURIFields(buf []byte, dataOff, dataLen int, kind string) []transform.FieldRef {
	if dataOff < 0 || dataLen <= 0 || dataOff+dataLen > len(buf) {
		return nil
	}
	data := buf[dataOff : dataOff+dataLen]
	spans := sip.FindURIUserinfos(data, kind)
	if len(spans) == 0 {
		return nil
	}
	return sip.SpansToFields(dataOff, spans)
}

func naiLocalPartField(buf []byte, dataOff, dataLen int) *transform.FieldRef {
	if dataOff < 0 || dataLen <= 0 || dataOff+dataLen > len(buf) {
		return nil
	}
	data := buf[dataOff : dataOff+dataLen]
	at := -1
	for i, c := range data {
		if c == '@' {
			at = i
			break
		}
	}
	if at <= 0 {
		return nil // no realm separator — fall back to full-field mask
	}
	return &transform.FieldRef{
		Layer:    "diameter",
		Offset:   dataOff,
		Len:      at,
		Encoding: transform.EncodingUTF8,
		Kind:     "diameter.avp.1.local",
	}
}
