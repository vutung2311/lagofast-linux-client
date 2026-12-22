package qyproto

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
)

const (
	wireVarint  = 0
	wireFixed64 = 1
	wireBytes   = 2
	wireFixed32 = 5
)

var (
	errTruncated = errors.New("qyproto: truncated protobuf message")
	errOverflow  = errors.New("qyproto: varint overflow")
)

func appendVarint(b []byte, v uint64) []byte {
	var buf [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(buf[:], v)
	return append(b, buf[:n]...)
}

func appendTag(b []byte, fieldNum uint32, wireType uint8) []byte {
	return appendVarint(b, uint64(fieldNum)<<3|uint64(wireType))
}

func appendUint32Field(b []byte, fieldNum uint32, v uint32) []byte {
	if v == 0 {
		return b
	}
	b = appendTag(b, fieldNum, wireVarint)
	return appendVarint(b, uint64(v))
}

func appendUint64Field(b []byte, fieldNum uint32, v uint64) []byte {
	if v == 0 {
		return b
	}
	b = appendTag(b, fieldNum, wireVarint)
	return appendVarint(b, v)
}

func appendBoolField(b []byte, fieldNum uint32, v bool) []byte {
	if !v {
		return b
	}
	b = appendTag(b, fieldNum, wireVarint)
	return append(b, 1)
}

func appendStringField(b []byte, fieldNum uint32, s string) []byte {
	if s == "" {
		return b
	}
	b = appendTag(b, fieldNum, wireBytes)
	b = appendVarint(b, uint64(len(s)))
	return append(b, s...)
}

func appendBytesField(b []byte, fieldNum uint32, v []byte) []byte {
	if len(v) == 0 {
		return b
	}
	b = appendTag(b, fieldNum, wireBytes)
	b = appendVarint(b, uint64(len(v)))
	return append(b, v...)
}

func appendMessageField(b []byte, fieldNum uint32, msg []byte) []byte {
	if len(msg) == 0 {
		return b
	}
	b = appendTag(b, fieldNum, wireBytes)
	b = appendVarint(b, uint64(len(msg)))
	return append(b, msg...)
}

func appendPackedUint32Field(b []byte, fieldNum uint32, vals []uint32) []byte {
	if len(vals) == 0 {
		return b
	}
	var packed []byte
	for _, v := range vals {
		packed = appendVarint(packed, uint64(v))
	}
	b = appendTag(b, fieldNum, wireBytes)
	b = appendVarint(b, uint64(len(packed)))
	return append(b, packed...)
}

func consumeVarint(b []byte) (uint64, int, error) {
	v, n := binary.Uvarint(b)
	if n == 0 {
		return 0, 0, errTruncated
	}
	if n < 0 {
		return 0, 0, errOverflow
	}
	return v, n, nil
}

func consumeTag(b []byte) (fieldNum uint32, wireType uint8, n int, err error) {
	v, n, err := consumeVarint(b)
	if err != nil {
		return 0, 0, 0, err
	}
	fieldNum = uint32(v >> 3)
	wireType = uint8(v & 0x7)
	if fieldNum == 0 {
		return 0, 0, 0, errors.New("qyproto: invalid field number 0")
	}
	return fieldNum, wireType, n, nil
}

func consumeBytes(b []byte) ([]byte, int, error) {
	length, n, err := consumeVarint(b)
	if err != nil {
		return nil, 0, err
	}
	if length > uint64(len(b)-n) {
		return nil, 0, errTruncated
	}
	end := n + int(length)
	return b[n:end], end, nil
}

func consumePackedUint32(b []byte, wireType uint8, dst []uint32) ([]uint32, int, error) {
	if wireType == wireVarint {
		v, n, err := consumeVarint(b)
		if err != nil {
			return dst, 0, err
		}
		if v > math.MaxUint32 {
			return dst, 0, fmt.Errorf("qyproto: uint32 overflow: %d", v)
		}
		return append(dst, uint32(v)), n, nil
	}
	if wireType != wireBytes {
		return dst, 0, fmt.Errorf("qyproto: unexpected wire type %d for repeated uint32", wireType)
	}
	raw, n, err := consumeBytes(b)
	if err != nil {
		return dst, 0, err
	}
	for len(raw) > 0 {
		v, vn, err := consumeVarint(raw)
		if err != nil {
			return dst, 0, err
		}
		if v > math.MaxUint32 {
			return dst, 0, fmt.Errorf("qyproto: uint32 overflow: %d", v)
		}
		dst = append(dst, uint32(v))
		raw = raw[vn:]
	}
	return dst, n, nil
}

func skipField(b []byte, wireType uint8) (int, error) {
	switch wireType {
	case wireVarint:
		_, n, err := consumeVarint(b)
		return n, err
	case wireFixed64:
		if len(b) < 8 {
			return 0, errTruncated
		}
		return 8, nil
	case wireBytes:
		_, n, err := consumeBytes(b)
		return n, err
	case wireFixed32:
		if len(b) < 4 {
			return 0, errTruncated
		}
		return 4, nil
	default:
		return 0, fmt.Errorf("qyproto: unsupported wire type %d", wireType)
	}
}
