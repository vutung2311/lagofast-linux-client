package qyproto

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// CPL (Control Protocol Layer) 6-byte header constants extracted from
// qyproxy::HopControlSession::prependCPLHeader and handleServerMessage in libproxy.so:
//
//	[0xBC, 0xB0, msgType, 0x03, lenHi, lenLo]
const (
	CPLMagic0     byte = 0xBC
	CPLMagic1     byte = 0xB0
	CPLVersion    byte = 0x03
	CPLHeaderSize int  = 6

	CPLMsgConnect      byte = 1
	CPLMsgConnectAck   byte = 2
	CPLMsgDisconnect   byte = 3
	CPLMsgHeartbeat    byte = 4
	CPLMsgHeartbeatAck byte = 5
	CPLMsgPush         byte = 6
	CPLMsgPushAck      byte = 7
)

var (
	// AES-128-CBC key and IV extracted from qyproxy::encrypt_data / decrypt_data
	// (.rodata 0xdc1110 and 0xdc1120) in libproxy.so.
	cplAESKey = [16]byte{
		0x12, 0x09, 0x89, 0x66, 0x75, 0xe3, 0x95, 0x29,
		0xc1, 0x75, 0x56, 0x15, 0x33, 0xa5, 0xb9, 0xd9,
	}
	cplAESIV = [16]byte{
		0x11, 0x42, 0x84, 0x65, 0x25, 0xe3, 0x95, 0x29,
		0xa5, 0x75, 0xf1, 0x21, 0x23, 0xa1, 0xd9, 0x15,
	}

	ErrBadCPLMagic   = errors.New("qyproto: invalid CPL magic")
	ErrBadCPLVersion = errors.New("qyproto: unsupported CPL version")
	ErrFrameTooLarge = errors.New("qyproto: CPL payload exceeds uint16 max")
	ErrBadCPLPadding = errors.New("qyproto: invalid CPL AES-CBC padding")
)

// EncryptCPLPayload encrypts a non-empty CPL v3 payload with AES-128-CBC and PKCS#7 padding.
func EncryptCPLPayload(plain []byte) ([]byte, error) {
	block, err := aes.NewCipher(cplAESKey[:])
	if err != nil {
		return nil, err
	}
	pad := aes.BlockSize - (len(plain) % aes.BlockSize)
	padded := make([]byte, len(plain)+pad)
	copy(padded, plain)
	for i := len(plain); i < len(padded); i++ {
		padded[i] = byte(pad)
	}
	out := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, cplAESIV[:]).CryptBlocks(out, padded)
	return out, nil
}

// DecryptCPLPayload decrypts a CPL v3 AES-128-CBC payload and removes PKCS#7 padding.
func DecryptCPLPayload(ciphertext []byte) ([]byte, error) {
	if len(ciphertext) == 0 || len(ciphertext)%aes.BlockSize != 0 {
		return nil, fmt.Errorf("%w: bad ciphertext length %d", ErrBadCPLPadding, len(ciphertext))
	}
	block, err := aes.NewCipher(cplAESKey[:])
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(ciphertext))
	cipher.NewCBCDecrypter(block, cplAESIV[:]).CryptBlocks(out, ciphertext)
	pad := int(out[len(out)-1])
	if pad < 1 || pad > aes.BlockSize || pad > len(out) {
		return nil, ErrBadCPLPadding
	}
	for i := len(out) - pad; i < len(out); i++ {
		if out[i] != byte(pad) {
			return nil, ErrBadCPLPadding
		}
	}
	return out[:len(out)-pad], nil
}

// EncodeCPLFrame encrypts non-empty payloads for CPL v3 and prepends the 6-byte CPL header.
func EncodeCPLFrame(msgType byte, payload []byte) ([]byte, error) {
	body := payload
	if len(payload) > 0 {
		var err error
		body, err = EncryptCPLPayload(payload)
		if err != nil {
			return nil, err
		}
	}
	if len(body) > 0xFFFF {
		return nil, ErrFrameTooLarge
	}
	frame := make([]byte, CPLHeaderSize+len(body))
	frame[0] = CPLMagic0
	frame[1] = CPLMagic1
	frame[2] = msgType
	frame[3] = CPLVersion
	binary.BigEndian.PutUint16(frame[4:6], uint16(len(body)))
	copy(frame[CPLHeaderSize:], body)
	return frame, nil
}

// WriteCPLFrame encodes and writes one CPL frame to w.
func WriteCPLFrame(w io.Writer, msgType byte, payload []byte) error {
	frame, err := EncodeCPLFrame(msgType, payload)
	if err != nil {
		return err
	}
	_, err = w.Write(frame)
	return err
}

// ReadCPLFrame reads, validates, and (for non-empty CPL v3 payloads) decrypts one CPL frame from r.
func ReadCPLFrame(r io.Reader) (msgType byte, payload []byte, err error) {
	var hdr [CPLHeaderSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	if hdr[0] != CPLMagic0 || hdr[1] != CPLMagic1 {
		return 0, nil, fmt.Errorf("%w: %02x %02x", ErrBadCPLMagic, hdr[0], hdr[1])
	}
	if hdr[3] == 0 || hdr[3] > CPLVersion {
		return 0, nil, fmt.Errorf("%w: %d", ErrBadCPLVersion, hdr[3])
	}
	length := int(binary.BigEndian.Uint16(hdr[4:6]))
	if length == 0 {
		return hdr[2], nil, nil
	}
	payload = make([]byte, length)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	if hdr[3] == CPLVersion {
		plain, err := DecryptCPLPayload(payload)
		if err != nil {
			return 0, nil, err
		}
		payload = plain
	}
	return hdr[2], payload, nil
}
