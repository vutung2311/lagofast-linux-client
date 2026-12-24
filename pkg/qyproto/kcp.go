package qyproto

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"math/bits"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// Pure-Go ikcp-wire-compatible ARQ protocol matching libproxy.so's ikcp_*
// framing (24-byte little-endian segment header).
const (
	kcpCmdPush uint8 = 81
	kcpCmdAck  uint8 = 82
	kcpCmdWask uint8 = 83
	kcpCmdWins uint8 = 84

	// QyProxy 2.6.3 ikcp wire header is 26 bytes: conv(4) + stream_id(2) + cmd(1) + frg(1) + wnd(2) + ts(4) + sn(4) + una(4) + len(4).
	kcpOverhead = 26

	kcpRTOMin    = 100
	kcpRTONoDly  = 30
	kcpRTODef    = 200
	kcpRTOMax    = 60000
	kcpWndSndDef = 32
	kcpWndRcvDef = 128
	kcpMTUDef    = 1400
	kcpInterval  = 100
	kcpDeadLink  = 20
	kcpProbeInit = 7000
	kcpProbeLim  = 120000
	kcpFastAckLm = 5

	kcpAskSend = 1
	kcpAskTell = 2
)

type kcpSegment struct {
	conv     uint32
	streamID uint16
	cmd      uint8
	frg      uint8
	wnd      uint16
	ts       uint32
	sn       uint32
	una      uint32
	rto      uint32
	xmit     uint32
	resendts uint32
	fastack  uint32
	data     []byte
}

func (s *kcpSegment) encode(dst []byte) []byte {
	binary.LittleEndian.PutUint32(dst[0:4], s.conv)
	binary.LittleEndian.PutUint16(dst[4:6], s.streamID)
	dst[6] = s.cmd
	dst[7] = s.frg
	binary.LittleEndian.PutUint16(dst[8:10], s.wnd)
	binary.LittleEndian.PutUint32(dst[10:14], s.ts)
	binary.LittleEndian.PutUint32(dst[14:18], s.sn)
	binary.LittleEndian.PutUint32(dst[18:22], s.una)
	binary.LittleEndian.PutUint16(dst[22:24], uint16(len(s.data)))
	binary.BigEndian.PutUint16(dst[24:26], uint16(s.xmit))
	return dst[kcpOverhead:]
}

type kcpAckItem struct {
	sn uint32
	ts uint32
}

// KCP implements an ikcp-compatible ARQ state machine with zero external dependencies.
// Callers must serialize access if invoking methods from multiple goroutines.
type KCP struct {
	conv     uint32
	streamID uint16
	mtu      uint32
	mss    uint32
	state  uint32
	output func([]byte)

	sndUna uint32
	sndNxt uint32
	rcvNxt uint32

	ssthresh uint32
	rxRTTVal int32
	rxSRTT   int32
	rxRTO    int32
	rxMinRTO int32

	sndWnd uint32
	rcvWnd uint32
	rmtWnd uint32
	cwnd   uint32
	probe  uint32

	current   uint32
	interval  uint32
	tsFlush   uint32
	nodelay   int
	updated   bool
	tsProbe   uint32
	probeWait uint32
	deadLink  uint32
	incr      uint32

	fastResend int
	nocwnd     int
	stream     bool

	// Loss-adaptive duplication state ported from libproxy.so 2.6.3 ikcp_adjust_loss.
	dupCount        uint8
	sentPackets     uint32
	lostPackets     uint32
	lossWindowStart uint32

	sndQueue []kcpSegment
	rcvQueue []kcpSegment
	sndBuf   []kcpSegment
	rcvBuf   []kcpSegment
	ackList  []kcpAckItem
	outBuf   []byte
}

// NewKCP creates a new ikcp-compatible state machine for conversation ID conv.
func NewKCP(conv uint32, output func([]byte)) *KCP {
	k := &KCP{
		conv:     conv,
		mtu:      kcpMTUDef,
		mss:      kcpMTUDef - kcpOverhead,
		output:   output,
		ssthresh: 2,
		rxRTO:    kcpRTODef,
		rxMinRTO: kcpRTOMin,
		sndWnd:   kcpWndSndDef,
		rcvWnd:   kcpWndRcvDef,
		rmtWnd:   kcpWndRcvDef,
		interval: kcpInterval,
		tsFlush:  kcpInterval,
		deadLink: kcpDeadLink,
		dupCount: 1,
		outBuf:   make([]byte, (kcpMTUDef+kcpOverhead)*3),
	}
	return k
}

// SetStreamID sets the 16-bit QyProxy stream_id field written at bytes [4:6]
// of the 26-byte ikcp segment header.
func (k *KCP) SetStreamID(sid uint16) {
	k.streamID = sid
}

// NoDelay configures fast-retransmit and nodelay behavior matching ikcp_nodelay.
func (k *KCP) NoDelay(nodelay, interval, resend, nc int) {
	if nodelay >= 0 {
		k.nodelay = nodelay
		if nodelay != 0 {
			k.rxMinRTO = kcpRTONoDly
			if k.rxSRTT == 0 && k.rxRTO > 80 {
				k.rxRTO = 80
			}
		} else {
			k.rxMinRTO = kcpRTOMin
		}
	}
	if interval >= 0 {
		if interval > 5000 {
			interval = 5000
		} else if interval < 10 {
			interval = 10
		}
		k.interval = uint32(interval)
	}
	if resend >= 0 {
		k.fastResend = resend
	}
	if nc >= 0 {
		k.nocwnd = nc
	}
}

// WndSize sets send and receive window sizes (in packets).
func (k *KCP) WndSize(sndwnd, rcvwnd int) {
	if sndwnd > 0 {
		k.sndWnd = uint32(sndwnd)
	}
	if rcvwnd > 0 {
		if rcvwnd < kcpWndRcvDef {
			k.rcvWnd = kcpWndRcvDef
		} else {
			k.rcvWnd = uint32(rcvwnd)
		}
	}
}

// SetMTU sets the maximum transmission unit (including the 24-byte KCP header).
func (k *KCP) SetMTU(mtu int) int {
	if mtu < 50 || mtu < kcpOverhead+1 {
		return -1
	}
	k.mtu = uint32(mtu)
	k.mss = k.mtu - kcpOverhead
	need := (int(k.mtu) + kcpOverhead) * 3
	if len(k.outBuf) < need {
		k.outBuf = make([]byte, need)
	}
	return 0
}

// SRTT returns the current smoothed round-trip time estimate.
func (k *KCP) SRTT() time.Duration {
	if k.rxSRTT <= 0 {
		return 0
	}
	return time.Duration(k.rxSRTT) * time.Millisecond
}

// PeekSize returns the byte length of the next complete message in rcvQueue, or -1.
func (k *KCP) PeekSize() int {
	if len(k.rcvQueue) == 0 {
		return -1
	}
	seg := k.rcvQueue[0]
	if seg.frg == 0 {
		return len(seg.data)
	}
	if len(k.rcvQueue) < int(seg.frg)+1 {
		return -1
	}
	total := 0
	for _, s := range k.rcvQueue {
		total += len(s.data)
		if s.frg == 0 {
			break
		}
	}
	return total
}

// Send queues data for reliable delivery. Returns 0 on success or negative on error.
func (k *KCP) Send(data []byte) int {
	if len(data) == 0 {
		return -1
	}
	if k.stream && len(k.sndQueue) > 0 {
		last := &k.sndQueue[len(k.sndQueue)-1]
		if len(last.data) < int(k.mss) {
			capLeft := int(k.mss) - len(last.data)
			take := len(data)
			if take > capLeft {
				take = capLeft
			}
			last.data = append(last.data, data[:take]...)
			data = data[take:]
			if len(data) == 0 {
				return 0
			}
		}
	}

	var count int
	if len(data) <= int(k.mss) {
		count = 1
	} else {
		count = (len(data) + int(k.mss) - 1) / int(k.mss)
	}
	if count >= 256 {
		return -2
	}
	if count == 0 {
		count = 1
	}

	for i := 0; i < count; i++ {
		sz := len(data)
		if sz > int(k.mss) {
			sz = int(k.mss)
		}
		chunk := make([]byte, sz)
		copy(chunk, data[:sz])
		var frg uint8
		if !k.stream {
			frg = uint8(count - i - 1)
		}
		k.sndQueue = append(k.sndQueue, kcpSegment{
			conv: k.conv,
			frg:  frg,
			data: chunk,
		})
		data = data[sz:]
	}
	return 0
}

// Recv reads the next complete message from rcvQueue into buf.
// Returns bytes read, or negative if no complete message is ready (-1) or buf is too small (-3).
func (k *KCP) Recv(buf []byte) int {
	if len(k.rcvQueue) == 0 {
		return -1
	}
	peek := k.PeekSize()
	if peek < 0 {
		return -2
	}
	if peek > len(buf) {
		return -3
	}
	recoverWnd := uint32(len(k.rcvQueue)) >= k.rcvWnd

	n := 0
	consumed := 0
	for _, seg := range k.rcvQueue {
		copy(buf[n:], seg.data)
		n += len(seg.data)
		consumed++
		if seg.frg == 0 {
			break
		}
	}
	k.rcvQueue = k.rcvQueue[consumed:]

	// Move contiguous segments from rcvBuf to rcvQueue.
	k.moveRcvBuf()

	if uint32(len(k.rcvQueue)) < k.rcvWnd && recoverWnd {
		k.probe |= kcpAskTell
	}
	return n
}

func (k *KCP) moveRcvBuf() {
	moved := 0
	for _, seg := range k.rcvBuf {
		if seg.sn == k.rcvNxt && uint32(len(k.rcvQueue)) < k.rcvWnd {
			k.rcvQueue = append(k.rcvQueue, seg)
			k.rcvNxt++
			moved++
		} else {
			break
		}
	}
	if moved > 0 {
		k.rcvBuf = k.rcvBuf[moved:]
	}
}

func (k *KCP) updateACK(rtt int32) {
	if k.rxSRTT == 0 {
		k.rxSRTT = rtt
		k.rxRTTVal = rtt / 2
	} else {
		delta := rtt - k.rxSRTT
		if delta < 0 {
			delta = -delta
		}
		k.rxRTTVal = (3*k.rxRTTVal + delta) / 4
		k.rxSRTT = (7*k.rxSRTT + rtt) / 8
		if k.rxSRTT < 1 {
			k.rxSRTT = 1
		}
	}
	rto := k.rxSRTT + maxInt32(int32(k.interval), 4*k.rxRTTVal)
	k.rxRTO = clampInt32(rto, k.rxMinRTO, kcpRTOMax)
}

func (k *KCP) shrinkBuf() {
	if len(k.sndBuf) > 0 {
		k.sndUna = k.sndBuf[0].sn
	} else {
		k.sndUna = k.sndNxt
	}
}

func (k *KCP) parseACK(sn uint32) {
	if timeDiff(sn, k.sndUna) < 0 || timeDiff(sn, k.sndNxt) >= 0 {
		return
	}
	for i := range k.sndBuf {
		if sn == k.sndBuf[i].sn {
			k.sndBuf = append(k.sndBuf[:i], k.sndBuf[i+1:]...)
			break
		}
		if timeDiff(sn, k.sndBuf[i].sn) < 0 {
			break
		}
	}
}

func (k *KCP) parseUNA(una uint32) {
	cut := 0
	for cut < len(k.sndBuf) {
		if timeDiff(una, k.sndBuf[cut].sn) > 0 {
			cut++
		} else {
			break
		}
	}
	if cut > 0 {
		k.sndBuf = k.sndBuf[cut:]
	}
}

func (k *KCP) parseFastACK(sn, ts uint32) {
	if timeDiff(sn, k.sndUna) < 0 || timeDiff(sn, k.sndNxt) >= 0 {
		return
	}
	for i := range k.sndBuf {
		if timeDiff(sn, k.sndBuf[i].sn) < 0 {
			break
		}
		if sn != k.sndBuf[i].sn {
			k.sndBuf[i].fastack++
		}
	}
}

func (k *KCP) parseData(seg kcpSegment) {
	sn := seg.sn
	if timeDiff(sn, k.rcvNxt+k.rcvWnd) >= 0 || timeDiff(sn, k.rcvNxt) < 0 {
		return
	}
	insertAt := len(k.rcvBuf)
	repeat := false
	for i := len(k.rcvBuf) - 1; i >= 0; i-- {
		if k.rcvBuf[i].sn == sn {
			repeat = true
			break
		}
		if timeDiff(sn, k.rcvBuf[i].sn) > 0 {
			insertAt = i + 1
			break
		}
		insertAt = i
	}
	if !repeat {
		k.rcvBuf = append(k.rcvBuf, kcpSegment{})
		copy(k.rcvBuf[insertAt+1:], k.rcvBuf[insertAt:])
		k.rcvBuf[insertAt] = seg
	}
	k.moveRcvBuf()
}

// Input processes a raw KCP datagram received from the peer.
func (k *KCP) Input(data []byte) int {
	oldUNA := k.sndUna
	var maxAck, latestTS uint32
	hasAck := false

	if len(data) < kcpOverhead {
		return -1
	}

	for len(data) >= kcpOverhead {
		conv := binary.LittleEndian.Uint32(data[0:4])
		if conv != k.conv {
			return -1
		}
		streamID := binary.LittleEndian.Uint16(data[4:6])
		if k.streamID == 0 && streamID != 0 {
			k.streamID = streamID
		} else if k.streamID != streamID {
			return -1
		}
		cmd := data[6]
		frg := data[7]
		wnd := binary.LittleEndian.Uint16(data[8:10])
		ts := binary.LittleEndian.Uint32(data[10:14])
		sn := binary.LittleEndian.Uint32(data[14:18])
		una := binary.LittleEndian.Uint32(data[18:22])
		length := uint32(binary.LittleEndian.Uint16(data[22:24]))
		data = data[kcpOverhead:]
		if uint32(len(data)) < length {
			return -2
		}
		if cmd != kcpCmdPush && cmd != kcpCmdAck && cmd != kcpCmdWask && cmd != kcpCmdWins {
			return -3
		}

		k.rmtWnd = uint32(wnd)
		k.parseUNA(una)
		k.shrinkBuf()

		switch cmd {
		case kcpCmdAck:
			if d := timeDiff(k.current, ts); d >= 0 {
				k.updateACK(d)
			}
			k.parseACK(sn)
			k.shrinkBuf()
			if !hasAck {
				hasAck = true
				maxAck = sn
				latestTS = ts
			} else if timeDiff(sn, maxAck) > 0 {
				maxAck = sn
				latestTS = ts
			}
		case kcpCmdPush:
			if timeDiff(sn, k.rcvNxt+k.rcvWnd) < 0 {
				k.ackList = append(k.ackList, kcpAckItem{sn: sn, ts: ts})
				if timeDiff(sn, k.rcvNxt) >= 0 {
					payload := make([]byte, length)
					copy(payload, data[:length])
					k.parseData(kcpSegment{
						conv:     conv,
						streamID: streamID,
						cmd:      cmd,
						frg:  frg,
						wnd:  wnd,
						ts:   ts,
						sn:   sn,
						una:  una,
						data: payload,
					})
				}
			}
		case kcpCmdWask:
			k.probe |= kcpAskTell
		case kcpCmdWins:
			// remote window already updated above
		}
		data = data[length:]
	}

	if hasAck {
		k.parseFastACK(maxAck, latestTS)
	}
	if timeDiff(k.sndUna, oldUNA) > 0 && k.cwnd < k.rmtWnd {
		mss := k.mss
		if k.cwnd < k.ssthresh {
			k.cwnd++
			k.incr += mss
		} else {
			if k.incr < mss {
				k.incr = mss
			}
			k.incr += (mss*mss)/k.incr + (mss / 16)
			if (k.cwnd+1)*mss <= k.incr {
				if mss > 0 {
					k.cwnd = (k.incr + mss - 1) / mss
				} else {
					k.cwnd++
				}
			}
		}
		if k.cwnd > k.rmtWnd {
			k.cwnd = k.rmtWnd
			k.incr = k.rmtWnd * mss
		}
	}
	return 0
}

func (k *KCP) wndUnused() uint16 {
	if uint32(len(k.rcvQueue)) < k.rcvWnd {
		return uint16(k.rcvWnd - uint32(len(k.rcvQueue)))
	}
	return 0
}

// Update advances the KCP clock to current (milliseconds) and flushes when due.
// DupCount returns the current adaptive packet-duplication factor (1 = normal, 2 = dup).
func (k *KCP) DupCount() int {
	if k == nil || k.dupCount < 1 {
		return 1
	}
	return int(k.dupCount)
}

// AdjustLoss mirrors libproxy.so 2.6.3 ikcp_adjust_loss: enables 2x fresh-packet
// duplication when observed loss reaches >=2%, and resets to 1x below 0.5%.
func (k *KCP) AdjustLoss(current uint32) {
	if k.lossWindowStart == 0 {
		k.lossWindowStart = current
		return
	}
	if k.sentPackets < 20 || timeDiff(current, k.lossWindowStart) < 1000 {
		return
	}
	lossRatio := float64(k.lostPackets) / float64(k.sentPackets)
	if lossRatio >= 0.02 {
		k.dupCount = 2
	} else if lossRatio < 0.005 {
		k.dupCount = 1
	}
	k.sentPackets = 0
	k.lostPackets = 0
	k.lossWindowStart = current
}

func (k *KCP) Update(current uint32) {
	k.current = current
	if !k.updated {
		k.updated = true
		k.tsFlush = current
	}
	slap := timeDiff(current, k.tsFlush)
	if slap >= 10000 || slap < -10000 {
		k.tsFlush = current
		slap = 0
	}
	if slap >= 0 {
		k.tsFlush += k.interval
		if timeDiff(current, k.tsFlush) >= 0 {
			k.tsFlush = current + k.interval
		}
		k.Flush()
	}
	k.AdjustLoss(current)
}

// FlushNow immediately transmits pending ACKs, window probes, and data
// segments without waiting for the next interval tick.
func (k *KCP) FlushNow(current uint32) {
	k.current = current
	if !k.updated {
		k.updated = true
		k.tsFlush = current + k.interval
	}
	k.Flush()
	k.AdjustLoss(current)
}

// Flush immediately transmits pending ACKs, window probes, and data segments.
func (k *KCP) Flush() {
	if !k.updated || k.output == nil {
		return
	}
	current := k.current
	wnd := k.wndUnused()
	una := k.rcvNxt
	offset := 0
	emit := func() {
		if offset > 0 {
			pkt := make([]byte, offset)
			copy(pkt, k.outBuf[:offset])
			k.output(pkt)
			offset = 0
		}
	}
	writeSeg := func(seg kcpSegment) {
		need := kcpOverhead + len(seg.data)
		if offset+need > int(k.mtu) {
			emit()
		}
		seg.encode(k.outBuf[offset:])
		copy(k.outBuf[offset+kcpOverhead:], seg.data)
		offset += need
	}

	// Flush pending ACKs.
	for _, ack := range k.ackList {
		writeSeg(kcpSegment{
			conv:     k.conv,
			streamID: k.streamID,
			cmd:      kcpCmdAck,
			wnd:      wnd,
			ts:       ack.ts,
			sn:       ack.sn,
			una:      una,
		})
	}
	k.ackList = k.ackList[:0]

	// Probe remote window if it is zero.
	if k.rmtWnd == 0 {
		if k.probeWait == 0 {
			k.probeWait = kcpProbeInit
			k.tsProbe = current + k.probeWait
		} else if timeDiff(current, k.tsProbe) >= 0 {
			if k.probeWait < kcpProbeInit {
				k.probeWait = kcpProbeInit
			}
			k.probeWait += k.probeWait / 2
			if k.probeWait > kcpProbeLim {
				k.probeWait = kcpProbeLim
			}
			k.tsProbe = current + k.probeWait
			k.probe |= kcpAskSend
		}
	} else {
		k.tsProbe = 0
		k.probeWait = 0
	}

	if k.probe&kcpAskSend != 0 {
		writeSeg(kcpSegment{conv: k.conv, streamID: k.streamID, cmd: kcpCmdWask, wnd: wnd, una: una})
	}
	if k.probe&kcpAskTell != 0 {
		writeSeg(kcpSegment{conv: k.conv, streamID: k.streamID, cmd: kcpCmdWins, wnd: wnd, una: una})
	}
	k.probe = 0

	// Compute effective congestion window.
	cwnd := minU32(k.sndWnd, k.rmtWnd)
	if k.nocwnd == 0 {
		cwnd = minU32(k.cwnd, cwnd)
	}

	// Move segments from sndQueue to sndBuf.
	moved := 0
	for _, seg := range k.sndQueue {
		if timeDiff(k.sndNxt, k.sndUna+cwnd) >= 0 {
			break
		}
		seg.conv = k.conv
		seg.streamID = k.streamID
		seg.cmd = kcpCmdPush
		seg.wnd = wnd
		seg.ts = current
		seg.sn = k.sndNxt
		seg.una = una
		seg.rto = uint32(k.rxRTO)
		seg.resendts = current
		k.sndNxt++
		k.sndBuf = append(k.sndBuf, seg)
		moved++
	}
	if moved > 0 {
		k.sndQueue = k.sndQueue[moved:]
	}

	resent := uint32(0xffffffff)
	if k.fastResend > 0 {
		resent = uint32(k.fastResend)
	}
	rtomin := uint32(0)
	if k.nodelay == 0 {
		rtomin = uint32(k.rxRTO) >> 3
	}

	lost := false
	change := false
	for i := range k.sndBuf {
		seg := &k.sndBuf[i]
		needSend := false
		if seg.xmit == 0 {
			needSend = true
			seg.xmit++
			seg.rto = uint32(k.rxRTO)
			seg.resendts = current + seg.rto + rtomin
		} else if timeDiff(current, seg.resendts) >= 0 {
			needSend = true
			seg.xmit++
			if k.nodelay == 0 {
				seg.rto += uint32(maxInt32(int32(seg.rto), k.rxRTO))
			} else {
				step := seg.rto
				if k.nodelay < 2 {
					step = uint32(k.rxRTO)
				}
				seg.rto += step / 2
			}
			seg.resendts = current + seg.rto
			lost = true
		} else if seg.fastack >= resent && seg.xmit <= kcpFastAckLm {
			needSend = true
			seg.xmit++
			seg.fastack = 0
			seg.resendts = current + seg.rto
			change = true
		}
		if needSend {
			seg.ts = current
			seg.wnd = wnd
			seg.una = una
			k.sentPackets++
			if seg.xmit > 1 {
				k.lostPackets++
			}
			writeSeg(*seg)
			if seg.xmit == 1 && k.dupCount > 1 {
				for d := uint8(1); d < k.dupCount; d++ {
					writeSeg(*seg)
				}
			}
			if seg.xmit >= k.deadLink {
				k.state = 0xffffffff
			}
		}
	}
	emit()

	if change {
		inflight := k.sndNxt - k.sndUna
		k.ssthresh = inflight / 2
		if k.ssthresh < 2 {
			k.ssthresh = 2
		}
		k.cwnd = k.ssthresh + resent
		k.incr = k.cwnd * k.mss
	}
	if lost {
		k.ssthresh = cwnd / 2
		if k.ssthresh < 2 {
			k.ssthresh = 2
		}
		k.cwnd = 1
		k.incr = k.mss
	}
	if k.cwnd < 1 {
		k.cwnd = 1
		k.incr = k.mss
	}
}

func timeDiff(later, earlier uint32) int32 {
	return int32(later - earlier)
}

func minU32(a, b uint32) uint32 {
	if a < b {
		return a
	}
	return b
}

func maxInt32(a, b int32) int32 {
	if a > b {
		return a
	}
	return b
}

func clampInt32(v, lo, hi int32) int32 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

const (
	kcpMaxWriteChunk   = 1200
	kcpMultiLinkTag    = 0xc0
	kcpMultiLinkHdrLen = 11
)

var multiLinkSessionSeq atomic.Uint32

// KCPConn wraps a UDPSession and a KCP state machine into a net.Conn.
type KCPConn struct {
	udp *UDPSession
	kcp *KCP

	mu        sync.Mutex
	closed    bool
	remoteEOF bool
	sendSeq   uint32
	readDead  time.Time
	leftover  []byte

	readCh chan struct{}
	done   chan struct{}
	once   sync.Once
	wg     sync.WaitGroup
}

// DialDataKCP opens a UDP data tunnel with KCP enabled using the verified
// arm64 MultiLinkUdpOverTcp wire format, tunes KCP for low-latency gaming,
// and starts background update/read goroutines.
func DialDataKCP(ctx context.Context, addr string, opt *DataOption) (*KCPConn, *DataAck, error) {
	if opt == nil {
		return nil, nil, errors.New("qyproto: nil DataOption")
	}
	cloned := *opt
	cloned.KCP = true
	cloned.KCPFully = true
	cloned.DstProtoType = 2
	cloned.TCPOverUDP = false
	if cloned.MultiLinkDataSessionID == 0 {
		sid := multiLinkSessionSeq.Add(1)
		if sid == 0 {
			sid = multiLinkSessionSeq.Add(1)
		}
		cloned.MultiLinkDataSessionID = sid
	}
	if cloned.KCPConv == 0 {
		var b [4]byte
		_, _ = rand.Read(b[:])
		cloned.KCPConv = binary.LittleEndian.Uint32(b[:])
		if cloned.KCPConv == 0 {
			cloned.KCPConv = 1
		}
	}

	udp, ack, err := DialDataUDPVers(ctx, addr, DataVerXOR7, &cloned)
	if err != nil {
		return nil, ack, err
	}

	conv := cloned.KCPConv
	if ack != nil && ack.Option != nil && ack.Option.KCPConv != 0 {
		conv = ack.Option.KCPConv
	}

	c := &KCPConn{
		udp:    udp,
		readCh: make(chan struct{}, 1),
		done:   make(chan struct{}),
	}
	// MultiLinkUdpOverTcp::initial executes rev(conv) before ikcp_create_proxy.
	c.kcp = NewKCP(bits.ReverseBytes32(conv), func(pkt []byte) {
		_, _ = udp.WriteRaw(pkt)
	})
	c.kcp.SetStreamID(0)
	// Low-stall gaming tuning: nodelay=1, interval=10, resend=2 (faster recovery), nc=1, wnd=1024x1024.
	c.kcp.NoDelay(1, 10, 2, 1)
	c.kcp.WndSize(1024, 1024)
	c.kcp.SetMTU(1300)
	c.kcp.Update(nowMS())

	c.wg.Add(2)
	go c.updateLoop()
	go c.readLoop()
	return c, ack, nil
}

func nowMS() uint32 {
	return uint32(time.Now().UnixMilli())
}

func (c *KCPConn) notifyRead() {
	select {
	case c.readCh <- struct{}{}:
	default:
	}
}

func (c *KCPConn) updateLoop() {
	defer c.wg.Done()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-c.done:
			return
		case <-ticker.C:
			c.mu.Lock()
			if c.closed {
				c.mu.Unlock()
				return
			}
			c.kcp.Update(nowMS())
			c.mu.Unlock()
		}
	}
}

func (c *KCPConn) readLoop() {
	defer c.wg.Done()
	buf := make([]byte, udpMaxDatagramSize)
	for {
		n, err := c.udp.ReadRaw(buf)
		if err != nil {
			select {
			case <-c.done:
				return
			default:
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					continue
				}
				_ = c.Close()
				return
			}
		}
		c.mu.Lock()
		if !c.closed {
			c.kcp.Input(buf[:n])
			if len(c.kcp.ackList) > 0 {
				c.kcp.FlushNow(nowMS())
			}
			if c.kcp.PeekSize() >= 0 {
				c.notifyRead()
			}
		}
		c.mu.Unlock()
	}
}

// Read implements net.Conn.
func (c *KCPConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		c.mu.Lock()
		if len(c.leftover) > 0 {
			n := copy(p, c.leftover)
			c.leftover = c.leftover[n:]
			c.mu.Unlock()
			return n, nil
		}
		if c.remoteEOF {
			c.mu.Unlock()
			return 0, io.EOF
		}
		if sz := c.kcp.PeekSize(); sz >= 0 {
			tmp := make([]byte, sz)
			n := c.kcp.Recv(tmp)
			if n < 0 {
				c.mu.Unlock()
				continue
			}
			msg := tmp[:n]
			if len(msg) >= kcpMultiLinkHdrLen && msg[0] == kcpMultiLinkTag {
				payload := msg[kcpMultiLinkHdrLen:]
				if len(payload) == 0 {
					c.mu.Unlock()
					continue
				}
				copied := copy(p, payload)
				if copied < len(payload) {
					c.leftover = payload[copied:]
				}
				c.mu.Unlock()
				return copied, nil
			}
			if len(msg) >= DataHeaderSize && msg[0] == DataMagic0 && msg[1] == DataMagic1 && msg[2] == DataMagic2 {
				bodyLen := int(binary.BigEndian.Uint16(msg[4:6]))
				if bodyLen > len(msg)-DataHeaderSize {
					bodyLen = len(msg) - DataHeaderSize
				}
				body := msg[DataHeaderSize : DataHeaderSize+bodyLen]
				XORCPLDataPayload(msg[3], msg[4], msg[5], body)
				var ack DataAck
				if uerr := ack.Unmarshal(body); uerr == nil && ack.Error != nil && ack.Error.Code != 0 {
					c.remoteEOF = true
					c.mu.Unlock()
					return 0, io.EOF
				}
				c.mu.Unlock()
				continue
			}
			copied := copy(p, msg)
			if copied < len(msg) {
				c.leftover = msg[copied:]
			}
			c.mu.Unlock()
			return copied, nil
		}
		if c.closed {
			c.mu.Unlock()
			return 0, io.EOF
		}
		deadline := c.readDead
		c.mu.Unlock()

		if !deadline.IsZero() {
			wait := time.Until(deadline)
			if wait <= 0 {
				return 0, errTimeout{}
			}
			timer := time.NewTimer(wait)
			select {
			case <-c.done:
				timer.Stop()
				return 0, io.EOF
			case <-c.readCh:
				timer.Stop()
			case <-timer.C:
				return 0, errTimeout{}
			}
		} else {
			select {
			case <-c.done:
				return 0, io.EOF
			case <-c.readCh:
			}
		}
	}
}

// Write implements net.Conn.
func (c *KCPConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return 0, net.ErrClosed
	}
	for rem := p; len(rem) > 0; {
		chunk := rem
		if len(chunk) > kcpMaxWriteChunk {
			chunk = rem[:kcpMaxWriteChunk]
		}
		frame := make([]byte, kcpMultiLinkHdrLen+len(chunk))
		frame[0] = kcpMultiLinkTag
		binary.BigEndian.PutUint32(frame[1:5], c.sendSeq)
		copy(frame[kcpMultiLinkHdrLen:], chunk)
		c.sendSeq++
		if rc := c.kcp.Send(frame); rc < 0 {
			return 0, errors.New("qyproto: KCP send failed")
		}
		rem = rem[len(chunk):]
	}
	c.kcp.FlushNow(nowMS())
	return len(p), nil
}

// SRTT returns the current KCP smoothed round-trip time.
func (c *KCPConn) SRTT() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.kcp.SRTT()
}

// Close stops background loops and closes the underlying UDP session.
func (c *KCPConn) Close() error {
	if c == nil {
		return nil
	}
	var err error
	c.once.Do(func() {
		c.mu.Lock()
		c.closed = true
		c.mu.Unlock()
		close(c.done)
		err = c.udp.Close()
		c.wg.Wait()
	})
	return err
}

func (c *KCPConn) LocalAddr() net.Addr  { return c.udp.LocalAddr() }
func (c *KCPConn) RemoteAddr() net.Addr { return c.udp.RemoteAddr() }

func (c *KCPConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	return c.SetWriteDeadline(t)
}

func (c *KCPConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDead = t
	c.mu.Unlock()
	c.notifyRead()
	return nil
}

func (c *KCPConn) SetWriteDeadline(t time.Time) error {
	return c.udp.SetWriteDeadline(t)
}

type errTimeout struct{}

func (errTimeout) Error() string   { return "qyproto: KCP i/o timeout" }
func (errTimeout) Timeout() bool   { return true }
func (errTimeout) Temporary() bool { return true }
