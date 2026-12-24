package qyproto

import "fmt"

// DataChannelProtocol messages matching _InternalSerialize in libproxy.so.

type DataOption struct {
	ConnectID              string // field 1
	Token                  string // field 2
	SrcIP                  string // field 3
	SrcPort                uint32 // field 4
	DstIP                  string // field 5
	DstPort                uint32 // field 6
	RoamHandle             uint32 // field 7
	Confuse                []byte // field 8
	MTU                    uint32 // field 9
	ICMP                   bool   // field 10
	Area                   string // field 11
	KCPDrop                bool   // field 12
	MTUDiscover            bool   // field 13
	MultiLinkDataSessionID uint32 // field 14
	KCPFully               bool   // field 15
	KCPConv                uint32 // field 16
	KCP                    bool   // field 17
	QUIC                   bool   // field 18
	QUICConv               uint32 // field 19
	TCPOverUDP             bool   // field 20
	TCPOverICMP            bool   // field 21
	UDPTunnel              bool   // field 22
	UDPTunnelFully         bool   // field 23
	UDPTunnelDispose       bool   // field 24
	UDPTunnelClient        bool   // field 25
	UDPTunnelOverKCP       bool   // field 26
	UDPTunnelOverQUIC      bool   // field 27
	DstHostType            uint32 // field 28
	KCPTunnelExtend        bool   // field 31
	DstProtoType           uint32 // field 33
}

func (m *DataOption) Marshal() []byte {
	if m == nil {
		return nil
	}
	var b []byte
	b = appendStringField(b, 1, m.ConnectID)
	b = appendStringField(b, 2, m.Token)
	b = appendStringField(b, 3, m.SrcIP)
	b = appendUint32Field(b, 4, m.SrcPort)
	b = appendStringField(b, 5, m.DstIP)
	b = appendUint32Field(b, 6, m.DstPort)
	b = appendUint32Field(b, 7, m.RoamHandle)
	b = appendBytesField(b, 8, m.Confuse)
	b = appendUint32Field(b, 9, m.MTU)
	b = appendBoolField(b, 10, m.ICMP)
	b = appendStringField(b, 11, m.Area)
	b = appendBoolField(b, 12, m.KCPDrop)
	b = appendBoolField(b, 13, m.MTUDiscover)
	b = appendUint32Field(b, 14, m.MultiLinkDataSessionID)
	b = appendBoolField(b, 15, m.KCPFully)
	b = appendUint32Field(b, 16, m.KCPConv)
	b = appendBoolField(b, 17, m.KCP)
	b = appendBoolField(b, 18, m.QUIC)
	b = appendUint32Field(b, 19, m.QUICConv)
	b = appendBoolField(b, 20, m.TCPOverUDP)
	b = appendBoolField(b, 21, m.TCPOverICMP)
	b = appendBoolField(b, 22, m.UDPTunnel)
	b = appendBoolField(b, 23, m.UDPTunnelFully)
	b = appendBoolField(b, 24, m.UDPTunnelDispose)
	b = appendBoolField(b, 25, m.UDPTunnelClient)
	b = appendBoolField(b, 26, m.UDPTunnelOverKCP)
	b = appendBoolField(b, 27, m.UDPTunnelOverQUIC)
	b = appendUint32Field(b, 28, m.DstHostType)
	b = appendBoolField(b, 31, m.KCPTunnelExtend)
	b = appendUint32Field(b, 33, m.DstProtoType)
	return b
}

func (m *DataOption) Unmarshal(b []byte) error {
	for len(b) > 0 {
		num, wt, n, err := consumeTag(b)
		if err != nil {
			return err
		}
		b = b[n:]
		switch num {
		case 1:
			raw, bn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			m.ConnectID = string(raw)
			b = b[bn:]
		case 2:
			raw, bn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			m.Token = string(raw)
			b = b[bn:]
		case 3:
			raw, bn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			m.SrcIP = string(raw)
			b = b[bn:]
		case 4:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.SrcPort = uint32(v)
			b = b[vn:]
		case 5:
			raw, bn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			m.DstIP = string(raw)
			b = b[bn:]
		case 6:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.DstPort = uint32(v)
			b = b[vn:]
		case 7:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.RoamHandle = uint32(v)
			b = b[vn:]
		case 8:
			raw, bn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			m.Confuse = append([]byte(nil), raw...)
			b = b[bn:]
		case 9:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.MTU = uint32(v)
			b = b[vn:]
		case 10:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.ICMP = v != 0
			b = b[vn:]
		case 11:
			raw, bn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			m.Area = string(raw)
			b = b[bn:]
		case 12:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.KCPDrop = v != 0
			b = b[vn:]
		case 13:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.MTUDiscover = v != 0
			b = b[vn:]
		case 14:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.MultiLinkDataSessionID = uint32(v)
			b = b[vn:]
		case 15:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.KCPFully = v != 0
			b = b[vn:]
		case 16:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.KCPConv = uint32(v)
			b = b[vn:]
		case 17:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.KCP = v != 0
			b = b[vn:]
		case 18:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.QUIC = v != 0
			b = b[vn:]
		case 19:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.QUICConv = uint32(v)
			b = b[vn:]
		case 20:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.TCPOverUDP = v != 0
			b = b[vn:]
		case 21:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.TCPOverICMP = v != 0
			b = b[vn:]
		case 22:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.UDPTunnel = v != 0
			b = b[vn:]
		case 23:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.UDPTunnelFully = v != 0
			b = b[vn:]
		case 24:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.UDPTunnelDispose = v != 0
			b = b[vn:]
		case 25:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.UDPTunnelClient = v != 0
			b = b[vn:]
		case 26:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.UDPTunnelOverKCP = v != 0
			b = b[vn:]
		case 27:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.UDPTunnelOverQUIC = v != 0
			b = b[vn:]
		case 28:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.DstHostType = uint32(v)
			b = b[vn:]
		case 31:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.KCPTunnelExtend = v != 0
			b = b[vn:]
		case 33:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.DstProtoType = uint32(v)
			b = b[vn:]
		default:
			sn, err := skipField(b, wt)
			if err != nil {
				return err
			}
			b = b[sn:]
		}
	}
	return nil
}

type DataAck struct {
	Error  *DataError  // field 1
	Option *DataOption // field 2
}

func (m *DataAck) Marshal() []byte {
	if m == nil {
		return nil
	}
	var b []byte
	if m.Error != nil {
		b = appendMessageField(b, 1, m.Error.Marshal())
	}
	if m.Option != nil {
		b = appendMessageField(b, 2, m.Option.Marshal())
	}
	return b
}

func (m *DataAck) Unmarshal(b []byte) error {
	for len(b) > 0 {
		num, wt, n, err := consumeTag(b)
		if err != nil {
			return err
		}
		b = b[n:]
		switch num {
		case 1:
			raw, bn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			var sub DataError
			if err := sub.Unmarshal(raw); err != nil {
				return err
			}
			m.Error = &sub
			b = b[bn:]
		case 2:
			raw, bn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			var sub DataOption
			if err := sub.Unmarshal(raw); err != nil {
				return err
			}
			m.Option = &sub
			b = b[bn:]
		default:
			sn, err := skipField(b, wt)
			if err != nil {
				return err
			}
			b = b[sn:]
		}
	}
	return nil
}

type DataError struct {
	Code        uint32 // field 1
	Msg         string // field 2
	ConnErrCode uint32 // field 3
	ConnectID   string // field 4
	SessionID   string // field 5
	Username    string // field 6
	DevType     string // field 7
	GameID      string // field 8
	AreaID      uint32 // field 9
	DevSN       string // field 10
	DstIP       string // field 11
	DstPort     uint32 // field 12
}

func (m *DataError) Error() string {
	if m == nil {
		return ""
	}
	return fmt.Sprintf("qyproto data error %d (conn=%d): %s", m.Code, m.ConnErrCode, m.Msg)
}

func (m *DataError) Marshal() []byte {
	if m == nil {
		return nil
	}
	var b []byte
	b = appendUint32Field(b, 1, m.Code)
	b = appendStringField(b, 2, m.Msg)
	b = appendUint32Field(b, 3, m.ConnErrCode)
	b = appendStringField(b, 4, m.ConnectID)
	b = appendStringField(b, 5, m.SessionID)
	b = appendStringField(b, 6, m.Username)
	b = appendStringField(b, 7, m.DevType)
	b = appendStringField(b, 8, m.GameID)
	b = appendUint32Field(b, 9, m.AreaID)
	b = appendStringField(b, 10, m.DevSN)
	b = appendStringField(b, 11, m.DstIP)
	b = appendUint32Field(b, 12, m.DstPort)
	return b
}

func (m *DataError) Unmarshal(b []byte) error {
	for len(b) > 0 {
		num, wt, n, err := consumeTag(b)
		if err != nil {
			return err
		}
		b = b[n:]
		switch num {
		case 1:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.Code = uint32(v)
			b = b[vn:]
		case 2:
			raw, bn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			m.Msg = string(raw)
			b = b[bn:]
		case 3:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.ConnErrCode = uint32(v)
			b = b[vn:]
		case 4:
			raw, bn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			m.ConnectID = string(raw)
			b = b[bn:]
		case 5:
			raw, bn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			m.SessionID = string(raw)
			b = b[bn:]
		case 6:
			raw, bn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			m.Username = string(raw)
			b = b[bn:]
		case 7:
			raw, bn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			m.DevType = string(raw)
			b = b[bn:]
		case 8:
			raw, bn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			m.GameID = string(raw)
			b = b[bn:]
		case 9:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.AreaID = uint32(v)
			b = b[vn:]
		case 10:
			raw, bn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			m.DevSN = string(raw)
			b = b[bn:]
		case 11:
			raw, bn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			m.DstIP = string(raw)
			b = b[bn:]
		case 12:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.DstPort = uint32(v)
			b = b[vn:]
		default:
			sn, err := skipField(b, wt)
			if err != nil {
				return err
			}
			b = b[sn:]
		}
	}
	return nil
}
