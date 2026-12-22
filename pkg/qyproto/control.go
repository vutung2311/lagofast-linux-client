package qyproto

import "fmt"

// ControlChannelProtocol messages matching _InternalSerialize in libproxy.so.

type Connect struct {
	Type        uint32      // field 1 (ConnectType enum)
	Version     string      // field 2
	UserInfo    *UserInfo   // field 3
	ClientInfo  *ClientInfo // field 4
	ConnectInfo *ConnectInfo // field 5
	ConfigInfo  *ConfigInfo // field 6
	NodeList    *NodeList   // field 7
	AuthType    uint32      // field 9 (AuthType enum)
}

func (m *Connect) Marshal() []byte {
	if m == nil {
		return nil
	}
	var b []byte
	b = appendUint32Field(b, 1, m.Type)
	b = appendStringField(b, 2, m.Version)
	if m.UserInfo != nil {
		b = appendMessageField(b, 3, m.UserInfo.Marshal())
	}
	if m.ClientInfo != nil {
		b = appendMessageField(b, 4, m.ClientInfo.Marshal())
	}
	if m.ConnectInfo != nil {
		b = appendMessageField(b, 5, m.ConnectInfo.Marshal())
	}
	if m.ConfigInfo != nil {
		b = appendMessageField(b, 6, m.ConfigInfo.Marshal())
	}
	if m.NodeList != nil {
		b = appendMessageField(b, 7, m.NodeList.Marshal())
	}
	b = appendUint32Field(b, 9, m.AuthType)
	return b
}

func (m *Connect) Unmarshal(b []byte) error {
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
			m.Type = uint32(v)
			b = b[vn:]
		case 2:
			raw, bn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			m.Version = string(raw)
			b = b[bn:]
		case 3:
			raw, bn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			var sub UserInfo
			if err := sub.Unmarshal(raw); err != nil {
				return err
			}
			m.UserInfo = &sub
			b = b[bn:]
		case 4:
			raw, bn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			var sub ClientInfo
			if err := sub.Unmarshal(raw); err != nil {
				return err
			}
			m.ClientInfo = &sub
			b = b[bn:]
		case 5:
			raw, bn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			var sub ConnectInfo
			if err := sub.Unmarshal(raw); err != nil {
				return err
			}
			m.ConnectInfo = &sub
			b = b[bn:]
		case 6:
			raw, bn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			var sub ConfigInfo
			if err := sub.Unmarshal(raw); err != nil {
				return err
			}
			m.ConfigInfo = &sub
			b = b[bn:]
		case 7:
			raw, bn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			var sub NodeList
			if err := sub.Unmarshal(raw); err != nil {
				return err
			}
			m.NodeList = &sub
			b = b[bn:]
		case 9:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.AuthType = uint32(v)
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

type ConnectAck struct {
	Type         uint32        // field 1
	NodeID       uint32        // field 2
	ConnectID    string        // field 3
	ConfigInfo   *ConfigInfo   // field 4
	ErrorMessage *ErrorMessage // field 5
}

func (m *ConnectAck) Marshal() []byte {
	if m == nil {
		return nil
	}
	var b []byte
	b = appendUint32Field(b, 1, m.Type)
	b = appendUint32Field(b, 2, m.NodeID)
	b = appendStringField(b, 3, m.ConnectID)
	if m.ConfigInfo != nil {
		b = appendMessageField(b, 4, m.ConfigInfo.Marshal())
	}
	if m.ErrorMessage != nil {
		b = appendMessageField(b, 5, m.ErrorMessage.Marshal())
	}
	return b
}

func (m *ConnectAck) Unmarshal(b []byte) error {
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
			m.Type = uint32(v)
			b = b[vn:]
		case 2:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.NodeID = uint32(v)
			b = b[vn:]
		case 3:
			raw, bn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			m.ConnectID = string(raw)
			b = b[bn:]
		case 4:
			raw, bn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			var sub ConfigInfo
			if err := sub.Unmarshal(raw); err != nil {
				return err
			}
			m.ConfigInfo = &sub
			b = b[bn:]
		case 5:
			raw, bn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			var sub ErrorMessage
			if err := sub.Unmarshal(raw); err != nil {
				return err
			}
			m.ErrorMessage = &sub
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

type ConnectInfo struct {
	ConnectID                 string // field 1
	CleanStart                bool   // field 2
	ConnectExpiryInterval     uint32 // field 3
	LLLibVersion              string // field 4
	ServiceAbility            uint64 // field 5
	ClientServiceAbility      uint64 // field 6
	TCPMaxConnections         uint32 // field 7
	UDPMaxConnections         uint32 // field 8
	ICMPMaxConnections        uint32 // field 9
	ConnectionIdleTimeoutFast uint32 // field 10
	ConnectionIdleTimeoutUDP  uint32 // field 11
	ConnectionIdleTimeoutTCP  uint32 // field 12
	FullLinkTLS               bool   // field 13
}

func (m *ConnectInfo) Marshal() []byte {
	if m == nil {
		return nil
	}
	var b []byte
	b = appendStringField(b, 1, m.ConnectID)
	b = appendBoolField(b, 2, m.CleanStart)
	b = appendUint32Field(b, 3, m.ConnectExpiryInterval)
	b = appendStringField(b, 4, m.LLLibVersion)
	b = appendUint64Field(b, 5, m.ServiceAbility)
	b = appendUint64Field(b, 6, m.ClientServiceAbility)
	b = appendUint32Field(b, 7, m.TCPMaxConnections)
	b = appendUint32Field(b, 8, m.UDPMaxConnections)
	b = appendUint32Field(b, 9, m.ICMPMaxConnections)
	b = appendUint32Field(b, 10, m.ConnectionIdleTimeoutFast)
	b = appendUint32Field(b, 11, m.ConnectionIdleTimeoutUDP)
	b = appendUint32Field(b, 12, m.ConnectionIdleTimeoutTCP)
	b = appendBoolField(b, 13, m.FullLinkTLS)
	return b
}

func (m *ConnectInfo) Unmarshal(b []byte) error {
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
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.CleanStart = v != 0
			b = b[vn:]
		case 3:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.ConnectExpiryInterval = uint32(v)
			b = b[vn:]
		case 4:
			raw, bn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			m.LLLibVersion = string(raw)
			b = b[bn:]
		case 5:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.ServiceAbility = v
			b = b[vn:]
		case 6:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.ClientServiceAbility = v
			b = b[vn:]
		case 7:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.TCPMaxConnections = uint32(v)
			b = b[vn:]
		case 8:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.UDPMaxConnections = uint32(v)
			b = b[vn:]
		case 9:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.ICMPMaxConnections = uint32(v)
			b = b[vn:]
		case 10:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.ConnectionIdleTimeoutFast = uint32(v)
			b = b[vn:]
		case 11:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.ConnectionIdleTimeoutUDP = uint32(v)
			b = b[vn:]
		case 12:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.ConnectionIdleTimeoutTCP = uint32(v)
			b = b[vn:]
		case 13:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.FullLinkTLS = v != 0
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

type UserInfo struct {
	Username            string // field 1
	Password            string // field 2
	DevType             string // field 3
	DevSN               string // field 4
	ProductLine         string // field 5
	ClientVersion       string // field 6
	ShuntIdentifier     string // field 7
	AreaID              uint32 // field 8
	GameID              string // field 9
	GameIdentifier      string // field 10
	AuthToken           string // field 11
	TunnelName          string // field 12
	ClientMode          string // field 13
	ThirdPartyAccount   string // field 14
	ThirdPartyPassword  string // field 15
	ThirdPartyUUID      string // field 16
	ThirdPartyProtocol  string // field 17
}

func (m *UserInfo) Marshal() []byte {
	if m == nil {
		return nil
	}
	var b []byte
	b = appendStringField(b, 1, m.Username)
	b = appendStringField(b, 2, m.Password)
	b = appendStringField(b, 3, m.DevType)
	b = appendStringField(b, 4, m.DevSN)
	b = appendStringField(b, 5, m.ProductLine)
	b = appendStringField(b, 6, m.ClientVersion)
	b = appendStringField(b, 7, m.ShuntIdentifier)
	b = appendUint32Field(b, 8, m.AreaID)
	b = appendStringField(b, 9, m.GameID)
	b = appendStringField(b, 10, m.GameIdentifier)
	b = appendStringField(b, 11, m.AuthToken)
	b = appendStringField(b, 12, m.TunnelName)
	b = appendStringField(b, 13, m.ClientMode)
	b = appendStringField(b, 14, m.ThirdPartyAccount)
	b = appendStringField(b, 15, m.ThirdPartyPassword)
	b = appendStringField(b, 16, m.ThirdPartyUUID)
	b = appendStringField(b, 17, m.ThirdPartyProtocol)
	return b
}

func (m *UserInfo) Unmarshal(b []byte) error {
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
			m.Username = string(raw)
			b = b[bn:]
		case 2:
			raw, bn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			m.Password = string(raw)
			b = b[bn:]
		case 3:
			raw, bn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			m.DevType = string(raw)
			b = b[bn:]
		case 4:
			raw, bn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			m.DevSN = string(raw)
			b = b[bn:]
		case 5:
			raw, bn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			m.ProductLine = string(raw)
			b = b[bn:]
		case 6:
			raw, bn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			m.ClientVersion = string(raw)
			b = b[bn:]
		case 7:
			raw, bn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			m.ShuntIdentifier = string(raw)
			b = b[bn:]
		case 8:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.AreaID = uint32(v)
			b = b[vn:]
		case 9:
			raw, bn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			m.GameID = string(raw)
			b = b[bn:]
		case 10:
			raw, bn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			m.GameIdentifier = string(raw)
			b = b[bn:]
		case 11:
			raw, bn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			m.AuthToken = string(raw)
			b = b[bn:]
		case 12:
			raw, bn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			m.TunnelName = string(raw)
			b = b[bn:]
		case 13:
			raw, bn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			m.ClientMode = string(raw)
			b = b[bn:]
		case 14:
			raw, bn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			m.ThirdPartyAccount = string(raw)
			b = b[bn:]
		case 15:
			raw, bn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			m.ThirdPartyPassword = string(raw)
			b = b[bn:]
		case 16:
			raw, bn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			m.ThirdPartyUUID = string(raw)
			b = b[bn:]
		case 17:
			raw, bn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			m.ThirdPartyProtocol = string(raw)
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

type ClientInfo struct {
	Type    uint32 // field 1
	Version string // field 2
	NodeID  uint32 // field 3
}

func (m *ClientInfo) Marshal() []byte {
	if m == nil {
		return nil
	}
	var b []byte
	b = appendUint32Field(b, 1, m.Type)
	b = appendStringField(b, 2, m.Version)
	b = appendUint32Field(b, 3, m.NodeID)
	return b
}

func (m *ClientInfo) Unmarshal(b []byte) error {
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
			m.Type = uint32(v)
			b = b[vn:]
		case 2:
			raw, bn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			m.Version = string(raw)
			b = b[bn:]
		case 3:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.NodeID = uint32(v)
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

type ConfigInfo struct {
	MTU                   uint32   // field 1
	TCPDataPorts          []uint32 // field 2
	UDPDataPorts          []uint32 // field 3
	DNSMasqPort           uint32   // field 4
	DataToken             string   // field 5
	HeartbeatInterval     uint32   // field 6
	HeartbeatMaxTimes     uint32   // field 7
	AuthToken             string   // field 8
	UDPDataSessionTimeout uint32   // field 9
	DNSDataSessionTimeout uint32   // field 10
	TCPDataSessionTimeout uint32   // field 11
	FakeTCPDataPorts      []uint32 // field 12
	ServiceAbility        uint64   // field 13
}

func (m *ConfigInfo) Marshal() []byte {
	if m == nil {
		return nil
	}
	var b []byte
	b = appendUint32Field(b, 1, m.MTU)
	b = appendPackedUint32Field(b, 2, m.TCPDataPorts)
	b = appendPackedUint32Field(b, 3, m.UDPDataPorts)
	b = appendUint32Field(b, 4, m.DNSMasqPort)
	b = appendStringField(b, 5, m.DataToken)
	b = appendUint32Field(b, 6, m.HeartbeatInterval)
	b = appendUint32Field(b, 7, m.HeartbeatMaxTimes)
	b = appendStringField(b, 8, m.AuthToken)
	b = appendUint32Field(b, 9, m.UDPDataSessionTimeout)
	b = appendUint32Field(b, 10, m.DNSDataSessionTimeout)
	b = appendUint32Field(b, 11, m.TCPDataSessionTimeout)
	b = appendPackedUint32Field(b, 12, m.FakeTCPDataPorts)
	b = appendUint64Field(b, 13, m.ServiceAbility)
	return b
}

func (m *ConfigInfo) Unmarshal(b []byte) error {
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
			m.MTU = uint32(v)
			b = b[vn:]
		case 2:
			var pn int
			m.TCPDataPorts, pn, err = consumePackedUint32(b, wt, m.TCPDataPorts)
			if err != nil {
				return err
			}
			b = b[pn:]
		case 3:
			var pn int
			m.UDPDataPorts, pn, err = consumePackedUint32(b, wt, m.UDPDataPorts)
			if err != nil {
				return err
			}
			b = b[pn:]
		case 4:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.DNSMasqPort = uint32(v)
			b = b[vn:]
		case 5:
			raw, bn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			m.DataToken = string(raw)
			b = b[bn:]
		case 6:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.HeartbeatInterval = uint32(v)
			b = b[vn:]
		case 7:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.HeartbeatMaxTimes = uint32(v)
			b = b[vn:]
		case 8:
			raw, bn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			m.AuthToken = string(raw)
			b = b[bn:]
		case 9:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.UDPDataSessionTimeout = uint32(v)
			b = b[vn:]
		case 10:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.DNSDataSessionTimeout = uint32(v)
			b = b[vn:]
		case 11:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.TCPDataSessionTimeout = uint32(v)
			b = b[vn:]
		case 12:
			var pn int
			m.FakeTCPDataPorts, pn, err = consumePackedUint32(b, wt, m.FakeTCPDataPorts)
			if err != nil {
				return err
			}
			b = b[pn:]
		case 13:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.ServiceAbility = v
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

type NodeList struct {
	HopInfo []NodeInfo // field 1
}

func (m *NodeList) Marshal() []byte {
	if m == nil {
		return nil
	}
	var b []byte
	for i := range m.HopInfo {
		b = appendMessageField(b, 1, m.HopInfo[i].Marshal())
	}
	return b
}

func (m *NodeList) Unmarshal(b []byte) error {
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
			var info NodeInfo
			if err := info.Unmarshal(raw); err != nil {
				return err
			}
			m.HopInfo = append(m.HopInfo, info)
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

type NodeInfo struct {
	IP             string   // field 1
	Port           uint32   // field 2
	Protocol       uint32   // field 3
	Index          uint32   // field 4
	BackupTCPPorts []uint32 // field 5
	BackupUDPPorts []uint32 // field 6
	IPv6           string   // field 7
}

func (m *NodeInfo) Marshal() []byte {
	if m == nil {
		return nil
	}
	var b []byte
	b = appendStringField(b, 1, m.IP)
	b = appendUint32Field(b, 2, m.Port)
	b = appendUint32Field(b, 3, m.Protocol)
	b = appendUint32Field(b, 4, m.Index)
	b = appendPackedUint32Field(b, 5, m.BackupTCPPorts)
	b = appendPackedUint32Field(b, 6, m.BackupUDPPorts)
	b = appendStringField(b, 7, m.IPv6)
	return b
}

func (m *NodeInfo) Unmarshal(b []byte) error {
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
			m.IP = string(raw)
			b = b[bn:]
		case 2:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.Port = uint32(v)
			b = b[vn:]
		case 3:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.Protocol = uint32(v)
			b = b[vn:]
		case 4:
			v, vn, err := consumeVarint(b)
			if err != nil {
				return err
			}
			m.Index = uint32(v)
			b = b[vn:]
		case 5:
			var pn int
			m.BackupTCPPorts, pn, err = consumePackedUint32(b, wt, m.BackupTCPPorts)
			if err != nil {
				return err
			}
			b = b[pn:]
		case 6:
			var pn int
			m.BackupUDPPorts, pn, err = consumePackedUint32(b, wt, m.BackupUDPPorts)
			if err != nil {
				return err
			}
			b = b[pn:]
		case 7:
			raw, bn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			m.IPv6 = string(raw)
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

type ErrorMessage struct {
	ErrorCode uint32 // field 1
	ErrorMsg  string // field 2
}

func (m *ErrorMessage) Error() string {
	if m == nil {
		return ""
	}
	return fmt.Sprintf("qyproto control error %d: %s", m.ErrorCode, m.ErrorMsg)
}

func (m *ErrorMessage) Marshal() []byte {
	if m == nil {
		return nil
	}
	var b []byte
	b = appendUint32Field(b, 1, m.ErrorCode)
	b = appendStringField(b, 2, m.ErrorMsg)
	return b
}

func (m *ErrorMessage) Unmarshal(b []byte) error {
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
			m.ErrorCode = uint32(v)
			b = b[vn:]
		case 2:
			raw, bn, err := consumeBytes(b)
			if err != nil {
				return err
			}
			m.ErrorMsg = string(raw)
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
