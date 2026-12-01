package congestion

import (
	"time"

	"github.com/SukkaLab/quic-go/internal/monotime"
	"github.com/SukkaLab/quic-go/internal/protocol"
)

type (
	ByteCount         = protocol.ByteCount
	PacketNumber      = protocol.PacketNumber
	PacketNumberSpace = protocol.PacketNumberSpace
	Time              = monotime.Time
)

const (
	PacketNumberSpaceInitial   = protocol.PacketNumberSpaceInitial
	PacketNumberSpaceHandshake = protocol.PacketNumberSpaceHandshake
	PacketNumberSpaceAppData   = protocol.PacketNumberSpaceAppData

	InitialPacketSize          = protocol.InitialPacketSize
	MinInitialPacketSize       = protocol.MinInitialPacketSize
	MaxPacketBufferSize        = protocol.MaxPacketBufferSize
	MaxCongestionWindowPackets = protocol.MaxCongestionWindowPackets
	PacketsPerConnectionID     = protocol.PacketsPerConnectionID
	InvalidPacketNumber        = protocol.InvalidPacketNumber

	MinPacingDelay = time.Millisecond
)

// Now returns the current monotonic timestamp matching the clock used by quic-go.
func Now() Time {
	return monotime.Now()
}

// AckedPacketInfo describes one acknowledged congestion-controlled packet in an ACK frame.
type AckedPacketInfo struct {
	PacketNumber PacketNumber
	BytesAcked   ByteCount
	SendTime     Time
}

// LostPacketInfo describes one lost congestion-controlled packet.
type LostPacketInfo struct {
	PacketNumber PacketNumber
	BytesLost    ByteCount
	SendTime     Time
}

// RTTStatsProvider exposes connection round-trip time estimates to congestion controllers.
type RTTStatsProvider interface {
	HasMeasurement() bool
	MinRTT() time.Duration
	LatestRTT() time.Duration
	SmoothedRTT() time.Duration
	MeanDeviation() time.Duration
	MaxAckDelay() time.Duration
	PTO(includeMaxAckDelay bool) time.Duration
}

// CongestionControl is the base congestion controller interface matching quic-go's SendAlgorithm.
type CongestionControl interface {
	TimeUntilSend() Time
	HasPacingBudget(now Time) bool
	OnPacketSent(sentTime Time, packetNumber PacketNumber, bytes ByteCount, isRetransmittable bool)
	CanSend(bytesInFlight ByteCount) bool
	GetCongestionWindow() ByteCount
	MaybeExitSlowStart()
	OnPacketAcked(number PacketNumber, priorInFlight ByteCount)
	OnCongestionEvent(number PacketNumber)
	OnSpuriousLoss(number PacketNumber)
	SetMaxDatagramSize(ByteCount)
}

// CongestionControlEx extends CongestionControl with per-ACK-frame batched
// acknowledgment/loss/ECN events, packet-number-space awareness, and cwnd-limited signals.
// Controllers implementing CongestionControlEx receive OnPacketSentEx and OnCongestionEventEx
// instead of per-packet OnPacketSent/OnPacketAcked/OnCongestionEvent calls.
type CongestionControlEx interface {
	CongestionControl
	OnPacketSentEx(sentTime Time, space PacketNumberSpace, packetNumber PacketNumber, bytes ByteCount, isRetransmittable bool, bytesInFlight ByteCount)
	OnCongestionEventEx(space PacketNumberSpace, priorInFlight, bytesInFlight ByteCount, eventTime Time, ackedPackets []AckedPacketInfo, lostPackets []LostPacketInfo, ecnCongested bool)
	OnCwndLimited()
}

// Factory constructs a congestion controller for a connection or migrated path.
// inFlight returns quic-go's authoritative bytes-in-flight count.
type Factory func(rtt RTTStatsProvider, initialMaxDatagramSize ByteCount, inFlight func() ByteCount) CongestionControl
