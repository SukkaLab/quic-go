package ackhandler

import (
	"testing"
	"time"

	pubcongestion "github.com/SukkaLab/quic-go/congestion"
	"github.com/SukkaLab/quic-go/internal/monotime"
	"github.com/SukkaLab/quic-go/internal/protocol"
	"github.com/SukkaLab/quic-go/internal/utils"
	"github.com/SukkaLab/quic-go/internal/wire"
)

type recordingCC struct {
	rtt       pubcongestion.RTTStatsProvider
	inFlight  func() pubcongestion.ByteCount
	cwnd      pubcongestion.ByteCount
	maxDgram  pubcongestion.ByteCount
	sent      []sentRecord
	events    []eventRecord
	cwndLimit int
	spurious  []pubcongestion.PacketNumber
}

type sentRecord struct {
	space        pubcongestion.PacketNumberSpace
	pn           pubcongestion.PacketNumber
	bytes        pubcongestion.ByteCount
	retransmit   bool
	bytesInFlt   pubcongestion.ByteCount
	liveInFlight pubcongestion.ByteCount
}

type eventRecord struct {
	space         pubcongestion.PacketNumberSpace
	priorInFlight pubcongestion.ByteCount
	bytesInFlight pubcongestion.ByteCount
	acked         []pubcongestion.AckedPacketInfo
	lost          []pubcongestion.LostPacketInfo
	ecn           bool
}

func (r *recordingCC) TimeUntilSend() pubcongestion.Time             { return 0 }
func (r *recordingCC) HasPacingBudget(pubcongestion.Time) bool       { return true }
func (r *recordingCC) CanSend(inFlight pubcongestion.ByteCount) bool { return inFlight < r.cwnd }
func (r *recordingCC) GetCongestionWindow() pubcongestion.ByteCount  { return r.cwnd }
func (r *recordingCC) MaybeExitSlowStart()                           {}
func (r *recordingCC) OnPacketSent(pubcongestion.Time, pubcongestion.PacketNumber, pubcongestion.ByteCount, bool) {
}
func (r *recordingCC) OnPacketAcked(pubcongestion.PacketNumber, pubcongestion.ByteCount) {}
func (r *recordingCC) OnCongestionEvent(pubcongestion.PacketNumber)                      {}
func (r *recordingCC) OnSpuriousLoss(pn pubcongestion.PacketNumber) {
	r.spurious = append(r.spurious, pn)
}
func (r *recordingCC) SetMaxDatagramSize(s pubcongestion.ByteCount) { r.maxDgram = s }

func (r *recordingCC) OnPacketSentEx(
	_ pubcongestion.Time,
	space pubcongestion.PacketNumberSpace,
	pn pubcongestion.PacketNumber,
	bytes pubcongestion.ByteCount,
	retransmit bool,
	bytesInFlight pubcongestion.ByteCount,
) {
	r.sent = append(r.sent, sentRecord{
		space:        space,
		pn:           pn,
		bytes:        bytes,
		retransmit:   retransmit,
		bytesInFlt:   bytesInFlight,
		liveInFlight: r.inFlight(),
	})
}

func (r *recordingCC) OnCongestionEventEx(
	space pubcongestion.PacketNumberSpace,
	priorInFlight, bytesInFlight pubcongestion.ByteCount,
	_ pubcongestion.Time,
	acked []pubcongestion.AckedPacketInfo,
	lost []pubcongestion.LostPacketInfo,
	ecn bool,
) {
	a := append([]pubcongestion.AckedPacketInfo(nil), acked...)
	l := append([]pubcongestion.LostPacketInfo(nil), lost...)
	r.events = append(r.events, eventRecord{
		space:         space,
		priorInFlight: priorInFlight,
		bytesInFlight: bytesInFlight,
		acked:         a,
		lost:          l,
		ecn:           ecn,
	})
}

func (r *recordingCC) OnCwndLimited() { r.cwndLimit++ }

func TestCongestionFactoryBatchedEventsAndMigration(t *testing.T) {
	var created []*recordingCC
	factory := func(rtt pubcongestion.RTTStatsProvider, initialMaxDatagramSize pubcongestion.ByteCount, inFlight func() pubcongestion.ByteCount) pubcongestion.CongestionControl {
		cc := &recordingCC{
			rtt:      rtt,
			inFlight: inFlight,
			cwnd:     4 * initialMaxDatagramSize,
			maxDgram: initialMaxDatagramSize,
		}
		created = append(created, cc)
		return cc
	}

	rttStats := utils.NewRTTStats()
	var connStats utils.ConnectionStats
	sph := NewSentPacketHandlerWithCongestion(
		0,
		protocol.InitialPacketSize,
		rttStats,
		&connStats,
		true,
		false,
		nil,
		protocol.PerspectiveClient,
		nil,
		utils.DefaultLogger,
		factory,
	)

	if len(created) != 1 {
		t.Fatalf("expected 1 congestion controller created, got %d", len(created))
	}
	cc := created[0]

	now := monotime.Now()
	// Send an Initial packet and drop Initial keys to verify live inFlight() stays accurate.
	sph.SentPacket(now, 0, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PingFrame{}}}, protocol.EncryptionInitial, protocol.ECNNon, 1200, false, false)
	if cc.inFlight() != 1200 {
		t.Fatalf("inFlight after Initial send = %d, want 1200", cc.inFlight())
	}
	sph.DropPackets(protocol.EncryptionInitial, now.Add(time.Millisecond))
	if cc.inFlight() != 0 {
		t.Fatalf("inFlight after DropPackets = %d, want 0", cc.inFlight())
	}

	// Send 5 1-RTT packets (pn 1..5); pn 4 fills cwnd so SendMode triggers OnCwndLimited.
	for pn := protocol.PacketNumber(1); pn <= 5; pn++ {
		tSend := now.Add(time.Duration(pn) * time.Millisecond)
		sph.SentPacket(tSend, pn, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PingFrame{}}}, protocol.Encryption1RTT, protocol.ECNNon, 1280, false, false)
	}
	if mode := sph.SendMode(now.Add(10 * time.Millisecond)); mode != SendAck {
		t.Fatalf("SendMode when cwnd full = %v, want SendAck", mode)
	}
	if cc.cwndLimit != 1 {
		t.Fatalf("OnCwndLimited count = %d, want 1", cc.cwndLimit)
	}

	// ACK packets 2..5 (leaving pn 1 behind by >= 3 packets -> declared lost in the same ACK frame).
	ack := &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 2, Largest: 5}}}
	acked1RTT, err := sph.ReceivedAck(ack, protocol.Encryption1RTT, now.Add(50*time.Millisecond))
	if err != nil {
		t.Fatalf("ReceivedAck: %v", err)
	}
	if !acked1RTT {
		t.Fatal("expected acked1RTT = true")
	}
	if len(cc.events) != 1 {
		t.Fatalf("expected 1 batched OnCongestionEventEx call, got %d", len(cc.events))
	}
	ev := cc.events[0]
	if ev.space != pubcongestion.PacketNumberSpaceAppData {
		t.Fatalf("event space = %v, want AppData", ev.space)
	}
	if ev.priorInFlight != 5*1280 || ev.bytesInFlight != 0 {
		t.Fatalf("inFlight transition = %d -> %d, want %d -> 0", ev.priorInFlight, ev.bytesInFlight, 5*1280)
	}
	if len(ev.acked) != 4 || len(ev.lost) != 1 || ev.lost[0].PacketNumber != 1 {
		t.Fatalf("batched event acked=%d lost=%+v, want 4 acked and pn 1 lost", len(ev.acked), ev.lost)
	}

	// Spurious loss when pn 1 arrives in a later ACK.
	ack2 := &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 1, Largest: 5}}}
	if _, err := sph.ReceivedAck(ack2, protocol.Encryption1RTT, now.Add(60*time.Millisecond)); err != nil {
		t.Fatalf("ReceivedAck spurious: %v", err)
	}
	if len(cc.spurious) != 1 || cc.spurious[0] != 1 {
		t.Fatalf("spurious losses = %v, want [1]", cc.spurious)
	}

	// Path migration must invoke the factory again to create a fresh controller.
	sph.MigratedPath(now.Add(100*time.Millisecond), 1200)
	if len(created) != 2 {
		t.Fatalf("expected factory called again on MigratedPath, got %d instances", len(created))
	}
	if created[1].maxDgram != 1200 {
		t.Fatalf("migrated CC maxDgram = %d, want 1200", created[1].maxDgram)
	}
}
