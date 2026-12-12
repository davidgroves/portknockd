package tracker

import (
	"bytes"
	"container/list"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/davidgroves/portknockd/internal/capture"
	"github.com/davidgroves/portknockd/internal/config"
	"github.com/davidgroves/portknockd/internal/knock"
)

func disableHoldoff() bool {
	v := os.Getenv("PORTKNOCKD_DISABLE_HOLDOFF")
	return v == "1" || v == "true"
}

const defaultMaxSources = 10000

// Clock abstracts time for tests.
type Clock interface {
	Now() time.Time
}

type realClock struct{}

func (realClock) Now() time.Time { return time.Now() }

// Match is emitted when a full sequence is accepted.
type Match struct {
	Sequence   string
	Credential string
	Source     netip.Addr
	Step       uint64
	SetV4      string
	SetV6      string
	AllowTTL   time.Duration
}

// Event is an observational outcome for logging/metrics.
type Event struct {
	Type       string // accept | reject | progress
	Sequence   string
	Credential string
	Source     netip.Addr
	Reason     string
	Step       uint64
}

// Tracker matches knock packets against configured sequences.
type Tracker struct {
	mu         sync.Mutex
	clock      Clock
	maxSources int
	seqs       []seqState
	sources    map[netip.Addr]*sourceState
	// sourceList orders sources least- to most-recently seen (LRU eviction).
	sourceList *list.List
	// validCache is buildValid output for validCacheKey (per step-window).
	validCache    map[validKey][]validEntry
	validCacheKey string
	// used[credKey] = last accepted step
	used map[string]uint64
	// holdoffUntil[credKey] = refuse steps <= this after restart
	holdoffUntil map[string]uint64
	startedAt    time.Time
}

type seqState struct {
	cfg config.LoadedSequence
}

type sourceState struct {
	addr           netip.Addr
	elem           *list.Element
	lastPort       uint16
	lastProto      capture.Protocol
	lastPayload    []byte // capped at knock.PayloadTagLen; see lastPayloadLen
	lastPayloadLen int
	lastSeen       time.Time
	knocks         []knockObs
	activeSeq      string // sequence name being progressed, empty if none
}

type knockObs struct {
	Port     uint16
	Protocol capture.Protocol
	// Payload is capped at knock.PayloadTagLen bytes; PayloadLen is the
	// original length so signed matching still requires an exact-length tag.
	Payload    []byte
	PayloadLen int
	At         time.Time
}

// capPayload retains only the bytes needed for signed-tag matching/dedup.
func capPayload(p []byte) ([]byte, int) {
	n := len(p)
	if n > knock.PayloadTagLen {
		p = p[:knock.PayloadTagLen]
	}
	return append([]byte(nil), p...), n
}

type validKey struct {
	ports string // packed ports
	proto capture.Protocol
}

type validEntry struct {
	seqName  string
	credName string
	credKey  string
	step     uint64
	payloads [][]byte // per-knock, may be nil
	setV4    string
	setV6    string
	allowTTL time.Duration
	params   knock.Params
}

// New creates a Tracker from loaded config.
func New(cfg *config.Loaded, clock Clock) *Tracker {
	if clock == nil {
		clock = realClock{}
	}
	t := &Tracker{
		clock:        clock,
		maxSources:   defaultMaxSources,
		sources:      make(map[netip.Addr]*sourceState),
		sourceList:   list.New(),
		used:         make(map[string]uint64),
		holdoffUntil: make(map[string]uint64),
		startedAt:    clock.Now(),
	}
	t.ReplaceConfig(cfg)
	return t
}

// ReplaceConfig swaps sequence definitions, preserving used-code state.
func (t *Tracker) ReplaceConfig(cfg *config.Loaded) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.seqs = t.seqs[:0]
	for _, s := range cfg.Sequences {
		t.seqs = append(t.seqs, seqState{cfg: s})
	}
	t.validCache = nil
	t.validCacheKey = ""
	// Restart hold-off: refuse steps that could have been accepted before start.
	// Set PORTKNOCKD_DISABLE_HOLDOFF=1 for integration tests only.
	if disableHoldoff() {
		t.holdoffUntil = make(map[string]uint64)
		return
	}
	now := t.clock.Now()
	for _, s := range cfg.Sequences {
		for _, c := range s.Credentials {
			key := s.Name + "/" + c.Name
			cur := knock.Step(now, s.Params.Period)
			// Hold off through cur+skew so previously valid windows expire.
			t.holdoffUntil[key] = cur + uint64(s.Params.Skew)
		}
	}
}

// Handle processes one capture packet. Returns a Match on success and optional events.
func (t *Tracker) Handle(pkt capture.Packet) (*Match, []Event) {
	t.mu.Lock()
	defer t.mu.Unlock()

	now := t.clock.Now()
	var events []Event

	t.pruneIdle(now)

	src := t.sources[pkt.Src]
	if src == nil {
		if len(t.sources) >= t.maxSources {
			// Evict least-recently seen (front of the LRU list).
			if front := t.sourceList.Front(); front != nil {
				oldest := front.Value.(*sourceState)
				delete(t.sources, oldest.addr)
				t.sourceList.Remove(front)
			}
		}
		src = &sourceState{addr: pkt.Src}
		src.elem = t.sourceList.PushBack(src)
		t.sources[pkt.Src] = src
	} else {
		t.sourceList.MoveToBack(src.elem)
	}

	payload, payloadLen := capPayload(pkt.Payload)

	// Ignore identical consecutive packets (retransmits / bridging duplicates).
	if src.lastSeen.Add(2*time.Second).After(now) &&
		src.lastPort == pkt.DstPort &&
		src.lastProto == pkt.Protocol &&
		src.lastPayloadLen == payloadLen &&
		bytes.Equal(src.lastPayload, payload) {
		return nil, nil
	}

	// Strict contiguity: any watched packet that doesn't continue a sequence resets.
	src.lastPort = pkt.DstPort
	src.lastProto = pkt.Protocol
	src.lastPayload = payload
	src.lastPayloadLen = payloadLen
	src.lastSeen = now

	src.knocks = append(src.knocks, knockObs{
		Port:       pkt.DstPort,
		Protocol:   pkt.Protocol,
		Payload:    payload,
		PayloadLen: payloadLen,
		At:         now,
	})
	// Bound knock history.
	const maxHist = 32
	if len(src.knocks) > maxHist {
		src.knocks = src.knocks[len(src.knocks)-maxHist:]
	}

	// Deriving valid sequences costs HMACs per credential; only do it
	// when this source's recent knocks could actually complete one.
	if !t.anyWindowPossible(src, now) {
		return nil, events
	}
	valid := t.buildValid(now)

	// Try to match the longest suffix of knocks against any valid sequence.
	for _, s := range t.seqs {
		timeout := s.cfg.SequenceTimeout
		length := s.cfg.Params.Length
		if len(src.knocks) < length {
			continue
		}
		window := src.knocks[len(src.knocks)-length:]
		if now.Sub(window[0].At) > timeout {
			continue
		}
		// All knocks in window must share protocol with sequence.
		proto := capture.Protocol(s.cfg.Params.Protocol)
		okProto := true
		ports := make([]uint16, length)
		payloads := make([]knockObs, length)
		for i, k := range window {
			if k.Protocol != proto {
				okProto = false
				break
			}
			ports[i] = k.Port
			payloads[i] = k
		}
		if !okProto {
			continue
		}

		key := packPorts(ports)
		entries := valid[validKey{ports: key, proto: proto}]
		for _, e := range entries {
			if e.seqName != s.cfg.Name {
				continue
			}
			if !sourceAllowed(pkt.Src, s.cfg.AllowFrom, s.cfg.DenyFrom) {
				events = append(events, Event{
					Type: "reject", Sequence: e.seqName, Credential: e.credName,
					Source: pkt.Src, Reason: "cidr", Step: e.step,
				})
				continue
			}
			if e.params.Payload == knock.PayloadSigned {
				if !payloadsMatch(payloads, e.payloads) {
					continue
				}
			}
			credKey := e.credKey
			if last, ok := t.used[credKey]; ok && e.step <= last {
				events = append(events, Event{
					Type: "reject", Sequence: e.seqName, Credential: e.credName,
					Source: pkt.Src, Reason: "single-use", Step: e.step,
				})
				continue
			}
			if hold, ok := t.holdoffUntil[credKey]; ok && e.step <= hold {
				events = append(events, Event{
					Type: "reject", Sequence: e.seqName, Credential: e.credName,
					Source: pkt.Src, Reason: "holdoff", Step: e.step,
				})
				continue
			}

			t.used[credKey] = e.step
			src.knocks = nil
			m := &Match{
				Sequence:   e.seqName,
				Credential: e.credName,
				Source:     pkt.Src,
				Step:       e.step,
				SetV4:      e.setV4,
				SetV6:      e.setV6,
				AllowTTL:   e.allowTTL,
			}
			events = append(events, Event{
				Type: "accept", Sequence: e.seqName, Credential: e.credName,
				Source: pkt.Src, Step: e.step,
			})
			return m, events
		}
	}

	return nil, events
}

func (t *Tracker) buildValid(now time.Time) map[validKey][]validEntry {
	// Valid sequences only change when a sequence's time step rolls.
	// Cache per step-window instead of re-deriving HMACs on every packet.
	var key strings.Builder
	for _, s := range t.seqs {
		for _, c := range s.cfg.Credentials {
			fmt.Fprintf(&key, "%s/%s@%d;", s.cfg.Name, c.Name, knock.Step(now, s.cfg.Params.Period))
		}
	}
	if t.validCache != nil && t.validCacheKey == key.String() {
		return t.validCache
	}

	out := make(map[validKey][]validEntry)
	for _, s := range t.seqs {
		proto := capture.Protocol(s.cfg.Params.Protocol)
		for _, c := range s.cfg.Credentials {
			seqs, err := knock.DeriveWindow(c.Secret, s.cfg.Params, now)
			if err != nil {
				continue
			}
			for _, seq := range seqs {
				ports := make([]uint16, len(seq.Knocks))
				payloads := make([][]byte, len(seq.Knocks))
				for i, k := range seq.Knocks {
					ports[i] = k.Port
					payloads[i] = k.Payload
				}
				vk := validKey{ports: packPorts(ports), proto: proto}
				out[vk] = append(out[vk], validEntry{
					seqName:  s.cfg.Name,
					credName: c.Name,
					credKey:  s.cfg.Name + "/" + c.Name,
					step:     seq.Step,
					payloads: payloads,
					setV4:    s.cfg.SetV4,
					setV6:    s.cfg.SetV6,
					allowTTL: s.cfg.AllowTTL,
					params:   s.cfg.Params,
				})
			}
		}
	}
	t.validCache = out
	t.validCacheKey = key.String()
	return out
}

func packPorts(ports []uint16) string {
	b := make([]byte, len(ports)*2)
	for i, p := range ports {
		b[i*2] = byte(p >> 8)
		b[i*2+1] = byte(p)
	}
	return string(b)
}

func payloadsMatch(got []knockObs, want [][]byte) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		// Stored payloads are capped; require the original length to
		// match too so trailing junk after a valid tag cannot pass.
		if got[i].PayloadLen != len(want[i]) || !bytes.Equal(got[i].Payload, want[i]) {
			return false
		}
	}
	return true
}

// anyWindowPossible reports whether src's recent knocks could complete
// any configured sequence (enough knocks, in timeout, right protocol).
func (t *Tracker) anyWindowPossible(src *sourceState, now time.Time) bool {
	for _, s := range t.seqs {
		length := s.cfg.Params.Length
		if length <= 0 || len(src.knocks) < length {
			continue
		}
		window := src.knocks[len(src.knocks)-length:]
		if now.Sub(window[0].At) > s.cfg.SequenceTimeout {
			continue
		}
		proto := capture.Protocol(s.cfg.Params.Protocol)
		ok := true
		for _, k := range window {
			if k.Protocol != proto {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

// pruneIdle drops sources idle longer than the longest sequence timeout.
// Front of the LRU list is oldest, so this is amortized O(1).
func (t *Tracker) pruneIdle(now time.Time) {
	idle := 10 * time.Second
	for _, s := range t.seqs {
		if s.cfg.SequenceTimeout > idle {
			idle = s.cfg.SequenceTimeout
		}
	}
	for t.sourceList.Len() > 0 {
		front := t.sourceList.Front()
		oldest := front.Value.(*sourceState)
		if now.Sub(oldest.lastSeen) <= idle {
			return
		}
		delete(t.sources, oldest.addr)
		t.sourceList.Remove(front)
	}
}

func sourceAllowed(addr netip.Addr, allow, deny []netip.Prefix) bool {
	for _, d := range deny {
		if d.Contains(addr) {
			return false
		}
	}
	if len(allow) == 0 {
		return true
	}
	for _, a := range allow {
		if a.Contains(addr) {
			return true
		}
	}
	return false
}

// ClearHoldoffForTest removes restart hold-off (tests only).
func (t *Tracker) ClearHoldoffForTest() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.holdoffUntil = make(map[string]uint64)
}
