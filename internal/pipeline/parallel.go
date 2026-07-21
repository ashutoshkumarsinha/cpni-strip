package pipeline

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"

	"github.com/deeproot/cpni-strip/internal/dissect/layers"
	"github.com/deeproot/cpni-strip/internal/dissect/sip"
	"github.com/deeproot/cpni-strip/internal/pcapio"
)

type packetJob struct {
	seq uint64
	pkt *pcapio.Packet
}

type packetResult struct {
	seq     uint64
	pkt     *pcapio.Packet
	touched bool
	err     error
}

// runParallel executes Reader → N workers → reorder → Writer.
// Session learning (SDP ports, fragments, SIP TCP feed) runs on the reader
// goroutine in capture order so workers only apply deterministic transforms.
func (s *runState) runParallel(ctx context.Context, threads, window int) error {
	if window <= 0 {
		window = 2 * threads * 1024
	}
	if window < threads*2 {
		window = threads * 2
	}

	jobs := make(chan packetJob, window)
	results := make(chan packetResult, window)
	inflight := make(chan struct{}, window)

	var workerErr atomic.Value
	var wg sync.WaitGroup
	for i := 0; i < threads; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for job := range jobs {
				touched, err := s.transformPacket(job.pkt)
				results <- packetResult{seq: job.seq, pkt: job.pkt, touched: touched, err: err}
			}
		}()
	}

	var writerWg sync.WaitGroup
	writerWg.Add(1)
	go func() {
		defer writerWg.Done()
		s.reorderWrite(ctx, results, inflight, &workerErr)
	}()

	readErr := s.readAndDispatch(ctx, jobs, inflight, &workerErr)
	close(jobs)
	wg.Wait()
	close(results)
	writerWg.Wait()

	if err, ok := workerErr.Load().(error); ok && err != nil {
		return err
	}
	return readErr
}

func (s *runState) readAndDispatch(ctx context.Context, jobs chan<- packetJob, inflight chan struct{}, workerErr *atomic.Value) error {
	for {
		if ctx.Err() != nil {
			return ErrInterrupted
		}
		if err, ok := workerErr.Load().(error); ok && err != nil {
			return err
		}

		pkt, readErr := s.reader.Next()
		if errors.Is(readErr, io.EOF) {
			return nil
		}
		if readErr != nil {
			if s.opts.Strict {
				return fmt.Errorf("read packet: %w", readErr)
			}
			atomic.AddUint64(&s.skipped, 1)
			s.collector.Warn("read_errors", 1)
			continue
		}
		atomic.AddUint64(&s.total, 1)

		skipWrite, herr := handleFragment(pkt, s.fragReasm, s.collector, s.opts.Strict)
		if herr != nil {
			return herr
		}
		if skipWrite {
			continue
		}

		if lerr := s.learnSessions(pkt); lerr != nil {
			return lerr
		}
		jobPkt := clonePacket(pkt)
		jobPkt.Seq = s.nextDispatchSeq()

		select {
		case <-ctx.Done():
			return ErrInterrupted
		case inflight <- struct{}{}:
		}
		select {
		case <-ctx.Done():
			return ErrInterrupted
		case jobs <- packetJob{seq: jobPkt.Seq, pkt: jobPkt}:
		}
	}
}

func (s *runState) reorderWrite(ctx context.Context, results <-chan packetResult, inflight chan struct{}, workerErr *atomic.Value) {
	pending := make(map[uint64]packetResult)
	var next uint64 = 1
	for {
		select {
		case <-ctx.Done():
			return
		case res, ok := <-results:
			if !ok {
				for {
					r, found := pending[next]
					if !found {
						return
					}
					if !s.emitResult(r, workerErr) {
						return
					}
					delete(pending, next)
					next++
					select {
					case <-inflight:
					default:
					}
				}
			}
			if res.err != nil {
				workerErr.Store(res.err)
				return
			}
			pending[res.seq] = res
			for {
				r, found := pending[next]
				if !found {
					break
				}
				if !s.emitResult(r, workerErr) {
					return
				}
				delete(pending, next)
				next++
				<-inflight
			}
		}
	}
}

func (s *runState) emitResult(res packetResult, workerErr *atomic.Value) bool {
	if res.err != nil {
		workerErr.Store(res.err)
		return false
	}
	if res.touched {
		atomic.AddUint64(&s.transformed, 1)
	}
	if s.opts.Snaplen > 0 && int(res.pkt.CapLen) > s.opts.Snaplen {
		res.pkt.Data = res.pkt.Data[:s.opts.Snaplen]
		res.pkt.CapLen = uint32(s.opts.Snaplen)
		if !s.opts.PreserveWireLen {
			res.pkt.WireLen = res.pkt.CapLen
		}
	}
	if !s.opts.DryRun && s.writer != nil {
		if werr := s.writer.Write(res.pkt); werr != nil {
			workerErr.Store(fmt.Errorf("write packet: %w", werr))
			return false
		}
	}
	if s.opts.AfterPacket != nil {
		s.opts.AfterPacket(res.seq)
	}
	return true
}

func (s *runState) learnSessions(pkt *pcapio.Packet) error {
	frame, ok := layers.Parse(pkt.Data, pkt.LinkType)
	if !ok || frame.Payload <= 0 || frame.Payload >= len(pkt.Data) {
		return nil
	}
	payload := pkt.Data[frame.Payload:]
	switch frame.L4Proto {
	case layers.ProtoUDP:
		if sip.LooksLike(payload) {
			s.portMap.LearnFromSIP(payload)
		}
	case layers.ProtoTCP:
		if isSIPPort(frame) || sip.LooksLike(payload) {
			key := sip.FlowKey{
				SrcIP:   string(frame.SrcIP),
				DstIP:   string(frame.DstIP),
				SrcPort: frame.SrcPort,
				DstPort: frame.DstPort,
			}
			_, over := s.sipReasm.Feed(key, payload)
			if over {
				s.collector.Warn("reassembly_budget_exceeded", 1)
				if s.opts.Strict {
					return ErrResourceLimit
				}
			}
			if sip.LooksLike(payload) && completeSIPMessage(payload) {
				s.portMap.LearnFromSIP(payload)
			}
		}
	}
	return nil
}

func clonePacket(pkt *pcapio.Packet) *pcapio.Packet {
	cp := *pkt
	cp.Data = append([]byte(nil), pkt.Data...)
	return &cp
}
