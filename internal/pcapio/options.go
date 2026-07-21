package pcapio

// CaptureStats accumulates PCAPNG side-channel sanitization metrics.
type CaptureStats struct {
	DSBDropped       uint64
	NRBDropped       uint64
	CommentsRedacted uint64
}

// StatsReader is optionally implemented by readers that track capture-level stats.
type StatsReader interface {
	CaptureStats() CaptureStats
}

// WriteOptions configures an output writer.
type WriteOptions struct {
	Format   Format
	LinkType uint32
	Snaplen  uint32 // written into PCAPNG IDB; 0 means unlimited
	Compress string // "", "none", "gzip", "zstd"
}
