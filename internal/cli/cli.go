package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	"github.com/deeproot/cpni-strip/internal/config"
	"github.com/deeproot/cpni-strip/internal/crypto"
	"github.com/deeproot/cpni-strip/internal/dissect/ipfrag"
	"github.com/deeproot/cpni-strip/internal/dissect/sip"
	"github.com/deeproot/cpni-strip/internal/exitcode"
	"github.com/deeproot/cpni-strip/internal/metrics"
	"github.com/deeproot/cpni-strip/internal/pipeline"
	"github.com/spf13/pflag"
)

// VersionInfo is injected from main.
type VersionInfo struct {
	Version string
	Commit  string
}

// Options holds parsed CLI flags.
type Options struct {
	Input              string
	Output             string
	ConfigPath         string
	ProfileName        string
	Mode               string
	SaltFile           string
	Compress           string
	Threads            int
	Snaplen            int
	StripMedia         bool
	AnonIPs            bool
	AnonMACs           bool
	PreserveOUI        bool
	PreserveWireLen    bool
	ScanComments       bool
	Strict             bool
	AllowEphemeralSalt bool
	DryRun             bool
	Verbose            bool
	JSON               bool
	Quiet              bool
	ShowVersion        bool
	InPlace            bool
	KeepPartial        bool
}

// ParseFlags builds Options from argv.
func ParseFlags(args []string, stdout, stderr io.Writer) (Options, error) {
	var opts Options
	fs := pflag.NewFlagSet("cpni-strip", pflag.ContinueOnError)
	fs.SetOutput(stderr)

	fs.StringVarP(&opts.Input, "input", "i", "", "Path to input PCAP/PCAPNG (`-` for stdin)")
	fs.StringVarP(&opts.Output, "output", "o", "", "Path to output file (`-` for stdout)")
	fs.StringVarP(&opts.ConfigPath, "config", "c", "", "Path to config.v2.yaml")
	fs.StringVarP(&opts.Mode, "mode", "m", "mask", "Global fallback: strip, mask, or hash")
	fs.StringVarP(&opts.ProfileName, "profile", "p", "", "Named profile from the config file")
	fs.StringVar(&opts.SaltFile, "salt-file", "", "32-byte secret key file for deterministic hashing")
	fs.StringVar(&opts.Compress, "compress", "none", "Output compression: none, gzip, or zstd")
	fs.IntVarP(&opts.Threads, "threads", "t", 0, "Worker thread count (default: logical CPUs)")
	fs.IntVar(&opts.Snaplen, "snaplen", 0, "Override output snapshot length (0 = preserve)")

	fs.BoolVarP(&opts.StripMedia, "strip-media", "s", false, "Drop RTP/SRTP application payloads")
	fs.BoolVar(&opts.AnonIPs, "anon-ips", false, "Prefix-preserving IP anonymization")
	fs.BoolVar(&opts.AnonMACs, "anon-macs", false, "Anonymize Ethernet MAC addresses")
	fs.BoolVar(&opts.PreserveOUI, "preserve-oui", false, "With --anon-macs, keep OUI intact")
	fs.BoolVar(&opts.PreserveWireLen, "preserve-wirelen", false, "Keep original WireLen when CapLen shrinks")
	fs.BoolVar(&opts.ScanComments, "scan-comments", true, "Redact phone/URI patterns in PCAPNG comments")
	fs.BoolVar(&opts.Strict, "strict", false, "Abort on checksum/transform failures")
	fs.BoolVar(&opts.AllowEphemeralSalt, "allow-ephemeral-salt", false, "Permit CSPRNG salt when --salt-file omitted")
	fs.BoolVarP(&opts.DryRun, "dry-run", "n", false, "Parse and report metrics without writing output")
	fs.BoolVarP(&opts.Verbose, "verbose", "v", false, "Per-packet transformation details on stderr")
	fs.BoolVarP(&opts.JSON, "json", "j", false, "Emit metrics as single-line JSON on stderr")
	fs.BoolVarP(&opts.Quiet, "quiet", "q", false, "Suppress non-error stderr")
	fs.BoolVarP(&opts.ShowVersion, "version", "V", false, "Print version and CPU feature flags")
	fs.BoolVar(&opts.InPlace, "in-place", false, "Allow output path to overwrite the input file (atomic temp + rename)")
	fs.BoolVar(&opts.KeepPartial, "keep-partial", false, "Keep *.partial output on interrupt or failure")

	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: cpni-strip [FLAGS] [OPTIONS] --input <INPUT> --output <OUTPUT>\n\n")
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		return opts, err
	}
	return opts, nil
}

// Execute runs with a background context and OS signal cancellation.
func Execute(args []string, ver VersionInfo, stdout, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return ExecuteContext(ctx, args, ver, stdout, stderr)
}

// ExecuteContext runs the tool under ctx and returns a process exit code.
func ExecuteContext(ctx context.Context, args []string, ver VersionInfo, stdout, stderr io.Writer) int {
	opts, err := ParseFlags(args, stdout, stderr)
	if err == pflag.ErrHelp {
		return exitcode.Success
	}
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitcode.RuntimeError
	}

	if opts.ShowVersion {
		fmt.Fprintf(stdout, "cpni-strip %s (commit %s) %s/%s cpus=%d\n",
			ver.Version, ver.Commit, runtime.GOOS, runtime.GOARCH, runtime.NumCPU())
		return exitcode.Success
	}

	mode := config.Mode(opts.Mode)
	if !mode.Valid() {
		fmt.Fprintf(stderr, "error: invalid --mode %q\n", opts.Mode)
		return exitcode.ConfigError
	}

	if opts.Input == "" || (!opts.DryRun && opts.Output == "") {
		fmt.Fprintf(stderr, "error: --input and --output are required (or --dry-run with --input)\n")
		return exitcode.RuntimeError
	}

	same, err := samePath(opts.Input, opts.Output)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitcode.RuntimeError
	}
	if same && !opts.DryRun {
		if !opts.InPlace {
			fmt.Fprintf(stderr, "error: output path matches input; pass --in-place to overwrite atomically\n")
			return exitcode.RuntimeError
		}
	}

	engine := config.DefaultEngine()
	if opts.Threads > 0 {
		engine.Threads = opts.Threads
	}

	var profile *config.Profile
	var preserveSubnets []string
	if opts.ConfigPath != "" {
		cfg, warnings, err := config.Load(opts.ConfigPath)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return exitcode.ConfigError
		}
		if !opts.Quiet {
			for _, w := range warnings {
				fmt.Fprintf(stderr, "warning: %s\n", w)
			}
		}
		engine = cfg.Engine
		if opts.Threads > 0 {
			engine.Threads = opts.Threads
		}
		name := opts.ProfileName
		if name == "" && len(cfg.Profiles) > 0 {
			name = cfg.Profiles[0].Name
		}
		if name != "" {
			profile, err = cfg.ProfileByName(name)
			if err != nil {
				fmt.Fprintf(stderr, "error: %v\n", err)
				return exitcode.ConfigError
			}
		}
		if cfg.Crypto.IPAnonymization.Enabled {
			opts.AnonIPs = true
		}
		preserveSubnets = cfg.Crypto.IPAnonymization.PreserveSubnets
		if cfg.Crypto.MACAnonymization.Enabled {
			opts.AnonMACs = true
		}
		if cfg.Crypto.MACAnonymization.PreserveOUI {
			opts.PreserveOUI = true
		}
	}

	var salt *crypto.Salt
	if mode == config.ModeHash {
		switch {
		case opts.SaltFile != "":
			salt, err = crypto.LoadSalt(opts.SaltFile)
			if err != nil {
				fmt.Fprintf(stderr, "error: %v\n", err)
				return exitcode.RuntimeError
			}
		case opts.AllowEphemeralSalt:
			salt, err = crypto.EphemeralSalt()
			if err != nil {
				fmt.Fprintf(stderr, "error: %v\n", err)
				return exitcode.RuntimeError
			}
			if !opts.Quiet {
				fmt.Fprintf(stderr, "ephemeral salt fingerprint: %s\n", salt.Fingerprint)
			}
		default:
			fmt.Fprintf(stderr, "error: hash mode requires --salt-file or --allow-ephemeral-salt\n")
			return exitcode.ConfigError
		}
	} else if opts.SaltFile != "" {
		salt, err = crypto.LoadSalt(opts.SaltFile)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return exitcode.RuntimeError
		}
	}

	if opts.SaltFile != "" {
		insecure, ierr := crypto.SaltFileInsecure(opts.SaltFile)
		if ierr == nil && insecure {
			msg := "warning: salt file permissions are group/world accessible; recommend chmod 600\n"
			if opts.Strict {
				fmt.Fprintf(stderr, "error: salt file insecure permissions (refuse under --strict)\n")
				return exitcode.ConfigError
			}
			if !opts.Quiet {
				fmt.Fprintf(stderr, "%s", msg)
			}
		}
	}

	var pan *crypto.CryptoPAn
	if opts.AnonIPs {
		key := []byte("cpni-strip-default-cryptopan-key!!")
		if salt != nil {
			key = salt.Bytes
		}
		pan = crypto.NewCryptoPAn(key, preserveSubnets)
	}

	partial := ""
	if !opts.DryRun && opts.Output != "" && opts.Output != "-" {
		partial = opts.Output + ".partial"
		_ = os.Remove(partial)
	}

	collector := metrics.NewCollector()
	var verboseWriter io.Writer
	if opts.Verbose {
		verboseWriter = stderr
	}
	format, err := pipeline.Run(pipeline.Options{
		Input:           opts.Input,
		Output:          opts.Output,
		Mode:            mode,
		Profile:         profile,
		Engine:          engine,
		StripMedia:      opts.StripMedia,
		AnonIPs:         opts.AnonIPs,
		AnonMACs:        opts.AnonMACs,
		PreserveOUI:     opts.PreserveOUI,
		PreserveWireLen: opts.PreserveWireLen,
		Strict:          opts.Strict,
		DryRun:          opts.DryRun,
		Salt:            salt,
		CryptoPAn:       pan,
		Context:         ctx,
		PartialPath:     partial,
		Compress:        opts.Compress,
		Snaplen:         opts.Snaplen,
		ScanComments:    opts.ScanComments,
		Verbose:         opts.Verbose,
		VerboseWriter:   verboseWriter,
	}, collector)
	if err != nil {
		cleanupPartial(partial, opts.KeepPartial)
		fmt.Fprintf(stderr, "error: %v\n", err)
		return classifyErr(err)
	}

	dur := collector.Duration()
	snap := collector.Snapshot()
	profileName := ""
	if profile != nil {
		profileName = profile.Name
	}
	status := "SUCCESS"
	report := metrics.Report{
		Timestamp:   metrics.NowUTC(),
		ToolVersion: ver.Version,
		Status:      status,
		Input: metrics.PathInfo{
			Path:    opts.Input,
			Format:  format.String(),
			Packets: snap.PacketsTotal,
		},
		Output: metrics.PathInfo{
			Path:   opts.Output,
			Format: format.String(),
		},
		Profile:             profileName,
		Mode:                string(mode),
		Metrics:             snap,
		ExecutionDurationMs: dur.Milliseconds(),
	}
	if snap.PacketsTotal > 0 && dur.Seconds() > 0 {
		report.ThroughputPPS = float64(snap.PacketsTotal) / dur.Seconds()
	}
	if salt != nil {
		report.SaltFingerprint = salt.Fingerprint
	}
	report.Metrics.EnsureSchema()

	if opts.JSON {
		_ = metrics.WriteJSON(stderr, report)
	} else if !opts.Quiet {
		fmt.Fprintf(stderr, "cpni-strip: %s packets=%d transformed=%d duration=%s\n",
			status, snap.PacketsTotal, snap.PacketsTransformed, dur.Round(1e6))
	}

	_ = stdout
	return exitcode.Success
}

func cleanupPartial(partial string, keep bool) {
	if partial == "" || keep {
		return
	}
	_ = os.Remove(partial)
}

func samePath(a, b string) (bool, error) {
	if a == "" || b == "" || a == "-" || b == "-" {
		return false, nil
	}
	absA, err := filepath.Abs(a)
	if err != nil {
		return false, err
	}
	absB, err := filepath.Abs(b)
	if err != nil {
		return false, err
	}
	if absA == absB {
		return true, nil
	}
	fa, errA := os.Stat(absA)
	fb, errB := os.Stat(absB)
	if errA != nil || errB != nil {
		return false, nil
	}
	return os.SameFile(fa, fb), nil
}

func classifyErr(err error) int {
	if errorsIsInterrupted(err) {
		return exitcode.Interrupted
	}
	msg := err.Error()
	switch {
	case errors.Is(err, sip.ErrBudgetExceeded) ||
		errors.Is(err, ipfrag.ErrBudgetExceeded) ||
		errors.Is(err, pipeline.ErrResourceLimit) ||
		strings.Contains(msg, "budget exceeded") ||
		strings.Contains(msg, "resource limit"):
		return exitcode.ResourceLimit
	case strings.Contains(msg, "compliance") || strings.Contains(msg, "bad checksum"):
		return exitcode.ComplianceViolation
	case strings.Contains(msg, "magic"), strings.Contains(msg, "malformed"), strings.Contains(msg, "unrecognized capture"):
		return exitcode.MalformedCapture
	case strings.Contains(msg, "config"), strings.Contains(msg, "profile"), strings.Contains(msg, "schema"), strings.Contains(msg, "unsupported config version"):
		return exitcode.ConfigError
	default:
		return exitcode.RuntimeError
	}
}

func errorsIsInterrupted(err error) bool {
	return err != nil && (err == pipeline.ErrInterrupted || strings.Contains(err.Error(), "interrupted"))
}
