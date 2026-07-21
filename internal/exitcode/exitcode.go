package exitcode

// POSIX-style exit codes from the production spec §7.
const (
	Success             = 0
	RuntimeError        = 1
	ConfigError         = 2
	MalformedCapture    = 3
	ComplianceViolation = 4
	ResourceLimit       = 5
	Interrupted         = 130
)
