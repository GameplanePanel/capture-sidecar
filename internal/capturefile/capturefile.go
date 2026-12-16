// Package capturefile names the files on a capture volume. Both writers of
// that volume use it: the sidecar's HTTP server (internal/httpserver) and the
// node diagnostic worker (internal/nodecapture), whose output the artifact
// server later serves under the same names. Keeping one definition means the
// two can never drift apart.
package capturefile

// Every file on the capture volume is named capture-<id><suffix>.
const (
	Prefix         = "capture-"
	PCAPSuffix     = ".pcapng"
	IdentitySuffix = ".identity.json"
	ResultSuffix   = ".result.json"
)

// PCAPName is the basename of a capture's PCAPNG file. It is also the file
// name a download is offered under.
func PCAPName(id string) string { return Prefix + id + PCAPSuffix }

// IdentityName is the basename of a capture's identity file: the GameServer
// and NetworkCapture UIDs the capture was started for.
func IdentityName(id string) string { return Prefix + id + IdentitySuffix }

// ResultName is the basename of a node worker's result file, written once the
// worker has closed its PCAPNG (see nodecapture.Result).
func ResultName(id string) string { return Prefix + id + ResultSuffix }
