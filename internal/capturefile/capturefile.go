// Package capturefile names the files on a capture volume. Both writers of
// that volume use it: the sidecar's HTTP server (internal/httpserver) and the
// node diagnostic worker (internal/nodecapture), whose output the artifact
// server later serves under the same names. Keeping one definition means the
// two can never drift apart.
package capturefile

import "regexp"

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

// idPattern is a conservative charset: ids are operator-generated
// (`cap-<hex>`), so nothing exotic has any business reaching the filesystem.
var idPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// ValidID reports whether id is a valid capture id. The id becomes part of
// every file name on the volume, so both writers must accept exactly the same
// ids.
func ValidID(id string) bool { return idPattern.MatchString(id) }
