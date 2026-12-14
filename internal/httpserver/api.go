package httpserver

// startRequest represents a POST /captures/{id}/start request body.
type startRequest struct {
	ServerUID          string `json:"serverUID,omitempty"`
	CaptureUID         string `json:"captureUID,omitempty"`
	Filter             string `json:"filter"`
	MaxDurationSeconds int64  `json:"maxDurationSeconds"`
	MaxSizeBytes       int64  `json:"maxSizeBytes"`
}

// startResponse represents a successful start response.
type startResponse struct {
	Status         string `json:"status"`
	CaptureID      string `json:"captureId"`
	StartedAt      string `json:"startedAt"`
	BytesWritten   int64  `json:"bytesWritten"`
	PacketsWritten int64  `json:"packetsWritten"`
}

// stopRequest represents a POST /captures/{id}/stop request body.
type stopRequest struct {
	Reason string `json:"reason,omitempty"`
}

// stopResponse represents a successful stop response.
type stopResponse struct {
	Status         string `json:"status"`
	CaptureID      string `json:"captureId"`
	StartedAt      string `json:"startedAt"`
	CompletedAt    string `json:"completedAt"`
	StoppingReason string `json:"stoppingReason"`
	Message        string `json:"message,omitempty"`
	BytesWritten   int64  `json:"bytesWritten"`
	PacketsWritten int64  `json:"packetsWritten"`
	File           string `json:"file"`
}

// statusResponseRunning represents a GET /captures/{id}/status response
// (running state). completedAt and stoppingReason are explicit JSON nulls.
type statusResponseRunning struct {
	CaptureID                     string  `json:"captureId"`
	Status                        string  `json:"status"`
	StartedAt                     string  `json:"startedAt"`
	CompletedAt                   *string `json:"completedAt"`
	StoppingReason                *string `json:"stoppingReason"`
	BytesWritten                  int64   `json:"bytesWritten"`
	PacketsWritten                int64   `json:"packetsWritten"`
	EstimatedTimeRemainingSeconds int64   `json:"estimatedTimeRemainingSeconds"`
	EstimatedBytesRemaining       int64   `json:"estimatedBytesRemaining"`
}

// statusResponseCompleted represents a GET /captures/{id}/status response for
// a capture that has reached a terminal state (completed or failed).
type statusResponseCompleted struct {
	CaptureID      string `json:"captureId"`
	Status         string `json:"status"`
	StartedAt      string `json:"startedAt"`
	CompletedAt    string `json:"completedAt"`
	StoppingReason string `json:"stoppingReason"`
	Message        string `json:"message,omitempty"`
	BytesWritten   int64  `json:"bytesWritten"`
	PacketsWritten int64  `json:"packetsWritten"`
	File           string `json:"file"`
}
